use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum GitError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("git failed: {0}")]
    Command(String),

    #[error("not a git repository: {0}")]
    NotARepository(String),

    #[error("worktree already exists: {0}")]
    WorktreeExists(String),

    #[error("no changes to commit")]
    NothingToCommit,

    #[error("file too large: {0}")]
    FileTooLarge(String),
}

pub type Result<T> = std::result::Result<T, GitError>;

/// Validate a branch name before it is interpolated into a ref or passed
/// as a positional argument to a git subcommand (command-injection
/// hardening: [`git_command`] is already argv-style, but a name like
/// `-force` or `feature/../x` would still be misparsed by git or produce
/// a broken ref). Rules are a permissive subset of git's
/// `check-ref-format`.
pub fn validate_branch_name(branch: &str) -> Result<()> {
    let invalid =
        |reason: &str| GitError::Command(format!("invalid branch name {branch:?}: {reason}"));
    if branch.is_empty() {
        return Err(invalid("must not be empty"));
    }
    if branch.len() > 255 {
        return Err(invalid("must be 255 bytes or fewer"));
    }
    if branch.starts_with('-') || branch.starts_with('/') {
        return Err(invalid("must not start with '-' or '/'"));
    }
    if branch.ends_with('/') || branch.ends_with('.') {
        return Err(invalid("must not end with '/' or '.'"));
    }
    if branch.ends_with(".lock") {
        return Err(invalid("must not end with '.lock'"));
    }
    if branch.chars().any(|ch| ch.is_control() || ch == ' ') {
        return Err(invalid("must not contain control characters or spaces"));
    }
    if branch.contains('~')
        || branch.contains('^')
        || branch.contains(':')
        || branch.contains('?')
        || branch.contains('*')
        || branch.contains('[')
    {
        return Err(invalid("must not contain any of ~ ^ : ? * ["));
    }
    if branch.contains("..") {
        return Err(invalid("must not contain '..'"));
    }
    if branch.contains("@{") {
        return Err(invalid("must not contain '@{'"));
    }
    if branch.split('/').any(str::is_empty) {
        return Err(invalid("must not contain empty path segments"));
    }
    Ok(())
}

/// Validate a revision-ish argument (commit sha, branch, tag, or range)
/// used as a positional argument in git commands. Rejects option-looking
/// values (a leading `-`) and control characters/whitespace, so caller
/// data cannot be misparsed as git options.
pub fn validate_revision(revision: &str) -> Result<()> {
    let invalid =
        |reason: &str| GitError::Command(format!("invalid revision {revision:?}: {reason}"));
    if revision.is_empty() {
        return Err(invalid("must not be empty"));
    }
    if revision.len() > 255 {
        return Err(invalid("must be 255 bytes or fewer"));
    }
    if revision.starts_with('-') {
        return Err(invalid("must not start with '-'"));
    }
    if revision.chars().any(|ch| ch.is_control() || ch == ' ') {
        return Err(invalid("must not contain control characters or spaces"));
    }
    Ok(())
}

/// Validate a merge-strategy option value (`-X <strategy>`): a single
/// word without control characters or spaces.
fn validate_merge_strategy(strategy: &str) -> Result<()> {
    if strategy.is_empty()
        || strategy.len() > 64
        || strategy.chars().any(|ch| ch.is_control() || ch == ' ')
    {
        return Err(GitError::Command(format!(
            "invalid merge strategy {strategy:?}: expected a single word of \
             64 characters or fewer"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct BranchInfo {
    pub name: String,
    pub sha: String,
    pub current: bool,
    pub upstream: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CommitInfo {
    pub sha: String,
    pub parents: Vec<String>,
    pub author: String,
    pub date: String,
    pub subject: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DiffEntry {
    pub status: String,
    pub path: String,
    pub old_path: Option<String>,
}

/// A git repository with a canonical root.
#[derive(Debug, Clone)]
pub struct Repo {
    root: PathBuf,
    /// Largest single file (in bytes) the commit methods will accept; `None`
    /// means no limit. Set with [`Repo::with_max_file_bytes`].
    max_file_bytes: Option<u64>,
}

impl Repo {
    pub fn discover(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let output = git_command(path, &["rev-parse", "--show-toplevel"])
            .output()
            .map_err(GitError::Io)?;
        if !output.status.success() {
            return Err(GitError::NotARepository(path.display().to_string()));
        }
        let root = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let root = std::fs::canonicalize(root)?;
        Ok(Self {
            root,
            max_file_bytes: None,
        })
    }

    /// Set the largest single file (in bytes) that [`Repo::commit_all`] and
    /// [`Repo::commit_staged`] will let into history. A commit carrying a
    /// larger file is rejected with [`GitError::FileTooLarge`]. The default
    /// (before this builder) is no limit.
    pub fn with_max_file_bytes(mut self, max_bytes: u64) -> Self {
        self.max_file_bytes = Some(max_bytes);
        self
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Initialize a new git repository at `path`, creating the directory (and
    /// any parents) when it does not exist. Idempotent: re-initializing an
    /// existing repository leaves its history and remotes untouched.
    pub fn init(path: impl AsRef<Path>, default_branch: &str) -> Result<Self> {
        let path = path.as_ref();
        let branch = require_simple_token("default branch", default_branch)?;
        std::fs::create_dir_all(path)?;
        git_command(path, &["init", "-q", "-b", branch])
            .output()
            .map_err(GitError::Io)?;
        // Re-discover so the returned repo points at the canonical root even
        // when the caller passed a path containing symlinks or `..`.
        Self::discover(path)
    }

    /// Attach a named remote to the repository. Idempotent: adds the remote
    /// when missing, updates its URL in place when it already exists.
    pub fn set_remote(&self, name: &str, url: &str) -> Result<()> {
        let name = require_simple_token("remote name", name)?;
        let url = require_simple_token("remote url", url)?;
        if self.run(&["remote", "get-url", name]).is_ok() {
            self.run(&["remote", "set-url", name, url]).map(|_| ())
        } else {
            self.run(&["remote", "add", name, url]).map(|_| ())
        }
    }

    /// The URL a named remote points at; errors when the remote is missing.
    pub fn remote_url(&self, name: &str) -> Result<String> {
        let name = require_simple_token("remote name", name)?;
        Ok(self.run(&["remote", "get-url", name])?.trim().to_owned())
    }

    /// Push the given branches to `remote`. `ssh_command` optionally sets
    /// `GIT_SSH_COMMAND` so the push authenticates with a specific SSH key;
    /// it is ignored by transports that do not use SSH. Returns the combined
    /// git output (git reports push progress on stderr, not stdout).
    pub fn push(
        &self,
        remote: &str,
        branches: &[String],
        ssh_command: Option<&str>,
    ) -> Result<String> {
        let remote = require_simple_token("remote", remote)?;
        if branches.is_empty() {
            return Err(GitError::Command("no branches to push".into()));
        }
        let mut args = vec!["push".to_string(), remote.to_string()];
        args.extend(branches.iter().cloned());
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut command = git_command(&self.root, &refs);
        if let Some(ssh_command) = ssh_command {
            command.env("GIT_SSH_COMMAND", ssh_command);
        }
        let output = command.output().map_err(GitError::Io)?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        if output.status.success() {
            Ok(format!("{stdout}{stderr}").trim().to_owned())
        } else {
            let message = if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            };
            Err(GitError::Command(message.to_owned()))
        }
    }

    pub fn current_branch(&self) -> Result<String> {
        match self.run(&["rev-parse", "--abbrev-ref", "HEAD"]) {
            Ok(name) => Ok(name.trim().to_owned()),
            Err(error) => {
                // A brand-new repository has an unborn HEAD, which rev-parse
                // cannot resolve; fall back to the symbolic ref so the branch
                // name still reads before the first commit.
                match error {
                    GitError::Command(_) => Ok(self
                        .run(&["symbolic-ref", "--short", "HEAD"])?
                        .trim()
                        .to_owned()),
                    other => Err(other),
                }
            }
        }
    }

    /// Local branches with their tips and upstream names for the Git console.
    pub fn branches(&self) -> Result<Vec<BranchInfo>> {
        let output = self.run(&[
            "for-each-ref",
            "--format=%(refname:short)%09%(objectname)%09%(HEAD)%09%(upstream:short)",
            "refs/heads",
        ])?;
        let mut branches = Vec::new();
        for line in output.lines() {
            let mut fields = line.split('\t');
            let Some(name) = fields.next().filter(|name| !name.is_empty()) else {
                continue;
            };
            let Some(sha) = fields.next().filter(|sha| !sha.is_empty()) else {
                continue;
            };
            let current = fields.next().is_some_and(|head| head == "*");
            let upstream = fields
                .next()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned);
            branches.push(BranchInfo {
                name: name.to_owned(),
                sha: sha.to_owned(),
                current,
                upstream,
            });
        }
        Ok(branches)
    }

    /// Recent commits from every local branch, newest first.
    pub fn log_commits(&self, limit: usize) -> Result<Vec<CommitInfo>> {
        let limit = limit.clamp(1, 200);
        let format = "--pretty=format:%H%x1f%P%x1f%an%x1f%aI%x1f%s%x1e";
        let output = match self.run(&[
            "log",
            "--all",
            "--date-order",
            &format!("--max-count={limit}"),
            format,
        ]) {
            Ok(output) => output,
            Err(GitError::Command(message))
                if message.contains("does not have any commits yet") =>
            {
                return Ok(Vec::new())
            }
            Err(error) => return Err(error),
        };
        let mut commits = Vec::new();
        for record in output.split('\x1e') {
            let record = record.trim_matches('\n');
            if record.is_empty() {
                continue;
            }
            let mut fields = record.split('\x1f');
            let Some(sha) = fields.next().filter(|sha| !sha.is_empty()) else {
                continue;
            };
            let parents = fields
                .next()
                .unwrap_or_default()
                .split_whitespace()
                .map(str::to_owned)
                .collect();
            let author = fields.next().unwrap_or_default().to_owned();
            let date = fields.next().unwrap_or_default().to_owned();
            let subject = fields.next().unwrap_or_default().to_owned();
            commits.push(CommitInfo {
                sha: sha.to_owned(),
                parents,
                author,
                date,
                subject,
            });
        }
        Ok(commits)
    }

    /// Resolve a short or full commit id, rejecting anything that is not hex.
    pub fn resolve_commit(&self, revision: &str) -> Result<String> {
        let revision = revision.trim();
        if !(4..=40).contains(&revision.len()) || !revision.chars().all(|ch| ch.is_ascii_hexdigit())
        {
            return Err(GitError::Command("invalid commit id".into()));
        }
        let object = format!("{revision}^{{commit}}");
        Ok(self
            .run(&["rev-parse", "--verify", &object])?
            .trim()
            .to_owned())
    }

    pub fn commit_parents(&self, revision: &str) -> Result<Vec<String>> {
        let sha = self.resolve_commit(revision)?;
        let output = self.run(&["rev-list", "--parents", "-n", "1", &sha])?;
        let mut fields = output.split_whitespace();
        let _ = fields.next();
        Ok(fields.map(str::to_owned).collect())
    }

    pub fn diff_files_between(&self, from: &str, to: &str) -> Result<Vec<DiffEntry>> {
        validate_revision(from)?;
        validate_revision(to)?;
        let output = self.run(&["diff", "--name-status", from, to])?;
        Ok(parse_diff_entries(&output))
    }

    pub fn diff_between(&self, from: &str, to: &str, path: Option<&str>) -> Result<String> {
        validate_revision(from)?;
        validate_revision(to)?;
        let mut args = vec![
            "diff".to_owned(),
            "--no-ext-diff".to_owned(),
            "--unified=3".to_owned(),
            from.to_owned(),
            to.to_owned(),
        ];
        if let Some(path) = path {
            args.push("--".to_owned());
            args.push(path.to_owned());
        }
        self.run_owned(&args)
    }

    /// Diff a commit against its first parent. Root commits are shown in full.
    pub fn commit_diff(&self, revision: &str, path: Option<&str>) -> Result<String> {
        let sha = self.resolve_commit(revision)?;
        let parents = self.commit_parents(&sha)?;
        if let Some(parent) = parents.first() {
            return self.diff_between(parent, &sha, path);
        }
        let mut args = vec![
            "show".to_owned(),
            "--format=".to_owned(),
            "--root".to_owned(),
            "--patch".to_owned(),
            "--no-ext-diff".to_owned(),
            "--unified=3".to_owned(),
            sha,
        ];
        if let Some(path) = path {
            args.push("--".to_owned());
            args.push(path.to_owned());
        }
        self.run_owned(&args)
    }

    pub fn commit_files(&self, revision: &str) -> Result<Vec<DiffEntry>> {
        let sha = self.resolve_commit(revision)?;
        let parents = self.commit_parents(&sha)?;
        if let Some(parent) = parents.first() {
            return self.diff_files_between(parent, &sha);
        }
        let output = self.run(&["show", "--format=", "--name-status", "--root", &sha])?;
        Ok(parse_diff_entries(&output))
    }

    pub fn head_sha(&self) -> Result<String> {
        Ok(self.run(&["rev-parse", "HEAD"])?.trim().to_owned())
    }

    pub fn branch_head(&self, branch: &str) -> Result<String> {
        validate_branch_name(branch)?;
        let reference = format!("refs/heads/{branch}");
        Ok(self
            .run(&["rev-parse", "--verify", &reference])?
            .trim()
            .to_owned())
    }

    /// Head of a remote-tracking ref (e.g. `origin/main`), or `None` when the
    /// remote branch has not been fetched or pushed to yet.
    pub fn remote_ref_head(&self, remote: &str, branch: &str) -> Result<Option<String>> {
        let reference = format!("refs/remotes/{remote}/{branch}");
        match self.run(&["rev-parse", "--verify", &reference]) {
            Ok(sha) => Ok(Some(sha.trim().to_owned())),
            Err(_) => Ok(None),
        }
    }

    /// Compare-and-swap a branch ref. Protects against concurrent target moves.
    pub fn update_ref(&self, branch: &str, new: &str, old: &str) -> Result<()> {
        validate_branch_name(branch)?;
        validate_revision(new)?;
        if !old.is_empty() {
            validate_revision(old)?;
        }
        let reference = format!("refs/heads/{branch}");
        self.run(&["update-ref", &reference, new, old])?;
        Ok(())
    }

    /// Whether `ancestor` is an ancestor of `descendant` (or the same commit).
    /// Landing uses this to refuse rewinding a target branch that moved while
    /// a run was in flight.
    pub fn is_ancestor(&self, ancestor: &str, descendant: &str) -> Result<bool> {
        validate_revision(ancestor)?;
        validate_revision(descendant)?;
        let output = git_command(
            &self.root,
            &["merge-base", "--is-ancestor", ancestor, descendant],
        )
        .output()
        .map_err(GitError::Io)?;
        match output.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                Err(GitError::Command(format!(
                    "merge-base --is-ancestor {ancestor} {descendant}: {}",
                    stderr.trim()
                )))
            }
        }
    }

    pub fn head_sha_in(&self, worktree: &Path) -> Result<String> {
        Ok(self
            .run_in(worktree, &["rev-parse", "HEAD"])?
            .trim()
            .to_owned())
    }

    pub fn create_worktree(&self, branch: &str, path: &Path, base: &str) -> Result<()> {
        validate_branch_name(branch)?;
        validate_revision(base)?;
        if path.exists() {
            return Err(GitError::WorktreeExists(path.display().to_string()));
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let path_text = path.to_string_lossy();
        self.run(&["worktree", "add", "-b", branch, path_text.as_ref(), base])?;
        Ok(())
    }

    pub fn branch_exists(&self, branch: &str) -> Result<bool> {
        validate_branch_name(branch)?;
        let reference = format!("refs/heads/{branch}");
        let output = git_command(&self.root, &["show-ref", "--verify", "--quiet", &reference])
            .output()
            .map_err(GitError::Io)?;
        Ok(output.status.success())
    }

    /// Attach an existing branch to a worktree, or create the branch if needed.
    pub fn ensure_worktree(&self, branch: &str, path: &Path, base: &str) -> Result<()> {
        validate_branch_name(branch)?;
        validate_revision(base)?;
        if path.exists() {
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let path_text = path.to_string_lossy();
        if self.branch_exists(branch)? {
            self.run(&["worktree", "add", path_text.as_ref(), branch])?;
        } else {
            self.run(&["worktree", "add", "-b", branch, path_text.as_ref(), base])?;
        }
        Ok(())
    }

    pub fn merge_abort(&self, worktree: &Path) -> Result<()> {
        self.run_in(worktree, &["merge", "--abort"])?;
        Ok(())
    }

    /// Whether the worktree has an unfinished merge in progress (a `MERGE_HEAD`
    /// is present), i.e. a merge was staged but never committed. Callers use
    /// this to detect — and recover from — a worktree left mid-merge by an
    /// interrupted process (daemon crash or restart) before staging a fresh
    /// merge.
    pub fn merge_in_progress(&self, worktree: &Path) -> Result<bool> {
        let output = git_command(worktree, &["rev-parse", "-q", "--verify", "MERGE_HEAD"])
            .output()
            .map_err(GitError::Io)?;
        Ok(output.status.success())
    }

    /// Clear an unfinished merge so a fresh one can be staged. Tries the
    /// graceful path first — `git merge --abort` preserves staged conflict
    /// resolutions — and falls back to a hard reset when the index is too
    /// stale for it (a killed process, or checks editing files mid-merge,
    /// can leave entries whose stat data no longer matches the worktree,
    /// which fails `merge --abort` with "Entry ... not uptodate"). A hard
    /// reset rebuilds the index from HEAD, overwrites the worktree, and
    /// clears the merge state, so transient uncommitted edits are dropped on
    /// the fallback branch; the graceful path keeps them. A no-op when no
    /// merge is in progress.
    pub fn clear_merge_state(&self, worktree: &Path) -> Result<()> {
        if !self.merge_in_progress(worktree)? {
            return Ok(());
        }
        if self.run_in(worktree, &["merge", "--abort"]).is_ok()
            && !self.merge_in_progress(worktree)?
        {
            return Ok(());
        }
        // Fallback for an index too stale for the graceful path: a hard
        // reset does not depend on the index matching the worktree.
        self.run_in(worktree, &["reset", "--hard"])?;
        // Last resort: if merge state somehow survived the reset, remove the
        // merge state files directly so the next trial merge stages cleanly.
        if self.merge_in_progress(worktree)? {
            let git_dir = self.run_in(worktree, &["rev-parse", "--absolute-git-dir"])?;
            let git_dir = std::path::Path::new(git_dir.trim());
            for name in ["MERGE_HEAD", "MERGE_MSG", "MERGE_MODE"] {
                let _ = std::fs::remove_file(git_dir.join(name));
            }
        }
        Ok(())
    }

    pub fn delete_branch(&self, branch: &str) -> Result<()> {
        validate_branch_name(branch)?;
        self.run(&["branch", "-D", branch])?;
        Ok(())
    }

    /// Delete the remote-tracking ref `refs/remotes/<remote>/<branch>` if it
    /// exists, without contacting the remote. Keeps tracking refs from
    /// accumulating when local branches are cleaned up. `git update-ref -d`
    /// is idempotent, so deleting a ref that does not exist is a no-op.
    pub fn delete_remote_tracking_ref(&self, remote: &str, branch: &str) -> Result<()> {
        let remote = require_simple_token("remote", remote)?;
        validate_branch_name(branch)?;
        let ref_name = format!("refs/remotes/{remote}/{branch}");
        self.run(&["update-ref", "-d", &ref_name])?;
        Ok(())
    }

    /// Delete `branch` on `remote` itself (not just the local tracking ref).
    /// Cleanup uses this so origin does not keep stale task-branch refs after
    /// the run's local branches are deleted. Callers treat failures as
    /// best-effort: a repo without the remote simply has nothing to prune.
    pub fn push_delete_branch(&self, remote: &str, branch: &str) -> Result<()> {
        let remote = require_simple_token("remote", remote)?;
        validate_branch_name(branch)?;
        self.run(&["push", remote, "--delete", branch])?;
        Ok(())
    }

    /// Whether a git remote with this name is configured.
    pub fn has_remote(&self, remote: &str) -> Result<bool> {
        let remote = require_simple_token("remote", remote)?;
        Ok(self.run(&["remote", "get-url", remote]).is_ok())
    }

    /// Unstage files covered by `.gitignore` that are currently in the index,
    /// so generated artifacts (build output, bytecode, caches, logs) stay
    /// untracked. Ignored-but-cached paths are removed from the index and
    /// remain on disk as untracked files. The cancel/cleanup lifecycle calls
    /// this so a run's bookkeeping never leaves a dirty main-worktree index.
    pub fn unstage_ignored(&self, worktree: &Path) -> Result<()> {
        let listing = self.run_in(worktree, &["ls-files", "-i", "-c", "--exclude-standard"])?;
        let paths: Vec<&str> = listing
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        if paths.is_empty() {
            return Ok(());
        }
        // Chunk the removal so a huge ignored set cannot exceed the argument
        // limit of a single git invocation.
        for chunk in paths.chunks(200) {
            let mut args: Vec<String> = vec![
                "rm".into(),
                "--cached".into(),
                "--ignore-unmatch".into(),
                "--".into(),
            ];
            args.extend(chunk.iter().map(|path| (*path).to_owned()));
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            self.run_in(worktree, &refs)?;
        }
        Ok(())
    }

    pub fn branches_with_prefix(&self, prefix: &str) -> Result<Vec<String>> {
        // A prefix may end with '/' ("kongchi/"); strip it for validation.
        validate_branch_name(prefix.trim_end_matches('/'))?;
        let pattern = format!("refs/heads/{prefix}");
        let output = self.run(&["for-each-ref", "--format=%(refname:short)", &pattern])?;
        Ok(output
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect())
    }

    /// Every local branch head in one `git for-each-ref` call, mapped from
    /// branch name to tip sha. Cheaper than one `rev-parse --verify` per
    /// branch when a caller needs many tips at once — the run-list
    /// push-sync check, for example, compares every run branch against its
    /// remote-tracking ref, and a per-branch loop would spawn a git process
    /// for each one.
    pub fn local_branch_heads(&self) -> Result<std::collections::HashMap<String, String>> {
        let output = self.run(&[
            "for-each-ref",
            "--format=%(refname:short)%09%(objectname)",
            "refs/heads",
        ])?;
        Ok(parse_ref_head_lines(&output))
    }

    /// Every remote-tracking head for `remote` in one call, mapped from
    /// branch name (the `<remote>/` prefix stripped) to tip sha. Branches
    /// not yet fetched or pushed to are simply absent from the map.
    pub fn remote_tracking_heads(
        &self,
        remote: &str,
    ) -> Result<std::collections::HashMap<String, String>> {
        let remote = require_simple_token("remote", remote)?;
        let output = self.run(&[
            "for-each-ref",
            "--format=%(refname)%09%(objectname)",
            &format!("refs/remotes/{remote}"),
        ])?;
        let prefix = format!("refs/remotes/{remote}/");
        let mut heads = std::collections::HashMap::new();
        for (reference, sha) in parse_ref_head_lines(&output) {
            if let Some(branch) = reference.strip_prefix(&prefix) {
                if !branch.is_empty() {
                    heads.insert(branch.to_owned(), sha);
                }
            }
        }
        Ok(heads)
    }

    pub fn worktree_paths_for_branch(&self, branch: &str) -> Result<Vec<std::path::PathBuf>> {
        validate_branch_name(branch)?;
        let output = self.run(&["worktree", "list", "--porcelain"])?;
        let target = format!("branch refs/heads/{branch}");
        let mut paths = Vec::new();
        let mut current: Option<std::path::PathBuf> = None;
        for line in output.lines() {
            if let Some(path) = line.strip_prefix("worktree ") {
                current = Some(std::path::PathBuf::from(path));
            } else if line == target {
                if let Some(path) = current.take() {
                    paths.push(path);
                }
            }
        }
        Ok(paths)
    }

    pub fn prune_worktrees(&self) -> Result<()> {
        self.run(&["worktree", "prune"])?;
        Ok(())
    }

    pub fn remove_worktree(&self, path: &Path, force: bool) -> Result<()> {
        let path_text = path.to_string_lossy();
        let mut args = vec!["worktree", "remove"];
        if force {
            args.push("--force");
        }
        args.push(path_text.as_ref());
        self.run(&args)?;
        Ok(())
    }

    pub fn status_porcelain(&self, worktree: &Path) -> Result<String> {
        self.run_in(worktree, &["status", "--porcelain"])
    }

    /// Repository-relative paths tracked in a worktree.
    pub fn list_files(&self, worktree: &Path) -> Result<Vec<String>> {
        Ok(self
            .run_in(worktree, &["ls-files"])?
            .lines()
            .map(str::to_owned)
            .collect())
    }

    /// Repository-relative paths tracked at a revision, in git's sorted
    /// order. Unlike [`Repo::list_files`] this does not need a worktree, so
    /// callers can compare a commit's tree with a working copy.
    pub fn list_files_at(&self, revision: &str) -> Result<Vec<String>> {
        validate_revision(revision)?;
        Ok(self
            .run(&["ls-tree", "-r", "--name-only", revision])?
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(str::to_owned)
            .collect())
    }

    /// Contents of a file at a revision, or `None` when the path does not
    /// exist there. Used to read manifest state across commits (for example
    /// dependency approval diffs) without checking anything out.
    pub fn show_file(&self, revision: &str, path: &str) -> Result<Option<String>> {
        validate_revision(revision)?;
        let listing = self.run(&["ls-tree", "--name-only", revision, "--", path])?;
        if listing.trim().is_empty() {
            return Ok(None);
        }
        Ok(Some(self.run(&["show", &format!("{revision}:{path}")])?))
    }

    pub fn tracked_file_count(&self, worktree: &Path) -> Result<usize> {
        Ok(self
            .run_in(worktree, &["ls-files"])?
            .lines()
            .filter(|line| !line.trim().is_empty())
            .count())
    }

    pub fn commit_file_count(&self, revision: &str) -> Result<usize> {
        validate_revision(revision)?;
        Ok(self
            .run(&["ls-tree", "-r", "--name-only", revision])?
            .lines()
            .filter(|line| !line.trim().is_empty())
            .count())
    }

    pub fn has_tracked_changes(&self, worktree: &Path) -> Result<bool> {
        Ok(!self
            .run_in(worktree, &["status", "--porcelain", "--untracked-files=no"])?
            .trim()
            .is_empty())
    }

    /// Fast-forward a checked-out worktree to a descendant commit, updating
    /// its index and files. Fails rather than creating a merge commit.
    pub fn fast_forward(&self, worktree: &Path, target: &str) -> Result<()> {
        validate_revision(target)?;
        self.run_in(worktree, &["merge", "--ff-only", target])?;
        Ok(())
    }

    pub fn diff_name_status(&self, worktree: &Path, base: &str) -> Result<String> {
        validate_revision(base)?;
        self.run_in(worktree, &["diff", "--name-status", base])
    }

    /// Files with unmerged conflict entries in a worktree.
    pub fn conflicted_files(&self, worktree: &Path) -> Result<Vec<String>> {
        let status = self.status_porcelain(worktree)?;
        Ok(status
            .lines()
            .filter_map(|line| {
                let code = line.get(0..2)?;
                if !matches!(code, "DD" | "AU" | "UD" | "UA" | "DU" | "AA" | "UU") {
                    return None;
                }
                line.get(3..).map(str::to_owned)
            })
            .collect())
    }

    pub fn diff(&self, worktree: &Path, base: &str) -> Result<String> {
        validate_revision(base)?;
        self.run_in(worktree, &["diff", base])
    }

    /// Stage and commit everything in a task worktree.
    pub fn commit_all(&self, worktree: &Path, message: &str, trailers: &str) -> Result<String> {
        remove_agent_temp_dirs(worktree)?;
        self.enforce_file_size_limit(worktree)?;
        if self.status_porcelain(worktree)?.trim().is_empty() {
            return Err(GitError::NothingToCommit);
        }
        self.run_in(worktree, &["add", "-A", "--", "."])?;
        self.run_in(worktree, &["commit", "-m", message, "-m", trailers])?;
        self.head_sha_in(worktree)
    }

    pub fn merge_no_ff(&self, worktree: &Path, branch: &str, message: &str) -> Result<String> {
        validate_branch_name(branch)?;
        self.run_in(worktree, &["merge", "--no-ff", "-m", message, branch])?;
        self.head_sha_in(worktree)
    }

    /// Stage a no-ff merge into the branch checked out at `worktree` *without*
    /// committing it, so the caller can run integration checks against the
    /// merged tree before deciding whether to keep or abort. A clean merge
    /// leaves the result staged in the index; a conflict surfaces as a
    /// non-zero exit with the markers left in the worktree for
    /// [`Repo::merge_abort`] to clean up.
    pub fn merge_stage(&self, worktree: &Path, branch: &str) -> Result<()> {
        self.run_in(worktree, &["merge", "--no-ff", "--no-commit", branch])?;
        Ok(())
    }

    /// Commit whatever is staged in `worktree` (for example a merge staged by
    /// [`Repo::merge_stage`]) with the given message, returning the new head
    /// sha. Untracked scratch left by the checks is not part of the commit.
    pub fn commit_staged(&self, worktree: &Path, message: &str) -> Result<String> {
        self.enforce_file_size_limit(worktree)?;
        self.run_in(worktree, &["commit", "-m", message])?;
        self.head_sha_in(worktree)
    }

    /// Remove paths from the index while keeping the files on disk, so
    /// generated artifacts can be untracked without deleting working
    /// copies. Paths that are not tracked are ignored.
    pub fn rm_cached(&self, worktree: &Path, paths: &[&str]) -> Result<()> {
        if paths.is_empty() {
            return Ok(());
        }
        let mut args = vec!["rm", "--cached", "--quiet", "--ignore-unmatch", "--"];
        args.extend(paths.iter().copied());
        self.run_in(worktree, &args)?;
        Ok(())
    }

    /// Stash the worktree's local changes (tracked and untracked, but not
    /// ignored files) so an operation can proceed on a clean tree. Used to keep
    /// landings from being blocked by transient edits that were never committed.
    pub fn stash_push(&self, worktree: &Path, message: &str) -> Result<()> {
        self.run_in(
            worktree,
            &["stash", "push", "--include-untracked", "-m", message],
        )?;
        Ok(())
    }

    /// Restore the most recent stash into `worktree`, dropping it on success.
    pub fn stash_pop(&self, worktree: &Path) -> Result<()> {
        self.run_in(worktree, &["stash", "pop"])?;
        Ok(())
    }

    /// Drop the most recent stash entry without restoring it. Used when a
    /// fallback path has already committed the stashed changes, so the entry
    /// would otherwise linger in the stash list.
    pub fn stash_drop(&self, worktree: &Path) -> Result<()> {
        self.run_in(worktree, &["stash", "drop"])?;
        Ok(())
    }

    /// Merge `branch` into the branch checked out at `worktree`, always creating
    /// a merge commit (never fast-forwards). `strategy` is a merge strategy
    /// option such as "ours" (prefer the current branch when hunks conflict) or
    /// "theirs" (prefer the incoming branch). Used to land a run whose branch
    /// has diverged from its target, where a fast-forward is not possible.
    pub fn merge_with_strategy(
        &self,
        worktree: &Path,
        branch: &str,
        message: &str,
        strategy: &str,
    ) -> Result<String> {
        validate_branch_name(branch)?;
        validate_merge_strategy(strategy)?;
        self.run_in(
            worktree,
            &["merge", "--no-ff", "-X", strategy, "-m", message, branch],
        )?;
        self.head_sha_in(worktree)
    }

    /// Build a merge commit joining `into` and `from` without a worktree.
    /// `git merge-tree` (with `strategy` resolving conflicting hunks) computes
    /// the merged tree, and `git commit-tree` wraps it with both parents. Used
    /// to land a diverged run when the target branch is not checked out
    /// anywhere; returns the merge commit OID for the caller to point a ref at.
    pub fn create_merge_commit(
        &self,
        into: &str,
        from: &str,
        message: &str,
        strategy: &str,
    ) -> Result<String> {
        validate_revision(into)?;
        validate_revision(from)?;
        validate_merge_strategy(strategy)?;
        let tree = self
            .run(&["merge-tree", "--write-tree", "-X", strategy, into, from])?
            .lines()
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned();
        if tree.is_empty() {
            return Err(GitError::Command("merge-tree produced no tree".to_owned()));
        }
        Ok(self
            .run(&["commit-tree", &tree, "-p", into, "-p", from, "-m", message])?
            .trim()
            .to_owned())
    }

    /// Reject a commit whose changed files exceed the [`Repo::with_max_file_bytes`]
    /// limit. Only the files this commit would change (new or modified, not
    /// git-ignored) are measured, so a repo that already carries a large file is
    /// not blocked by unrelated commits. No-op when no limit is set.
    fn enforce_file_size_limit(&self, worktree: &Path) -> Result<()> {
        let Some(max_bytes) = self.max_file_bytes else {
            return Ok(());
        };
        // `--untracked-files=all` lists every candidate file individually
        // (rather than collapsing untracked directories), and honors
        // .gitignore so ignored scratch never counts toward the limit.
        let status = self.run_in(
            worktree,
            &["status", "--porcelain", "--untracked-files=all"],
        )?;
        let mut oversized = Vec::new();
        for line in status.lines() {
            // Porcelain v1: two status characters, a space, then the path.
            // Renames read "old -> new"; the new path is what lands in git.
            let Some(path_field) = line.get(3..) else {
                continue;
            };
            let path_field = path_field.trim_end();
            if path_field.is_empty() {
                continue;
            }
            let new_path = path_field
                .rsplit(" -> ")
                .next()
                .unwrap_or(path_field)
                .trim()
                .trim_matches('"');
            if new_path.is_empty() {
                continue;
            }
            // A deleted (or vanished) file carries no size; skip it.
            let Ok(meta) = std::fs::metadata(worktree.join(new_path)) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            if meta.len() > max_bytes {
                oversized.push((new_path.to_owned(), meta.len()));
            }
        }
        if oversized.is_empty() {
            return Ok(());
        }
        oversized.sort();
        let detail = oversized
            .iter()
            .map(|(path, bytes)| format!("  {path} ({})", human_bytes(*bytes)))
            .collect::<Vec<_>>()
            .join("\n");
        Err(GitError::FileTooLarge(format!(
            "{} file(s) exceed the {} limit:\n{detail}",
            oversized.len(),
            human_bytes(max_bytes)
        )))
    }

    fn run(&self, args: &[&str]) -> Result<String> {
        self.run_in(&self.root, args)
    }

    fn run_owned(&self, args: &[String]) -> Result<String> {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        self.run(&args)
    }

    fn run_in(&self, directory: &Path, args: &[&str]) -> Result<String> {
        let output = git_command(directory, args)
            .output()
            .map_err(GitError::Io)?;
        check_output(output)
    }
}

/// Format a byte count with human-readable units (binary, 1024-based), e.g.
/// `950 bytes`, `2 KB`, `100 MB`. Keeps the file-size guard message readable
/// for the agent and operator instead of raw byte counts.
fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} bytes");
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{:.0} {}", value, UNITS[unit])
}

/// Remove agent build scratch directories before staging. They are never part
/// of a product change, and a structural removal is more reliable than relying
/// on every agent-created directory matching `.gitignore`.
fn remove_agent_temp_dirs(worktree: &Path) -> Result<()> {
    for entry in std::fs::read_dir(worktree)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(".tmp-") || name == ".cargo-target" {
            std::fs::remove_dir_all(entry.path())?;
        }
    }
    Ok(())
}

/// Reject empty or whitespace-laden values before they reach a git command,
/// so a malformed remote name or URL fails with a clear message instead of a
/// confusing git error.
fn require_simple_token<'a>(field: &str, value: &'a str) -> Result<&'a str> {
    if value.trim().is_empty() {
        return Err(GitError::Command(format!("{field} must not be empty")));
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(GitError::Command(format!(
            "{field} must not contain whitespace"
        )));
    }
    Ok(value)
}

/// Parse `git for-each-ref --format=<name>%09%(objectname)` output into a
/// map from ref name to sha, skipping blank or malformed lines.
fn parse_ref_head_lines(output: &str) -> std::collections::HashMap<String, String> {
    let mut heads = std::collections::HashMap::new();
    for line in output.lines() {
        if let Some((name, sha)) = line.split_once('\t') {
            let name = name.trim();
            let sha = sha.trim();
            if !name.is_empty() && !sha.is_empty() {
                heads.insert(name.to_owned(), sha.to_owned());
            }
        }
    }
    heads
}

fn git_command(directory: &Path, args: &[&str]) -> Command {
    let mut command = Command::new("git");
    command
        .arg("-C")
        .arg(directory)
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "user.name=Kongchi",
            "-c",
            "user.email=kongchi@localhost",
        ])
        .args(args)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", std::env::temp_dir())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "/bin/false")
        .env("LC_ALL", "C");
    command
}

fn parse_diff_entries(output: &str) -> Vec<DiffEntry> {
    output
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('\t');
            let status = fields.next()?.trim();
            if status.is_empty() {
                return None;
            }
            let first = fields.next()?.trim();
            if status.starts_with('R') || status.starts_with('C') {
                let path = fields.next()?.trim();
                if path.is_empty() {
                    return None;
                }
                Some(DiffEntry {
                    status: status.to_owned(),
                    path: path.to_owned(),
                    old_path: Some(first.to_owned()),
                })
            } else {
                Some(DiffEntry {
                    status: status.to_owned(),
                    path: first.to_owned(),
                    old_path: None,
                })
            }
        })
        .collect()
}

fn check_output(output: Output) -> Result<String> {
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let message = if stderr.trim().is_empty() {
        stdout.trim().to_owned()
    } else {
        stderr.trim().to_owned()
    };
    Err(GitError::Command(message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn test_repo() -> (Repo, PathBuf) {
        let dir = std::env::temp_dir().join(format!("kongchi-git-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let status = Command::new("git")
            .args(["init", "-q", "-b", "main"])
            .current_dir(&dir)
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::write(dir.join("README.md"), "# test\n").unwrap();
        let status = Command::new("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "add",
                "README.md",
            ])
            .current_dir(&dir)
            .status()
            .unwrap();
        assert!(status.success());
        let status = Command::new("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-q",
                "-m",
                "initial",
            ])
            .current_dir(&dir)
            .status()
            .unwrap();
        assert!(status.success());
        let repo = Repo::discover(&dir).unwrap();
        (repo, dir)
    }

    #[test]
    fn commit_all_drops_agent_temp_directories() {
        let (repo, dir) = test_repo();
        let worktree = dir.join("wt-temp");
        repo.create_worktree("kongchi/test-temp/wt", &worktree, "main")
            .unwrap();
        std::fs::create_dir_all(worktree.join(".tmp-cargo-home/registry")).unwrap();
        std::fs::write(worktree.join(".tmp-cargo-home/registry/cache"), "cache").unwrap();
        std::fs::write(worktree.join("real.txt"), "real\n").unwrap();
        let sha = repo
            .commit_all(&worktree, "add real", "Kongchi-Task: tsk_temp")
            .unwrap();
        assert!(!worktree.join(".tmp-cargo-home").exists());
        let tree = repo
            .run_in(&worktree, &["ls-tree", "-r", "--name-only", &sha])
            .unwrap();
        assert!(tree.contains("real.txt"));
        assert!(!tree.contains(".tmp-cargo-home"));
        repo.remove_worktree(&worktree, true).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn batched_branch_heads_match_per_branch_lookups() {
        let (repo, dir) = test_repo();
        // Add a task-style branch so there is more than one local head.
        repo.create_worktree("kongchi/run/alpha", &dir.join("wt-alpha"), "main")
            .unwrap();
        let local = repo.local_branch_heads().unwrap();
        assert!(local.contains_key("main"));
        assert!(local.contains_key("kongchi/run/alpha"));
        // The batched map agrees with the per-branch lookup.
        assert_eq!(
            local.get("main").map(String::as_str),
            repo.branch_head("main").ok().as_deref(),
        );
        // No remote is configured in the test repo, so there are no
        // remote-tracking heads.
        assert!(repo.remote_tracking_heads("origin").unwrap().is_empty());
        repo.remove_worktree(&dir.join("wt-alpha"), true).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn commit_all_rejects_files_over_the_size_limit() {
        let (repo, dir) = test_repo();
        // Cap each file at 500 bytes.
        let repo = repo.with_max_file_bytes(500);
        let worktree = dir.join("wt-size");
        repo.create_worktree("kongchi/test/size", &worktree, "main")
            .unwrap();
        // A small file fits and commits cleanly.
        std::fs::write(worktree.join("small.txt"), "x".repeat(100)).unwrap();
        repo.commit_all(&worktree, "add small", "").unwrap();
        // A file over the limit is rejected, naming the offending path.
        std::fs::write(worktree.join("big.bin"), "y".repeat(2000)).unwrap();
        let error = repo.commit_all(&worktree, "add big", "").unwrap_err();
        assert!(
            matches!(error, GitError::FileTooLarge(_)),
            "expected FileTooLarge, got {error:?}"
        );
        let message = error.to_string();
        assert!(message.contains("big.bin"), "{message}");
        assert!(message.contains("500"), "{message}");
        repo.remove_worktree(&worktree, true).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn commit_all_without_a_limit_accepts_any_size() {
        // The default Repo carries no limit, so even a large file commits.
        let (repo, dir) = test_repo();
        let worktree = dir.join("wt-nolimit");
        repo.create_worktree("kongchi/test/nolimit", &worktree, "main")
            .unwrap();
        std::fs::write(worktree.join("huge.bin"), "z".repeat(5_000_000)).unwrap();
        repo.commit_all(&worktree, "add huge", "").unwrap();
        repo.remove_worktree(&worktree, true).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn commit_all_excludes_gitignored_files_from_the_size_limit() {
        let (repo, dir) = test_repo();
        let repo = repo.with_max_file_bytes(500);
        let worktree = dir.join("wt-ignore");
        repo.create_worktree("kongchi/test/ignore", &worktree, "main")
            .unwrap();
        // A large file that git ignores does not count toward the limit, so
        // the commit succeeds even though it would fail if the file were
        // tracked.
        std::fs::write(worktree.join(".gitignore"), "ignored-big.bin\n").unwrap();
        std::fs::write(worktree.join("ignored-big.bin"), "q".repeat(5000)).unwrap();
        std::fs::write(worktree.join("keep.txt"), "keep\n").unwrap();
        repo.commit_all(&worktree, "add tracked", "").unwrap();
        repo.remove_worktree(&worktree, true).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rm_cached_untracks_paths_but_keeps_files_on_disk() {
        let (repo, dir) = test_repo();
        let worktree = dir.join("wt-rm-cached");
        repo.create_worktree("kongchi/test/rm-cached", &worktree, "main")
            .unwrap();
        std::fs::write(worktree.join("keep.txt"), "keep\n").unwrap();
        std::fs::write(worktree.join("gen.pyc"), "bytecode\n").unwrap();
        repo.commit_all(&worktree, "add files", "").unwrap();
        // Untrack the generated file; the never-tracked path is ignored.
        repo.rm_cached(&worktree, &["gen.pyc", "never-tracked.txt"])
            .unwrap();
        let files = repo.list_files(&worktree).unwrap();
        assert!(files.contains(&"keep.txt".to_string()), "{files:?}");
        assert!(!files.contains(&"gen.pyc".to_string()), "{files:?}");
        // The working copy stays on disk.
        assert!(worktree.join("gen.pyc").exists());
        // An empty path list is a no-op, not an error.
        repo.rm_cached(&worktree, &[]).unwrap();
        repo.remove_worktree(&worktree, true).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn reads_files_and_contents_at_a_revision() {
        let (repo, dir) = test_repo();
        // The initial commit tracks README.md only.
        let files = repo.list_files_at("main").unwrap();
        assert_eq!(files, vec!["README.md".to_string()]);
        let readme = repo.show_file("main", "README.md").unwrap();
        assert_eq!(readme.as_deref(), Some("# test\n"));
        // A path that does not exist at the revision reads as None.
        assert_eq!(repo.show_file("main", "Cargo.toml").unwrap(), None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn creates_commits_diffs_and_removes_worktree() {
        let (repo, dir) = test_repo();
        let worktree = dir.join("wt");
        repo.create_worktree("kongchi/test/task-one", &worktree, "main")
            .unwrap();
        assert!(worktree.join("README.md").exists());

        std::fs::write(worktree.join("new.txt"), "hello\n").unwrap();
        let sha = repo
            .commit_all(&worktree, "add new", "Kongchi-Task: tsk_test")
            .unwrap();
        assert_eq!(sha.len(), 40);
        assert!(repo
            .diff_name_status(&worktree, "main")
            .unwrap()
            .contains("new.txt"));
        assert!(repo.diff(&worktree, "main").unwrap().contains("+hello"));

        let run_worktree = dir.join("run-wt");
        repo.ensure_worktree("kongchi/test/integration", &run_worktree, "main")
            .unwrap();
        let run_head = repo
            .merge_no_ff(&run_worktree, "kongchi/test/task-one", "merge task")
            .unwrap();
        assert_eq!(run_head.len(), 40);
        assert!(run_worktree.join("new.txt").exists());

        repo.remove_worktree(&run_worktree, true).unwrap();
        repo.remove_worktree(&worktree, true).unwrap();
        assert!(!worktree.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn merge_stage_then_commit_staged_lands_a_two_parent_merge() {
        let (repo, dir) = test_repo();
        // A feature branch with one commit on top of main.
        let feature = dir.join("feature-wt");
        repo.create_worktree("kongchi/test/feature", &feature, "main")
            .unwrap();
        std::fs::write(feature.join("feature.txt"), "feature\n").unwrap();
        repo.commit_all(&feature, "add feature", "Kongchi-Task: tsk_f")
            .unwrap();

        // The integration worktree tracks a fresh run branch off main.
        let run_wt = dir.join("run-wt");
        repo.ensure_worktree("kongchi/test/integration", &run_wt, "main")
            .unwrap();
        let base_head = repo.head_sha_in(&run_wt).unwrap();

        // Stage the merge without committing: HEAD must not move yet, but the
        // feature's files are present in the staged (uncommitted) tree.
        repo.merge_stage(&run_wt, "kongchi/test/feature").unwrap();
        assert_eq!(repo.head_sha_in(&run_wt).unwrap(), base_head);
        assert!(run_wt.join("feature.txt").exists());

        // Commit the staged merge: HEAD advances to a two-parent merge commit.
        let merge_head = repo.commit_staged(&run_wt, "Merge feature").unwrap();
        assert_ne!(merge_head, base_head);
        let parents = repo.commit_parents(&merge_head).unwrap();
        assert_eq!(parents.len(), 2, "a merge commit must have two parents");
        assert!(run_wt.join("feature.txt").exists());

        repo.remove_worktree(&feature, true).unwrap();
        repo.remove_worktree(&run_wt, true).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn clear_merge_state_recovers_a_mid_merge_worktree() {
        let (repo, dir) = test_repo();
        // The integration worktree tracks a fresh run branch off main.
        let run_wt = dir.join("run-wt");
        repo.ensure_worktree("kongchi/test/integration", &run_wt, "main")
            .unwrap();
        // A diverged branch edits the same file, so the trial merge
        // conflicts and leaves the worktree mid-merge.
        let feature = dir.join("feature-wt");
        repo.create_worktree("kongchi/test/diverged", &feature, "main")
            .unwrap();
        std::fs::write(run_wt.join("app.txt"), "integration side\n").unwrap();
        repo.commit_all(&run_wt, "integration side", "").unwrap();
        std::fs::write(feature.join("app.txt"), "diverged side\n").unwrap();
        repo.commit_all(&feature, "diverged side", "").unwrap();
        let _ = repo.merge_stage(&run_wt, "kongchi/test/diverged");
        assert!(repo.merge_in_progress(&run_wt).unwrap());

        repo.clear_merge_state(&run_wt).unwrap();
        assert!(!repo.merge_in_progress(&run_wt).unwrap());
        // The recovered worktree accepts a fresh trial merge.
        let _ = repo.merge_stage(&run_wt, "kongchi/test/diverged");
        assert!(repo.merge_in_progress(&run_wt).unwrap());

        repo.remove_worktree(&feature, true).unwrap();
        repo.remove_worktree(&run_wt, true).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn clear_merge_state_tolerates_uncommitted_edits_mid_merge() {
        let (repo, dir) = test_repo();
        let run_wt = dir.join("run-wt");
        repo.ensure_worktree("kongchi/test/dirty-clear", &run_wt, "main")
            .unwrap();
        let feature = dir.join("feature-wt");
        repo.create_worktree("kongchi/test/dirty-feature", &feature, "main")
            .unwrap();
        std::fs::write(feature.join("app.txt"), "feature side\n").unwrap();
        repo.commit_all(&feature, "feature side", "").unwrap();
        // Stage a merge, then dirty the worktree the way checks do: reformat
        // a tracked file and leave scratch behind, without committing.
        let _ = repo.merge_stage(&run_wt, "kongchi/test/dirty-feature");
        std::fs::write(run_wt.join("README.md"), "reformatted by a check\n").unwrap();
        std::fs::write(run_wt.join("scratch.txt"), "transient\n").unwrap();

        repo.clear_merge_state(&run_wt).unwrap();
        assert!(!repo.merge_in_progress(&run_wt).unwrap());

        repo.remove_worktree(&feature, true).unwrap();
        repo.remove_worktree(&run_wt, true).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn clear_merge_state_is_a_noop_without_a_merge() {
        let (repo, dir) = test_repo();
        let run_wt = dir.join("run-wt");
        repo.ensure_worktree("kongchi/test/no-merge", &run_wt, "main")
            .unwrap();
        assert!(!repo.merge_in_progress(&run_wt).unwrap());

        repo.clear_merge_state(&run_wt).unwrap();
        assert!(!repo.merge_in_progress(&run_wt).unwrap());

        repo.remove_worktree(&run_wt, true).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn reads_branches_logs_and_commit_diffs() {
        let (repo, dir) = test_repo();
        let worktree = dir.join("wt-read");
        repo.create_worktree("kongchi/read-test/files", &worktree, "main")
            .unwrap();
        std::fs::write(worktree.join("new.txt"), "hello\n").unwrap();
        let sha = repo
            .commit_all(&worktree, "add new", "Kongchi-Task: tsk_read")
            .unwrap();

        let branches = repo.branches().unwrap();
        assert!(branches
            .iter()
            .any(|branch| branch.name == "kongchi/read-test/files"));
        let commits = repo.log_commits(20).unwrap();
        assert!(commits.iter().any(|commit| commit.sha == sha));
        assert!(repo.commit_diff(&sha, None).unwrap().contains("+hello"));
        assert!(repo
            .commit_files(&sha)
            .unwrap()
            .iter()
            .any(|entry| entry.path == "new.txt"));
        assert!(repo.resolve_commit(&sha).unwrap() == sha);
        assert!(repo.resolve_commit("not-a-commit").is_err());

        repo.remove_worktree(&worktree, true).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn no_op_commit_is_rejected() {
        let (repo, dir) = test_repo();
        let worktree = dir.join("wt2");
        repo.create_worktree("kongchi/test2/wt", &worktree, "main")
            .unwrap();
        assert!(matches!(
            repo.commit_all(&worktree, "nothing", ""),
            Err(GitError::NothingToCommit)
        ));
        repo.remove_worktree(&worktree, true).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn branch_names_are_validated_for_option_and_ref_safety() {
        // Command/path-injection hardening: argv-style spawning already
        // blocks shell injection; these rules additionally reject names
        // git would misparse as options or refs.
        assert!(validate_branch_name("main").is_ok());
        assert!(validate_branch_name("kongchi/fix-login-bug/integration").is_ok());
        assert!(validate_branch_name("feature/v2.1-rc_1").is_ok());
        assert!(validate_branch_name("").is_err());
        assert!(validate_branch_name("-force").is_err());
        assert!(validate_branch_name("/leading").is_err());
        assert!(validate_branch_name("trailing/").is_err());
        assert!(validate_branch_name("ends.with.dot.").is_err());
        assert!(validate_branch_name("name.lock").is_err());
        assert!(validate_branch_name("with space").is_err());
        assert!(validate_branch_name("feature/../x").is_err());
        assert!(validate_branch_name("weird~char").is_err());
        assert!(validate_branch_name("a..b").is_err());
        assert!(validate_branch_name("x@{y}").is_err());
        assert!(validate_branch_name("//double//").is_err());
        assert!(validate_branch_name(&"x".repeat(256)).is_err());
    }

    #[test]
    fn revisions_are_validated_for_option_safety() {
        assert!(validate_revision("HEAD").is_ok());
        assert!(validate_revision("main~2..feature").is_ok());
        assert!(validate_revision(&"a".repeat(40)).is_ok());
        assert!(validate_revision("").is_err());
        assert!(validate_revision("--force").is_err());
        assert!(validate_revision("has space").is_err());
        assert!(validate_revision("ctrl\u{1}char").is_err());
        assert!(validate_revision(&"r".repeat(256)).is_err());
    }

    #[test]
    fn merge_strategies_are_single_words() {
        assert!(validate_merge_strategy("ours").is_ok());
        assert!(validate_merge_strategy("theirs").is_ok());
        assert!(validate_merge_strategy("").is_err());
        assert!(validate_merge_strategy("ours -X patience").is_err());
        assert!(validate_merge_strategy(&"s".repeat(65)).is_err());
    }

    #[test]
    fn entry_points_reject_bad_branches_and_revisions_before_running_git() {
        // The validators are applied inside the Repo methods; bad input
        // must fail fast with a clear error (no git invocation needed).
        let (repo, dir) = test_repo();
        let error = repo.branch_head("-force").unwrap_err();
        assert!(error.to_string().contains("invalid branch name"), "{error}");
        let error = repo
            .create_worktree("", &dir.join("wt-bad"), "main")
            .unwrap_err();
        assert!(error.to_string().contains("invalid branch name"), "{error}");
        let error = repo
            .create_worktree("ok-branch", &dir.join("wt-bad2"), "--base")
            .unwrap_err();
        assert!(error.to_string().contains("invalid revision"), "{error}");
        let error = repo.diff_files_between("main", "--bogus").unwrap_err();
        assert!(error.to_string().contains("invalid revision"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn init_creates_a_git_repository_in_a_new_folder() {
        let dir = std::env::temp_dir().join(format!("kongchi-git-init-{}", Uuid::new_v4()));
        let target = dir.join("nested").join("project");
        let repo = Repo::init(&target, "main").unwrap();
        assert!(target.join(".git").is_dir());
        assert_eq!(repo.current_branch().unwrap(), "main");
        // Initializing the same folder again is safe and keeps the branch.
        let again = Repo::init(&target, "trunk").unwrap();
        assert_eq!(again.current_branch().unwrap(), "main");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn set_remote_adds_and_updates_without_duplicates() {
        let (repo, dir) = test_repo();
        repo.set_remote("origin", "git@github.com:example/repo.git")
            .unwrap();
        assert_eq!(
            repo.run(&["remote", "get-url", "origin"]).unwrap().trim(),
            "git@github.com:example/repo.git"
        );
        // Setting the same remote again updates the URL instead of failing.
        repo.set_remote("origin", "https://github.com/example/repo.git")
            .unwrap();
        assert_eq!(
            repo.run(&["remote", "get-url", "origin"]).unwrap().trim(),
            "https://github.com/example/repo.git"
        );
        // Whitespace-laden values are rejected before they reach git.
        assert!(repo.set_remote("or ign", "url").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn push_sends_named_branches_to_the_remote() {
        let dir = std::env::temp_dir().join(format!("kongchi-git-push-{}", Uuid::new_v4()));
        let origin = dir.join("origin.git");
        let work = dir.join("work");
        std::fs::create_dir_all(&work).unwrap();
        // A bare repository stands in for the GitHub remote; a file:// URL
        // exercises the same push plumbing without network or SSH.
        let status = Command::new("git")
            .args(["init", "-q", "--bare", "-b", "main"])
            .arg(&origin)
            .status()
            .unwrap();
        assert!(status.success());
        let repo = Repo::init(&work, "main").unwrap();
        std::fs::write(work.join("README.md"), "# push test\n").unwrap();
        let status = Command::new("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "add",
                "README.md",
            ])
            .current_dir(&work)
            .status()
            .unwrap();
        assert!(status.success());
        let status = Command::new("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-q",
                "-m",
                "initial",
            ])
            .current_dir(&work)
            .status()
            .unwrap();
        assert!(status.success());
        repo.run(&["branch", "kongchi/test1/integration"]).unwrap();
        repo.set_remote("origin", &origin.to_string_lossy())
            .unwrap();
        assert_eq!(
            repo.remote_url("origin").unwrap(),
            origin.to_string_lossy().to_string()
        );

        // The SSH command env is accepted even when the transport ignores it.
        let output = repo
            .push(
                "origin",
                &["main".to_string(), "kongchi/test1/integration".to_string()],
                Some("true"),
            )
            .unwrap();
        assert!(
            output.contains("main") || output.contains("test1"),
            "push output: {output}"
        );
        let remote_branches = repo
            .run_in(&origin, &["branch", "--format=%(refname:short)"])
            .unwrap();
        assert!(
            remote_branches.contains("kongchi/test1/integration"),
            "origin branches: {remote_branches}"
        );
        assert!(
            remote_branches.contains("main"),
            "origin branches: {remote_branches}"
        );

        // An empty branch list is rejected before git runs.
        assert!(repo.push("origin", &[], None).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
