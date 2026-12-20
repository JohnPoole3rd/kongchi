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
}

pub type Result<T> = std::result::Result<T, GitError>;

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
        Ok(Self { root })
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
                    GitError::Command(_) => {
                        Ok(self
                            .run(&["symbolic-ref", "--short", "HEAD"])?
                            .trim()
                            .to_owned())
                    }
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
        let output = self.run(&["diff", "--name-status", from, to])?;
        Ok(parse_diff_entries(&output))
    }

    pub fn diff_between(&self, from: &str, to: &str, path: Option<&str>) -> Result<String> {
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
        let reference = format!("refs/heads/{branch}");
        self.run(&["update-ref", &reference, new, old])?;
        Ok(())
    }

    /// Whether `ancestor` is an ancestor of `descendant` (or the same commit).
    /// Landing uses this to refuse rewinding a target branch that moved while
    /// a run was in flight.
    pub fn is_ancestor(&self, ancestor: &str, descendant: &str) -> Result<bool> {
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
        let reference = format!("refs/heads/{branch}");
        let output = git_command(&self.root, &["show-ref", "--verify", "--quiet", &reference])
            .output()
            .map_err(GitError::Io)?;
        Ok(output.status.success())
    }

    /// Attach an existing branch to a worktree, or create the branch if needed.
    pub fn ensure_worktree(&self, branch: &str, path: &Path, base: &str) -> Result<()> {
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

    pub fn delete_branch(&self, branch: &str) -> Result<()> {
        self.run(&["branch", "-D", branch])?;
        Ok(())
    }

    pub fn branches_with_prefix(&self, prefix: &str) -> Result<Vec<String>> {
        let pattern = format!("refs/heads/{prefix}");
        let output = self.run(&["for-each-ref", "--format=%(refname:short)", &pattern])?;
        Ok(output
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect())
    }

    pub fn worktree_paths_for_branch(&self, branch: &str) -> Result<Vec<std::path::PathBuf>> {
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
        self.run_in(worktree, &["merge", "--ff-only", target])?;
        Ok(())
    }

    pub fn diff_name_status(&self, worktree: &Path, base: &str) -> Result<String> {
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
        self.run_in(worktree, &["diff", base])
    }

    /// Stage and commit everything in a task worktree.
    pub fn commit_all(&self, worktree: &Path, message: &str, trailers: &str) -> Result<String> {
        remove_agent_temp_dirs(worktree)?;
        if self.status_porcelain(worktree)?.trim().is_empty() {
            return Err(GitError::NothingToCommit);
        }
        self.run_in(worktree, &["add", "-A", "--", "."])?;
        self.run_in(worktree, &["commit", "-m", message, "-m", trailers])?;
        self.head_sha_in(worktree)
    }

    pub fn merge_no_ff(&self, worktree: &Path, branch: &str, message: &str) -> Result<String> {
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
        self.run_in(worktree, &["commit", "-m", message])?;
        self.head_sha_in(worktree)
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
        repo.create_worktree("kongchi/test-temp", &worktree, "main")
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
        repo.create_worktree("kongchi/test", &worktree, "main")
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
        repo.ensure_worktree("kongchi/run/test", &run_worktree, "main")
            .unwrap();
        let run_head = repo
            .merge_no_ff(&run_worktree, "kongchi/test", "merge task")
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
        repo.create_worktree("kongchi/feature", &feature, "main").unwrap();
        std::fs::write(feature.join("feature.txt"), "feature\n").unwrap();
        repo.commit_all(&feature, "add feature", "Kongchi-Task: tsk_f").unwrap();

        // The integration worktree tracks a fresh run branch off main.
        let run_wt = dir.join("run-wt");
        repo.ensure_worktree("kongchi/run/test", &run_wt, "main").unwrap();
        let base_head = repo.head_sha_in(&run_wt).unwrap();

        // Stage the merge without committing: HEAD must not move yet, but the
        // feature's files are present in the staged (uncommitted) tree.
        repo.merge_stage(&run_wt, "kongchi/feature").unwrap();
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
    fn reads_branches_logs_and_commit_diffs() {
        let (repo, dir) = test_repo();
        let worktree = dir.join("wt-read");
        repo.create_worktree("kongchi/read-test", &worktree, "main")
            .unwrap();
        std::fs::write(worktree.join("new.txt"), "hello\n").unwrap();
        let sha = repo
            .commit_all(&worktree, "add new", "Kongchi-Task: tsk_read")
            .unwrap();

        let branches = repo.branches().unwrap();
        assert!(branches
            .iter()
            .any(|branch| branch.name == "kongchi/read-test"));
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
        repo.create_worktree("kongchi/test2", &worktree, "main")
            .unwrap();
        assert!(matches!(
            repo.commit_all(&worktree, "nothing", ""),
            Err(GitError::NothingToCommit)
        ));
        repo.remove_worktree(&worktree, true).unwrap();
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
        repo.set_remote("origin", "git@github.com:example/repo.git").unwrap();
        assert_eq!(
            repo.run(&["remote", "get-url", "origin"]).unwrap().trim(),
            "git@github.com:example/repo.git"
        );
        // Setting the same remote again updates the URL instead of failing.
        repo.set_remote("origin", "https://github.com/example/repo.git").unwrap();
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
        repo.run(&["branch", "kongchi/run/test1"]).unwrap();
        repo.set_remote("origin", &origin.to_string_lossy()).unwrap();
        assert_eq!(
            repo.remote_url("origin").unwrap(),
            origin.to_string_lossy().to_string()
        );

        // The SSH command env is accepted even when the transport ignores it.
        let output = repo
            .push(
                "origin",
                &["main".to_string(), "kongchi/run/test1".to_string()],
                Some("true"),
            )
            .unwrap();
        assert!(output.contains("main") || output.contains("test1"), "push output: {output}");
        let remote_branches = repo
            .run_in(&origin, &["branch", "--format=%(refname:short)"])
            .unwrap();
        assert!(remote_branches.contains("kongchi/run/test1"), "origin branches: {remote_branches}");
        assert!(remote_branches.contains("main"), "origin branches: {remote_branches}");

        // An empty branch list is rejected before git runs.
        assert!(repo.push("origin", &[], None).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
