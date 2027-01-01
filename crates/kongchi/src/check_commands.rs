//! Repository check declarations. The tracked `kongchi_checks.toml` at the
//! repo root is the source of repo-level checks: agents author it as part of
//! their task (so it travels with the branch), and the daemon reads it from
//! the worktree being verified, filtering checks by the changeset's scope.
//!
//! The caller owns fail-closed policy: an empty result means "no checks
//! declared" and must be surfaced as a blocking, actionable message rather
//! than treated as a passing verification on its own.

/// Bounds for declared checks, mirroring the task-check limits so a malformed
/// file cannot blow up prompts or the build queue.
const MAX_CHECK_COMMAND_CHARS: usize = 500;
const MAX_REPO_CHECKS: usize = 32;

/// One check declared in a repository's tracked `kongchi_checks.toml`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct RepoCheck {
    /// The command to run (e.g. `cargo test --workspace`).
    pub command: String,
    /// Optional repository-relative scope. When set, the check only runs when
    /// the changeset touches a file inside this path (a directory prefix or an
    /// exact file). When absent, the check always runs.
    #[serde(default)]
    pub path: Option<String>,
    /// Optional human-readable label (documentation only; not used to run).
    #[serde(default)]
    pub name: Option<String>,
}

/// The shape of `kongchi_checks.toml`: a list of `[[check]]` tables.
#[derive(Debug, Default, serde::Deserialize)]
pub struct KongchiChecks {
    #[serde(rename = "check", default)]
    pub checks: Vec<RepoCheck>,
}

/// Build ecosystem a check command belongs to. The shared build cache keys
/// its dependency directories and offline environment variables on this, so
/// one uniform queue can serve every language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ecosystem {
    Cargo,
    Npm,
    Pip,
    Go,
    Bundle,
}

/// Classify a check command by its leading program. Returns `None` for
/// commands the build cache does not manage (e.g. a bare `make`), which then
/// run without cache environment injection.
pub fn ecosystem_for_command(command: &str) -> Option<Ecosystem> {
    let program = command.split_whitespace().next()?;
    let program = program.rsplit(['/', '\\']).next().unwrap_or(program);
    match program {
        "cargo" => Some(Ecosystem::Cargo),
        "npm" | "yarn" | "pnpm" | "node" => Some(Ecosystem::Npm),
        "pip" | "pytest" | "python" | "python3" | "uv" | "uvx" => Some(Ecosystem::Pip),
        "go" => Some(Ecosystem::Go),
        "bundle" | "rspec" | "ruby" => Some(Ecosystem::Bundle),
        _ => None,
    }
}

/// The one-time, networked warm command that fetches a repo's dependencies
/// into the shared cache. `None` when the ecosystem needs no explicit warm
/// step (its offline environment still applies).
///
/// The Pip warm uses `uv sync`, which is hermetic: it creates its own
/// virtualenv and resolves from `pyproject.toml`, so externally-managed
/// (PEP 668) interpreters such as Nix-managed Python are a non-issue and no
/// `--break-system-packages`-style flag is needed.
pub fn warm_command(ecosystem: Ecosystem) -> Option<&'static str> {
    match ecosystem {
        Ecosystem::Cargo => Some("cargo fetch"),
        Ecosystem::Npm => Some("npm install --ignore-scripts --no-audit --no-fund"),
        Ecosystem::Pip => Some("uv sync"),
        Ecosystem::Go => Some("go mod download"),
        Ecosystem::Bundle => Some("bundle install"),
    }
}

/// Parse the text of a `kongchi_checks.toml` file into check declarations.
///
/// Pure: no filesystem, environment, clock, network, or process access. Each
/// `[[check]]` entry is validated (non-empty command under the size bound, no
/// control characters, repository-relative scope) and deduplicated by command.
/// A file with no `[[check]]` tables yields an empty list, which the caller
/// treats as "no checks declared" and surfaces as a blocking, actionable
/// message. A malformed file is an `Err` (fail closed) so the agent fixes it
/// rather than silently losing verification.
pub fn parse_kongchi_checks(text: &str) -> Result<Vec<RepoCheck>, String> {
    let parsed: KongchiChecks =
        toml::from_str(text).map_err(|error| format!("invalid kongchi_checks.toml: {error}"))?;
    let mut checks: Vec<RepoCheck> = Vec::new();
    for check in parsed.checks {
        let command = check.command.trim();
        if command.is_empty() {
            return Err(
                "kongchi_checks.toml: every [[check]] needs a non-empty `command`".to_string(),
            );
        }
        if command.chars().count() > MAX_CHECK_COMMAND_CHARS {
            return Err(format!(
                "kongchi_checks.toml: check command must be {MAX_CHECK_COMMAND_CHARS} characters or fewer"
            ));
        }
        if command.chars().any(char::is_control) {
            return Err(
                "kongchi_checks.toml: check command must not contain control characters"
                    .to_string(),
            );
        }
        let path = match check.path.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(scope) => {
                if scope.starts_with('/') {
                    return Err(
                        "kongchi_checks.toml: [[check]] `path` scope must be repository-relative"
                            .to_string(),
                    );
                }
                if scope.chars().any(char::is_control) {
                    return Err(
                        "kongchi_checks.toml: [[check]] `path` scope must not contain control characters"
                            .to_string(),
                    );
                }
                Some(scope.trim_end_matches('/').to_string())
            }
        };
        if checks
            .iter()
            .any(|existing: &RepoCheck| existing.command == command)
        {
            continue;
        }
        checks.push(RepoCheck {
            command: command.to_string(),
            path,
            name: check
                .name
                .map(|name| name.trim().to_string())
                .filter(|name| !name.is_empty()),
        });
    }
    if checks.len() > MAX_REPO_CHECKS {
        return Err(format!(
            "kongchi_checks.toml: at most {MAX_REPO_CHECKS} checks per repository"
        ));
    }
    Ok(checks)
}

/// Whether a changed file falls within a check's scope. `scope` is a
/// repository-relative path (directory prefix or exact file); `file` is a
/// changed repository-relative path. Both are normalized to `/` separators,
/// with a leading `./` and trailing `/` trimmed. A `None` scope matches
/// everything (the check is repo-wide). Pure.
pub fn file_in_scope(scope: Option<&str>, file: &str) -> bool {
    let Some(scope) = scope else {
        return true;
    };
    let normalize = |path: &str| -> String {
        path.replace('\\', "/")
            .trim_start_matches("./")
            .trim_end_matches('/')
            .to_string()
    };
    let scope = normalize(scope);
    if scope.is_empty() {
        return true;
    }
    let file = normalize(file);
    file == scope || file.starts_with(format!("{scope}/").as_str())
}

/// Select the check commands that apply to a changeset, in declaration order.
///
/// A check with no `path` scope always applies; a scoped check applies when at
/// least one changed file falls within its scope. When the changeset is empty
/// (scope unknown), every declared check applies (fail closed). Duplicate
/// commands are deduplicated. Pure: no filesystem or environment access.
pub fn checks_for_changeset(checks: &[RepoCheck], changed: &[String]) -> Vec<String> {
    let mut commands: Vec<String> = Vec::new();
    for check in checks {
        let command = check.command.trim();
        if command.is_empty() {
            continue;
        }
        let applies = if changed.is_empty() {
            true
        } else {
            check
                .path
                .as_deref()
                .map(|scope| changed.iter().any(|file| file_in_scope(Some(scope), file)))
                .unwrap_or(true)
        };
        if applies && !commands.iter().any(|existing| existing == command) {
            commands.push(command.to_string());
        }
    }
    commands
}

/// Read and parse the repository's tracked `kongchi_checks.toml` from `root`.
///
/// A missing file is not an error: it means "no checks declared", which the
/// caller surfaces as a blocking, actionable message to the agent. A malformed
/// file is an `Err` (fail closed) so the agent fixes it rather than silently
/// losing verification. The worktree being verified is the root, so branch-
/// specific checks are honored.
pub fn read_kongchi_checks(root: &std::path::Path) -> Result<Vec<RepoCheck>, String> {
    let path = root.join("kongchi_checks.toml");
    match std::fs::read_to_string(&path) {
        Ok(text) => parse_kongchi_checks(&text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(format!("reading {}: {error}", path.display())),
    }
}

/// Merge check sources into one ordered verification list.
///
/// Sources are given most-specific first (task, then file-declared from
/// `kongchi_checks.toml`). The result keeps first-seen order and deduplicates only on
/// exact string equality after trimming: near-duplicates such as `pytest`
/// and `pytest tests/` both survive, which is harmless because checks are
/// idempotent, and avoids silently dropping an intentionally scoped check.
/// Empty or whitespace-only entries are skipped.
///
/// This function is pure: it performs no filesystem, environment, clock,
/// network, or process access.
pub fn union_checks(sources: Vec<Vec<String>>) -> Vec<String> {
    let mut checks: Vec<String> = Vec::new();
    for source in sources {
        for command in source {
            let command = command.trim();
            if command.is_empty() {
                continue;
            }
            if !checks.iter().any(|existing| existing == command) {
                checks.push(command.to_owned());
            }
        }
    }
    checks
}

#[cfg(test)]
mod tests {
    use super::{checks_for_changeset, file_in_scope, parse_kongchi_checks, RepoCheck};

    fn changed(paths: &[&str]) -> Vec<String> {
        paths.iter().map(|path| path.to_string()).collect()
    }

    #[test]
    fn parse_accepts_scoped_and_unscoped_checks() {
        let text = r#"
[[check]]
command = "cargo test --workspace"

[[check]]
command = "cargo test -p quasi-mir"
path = "crates/quasi-mir"
name = "MIR tests"
"#;
        let checks = parse_kongchi_checks(text).expect("valid");
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[0].command, "cargo test --workspace");
        assert_eq!(checks[0].path, None);
        assert_eq!(checks[1].command, "cargo test -p quasi-mir");
        assert_eq!(checks[1].path.as_deref(), Some("crates/quasi-mir"));
        assert_eq!(checks[1].name.as_deref(), Some("MIR tests"));
    }

    #[test]
    fn parse_empty_file_yields_no_checks() {
        assert!(parse_kongchi_checks("").expect("empty").is_empty());
        assert!(parse_kongchi_checks("# just a comment\n")
            .expect("comment")
            .is_empty());
    }

    #[test]
    fn parse_deduplicates_by_command() {
        let text = r#"
[[check]]
command = "cargo test"

[[check]]
command = "cargo test"
path = "crates/other"
"#;
        let checks = parse_kongchi_checks(text).expect("valid");
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].command, "cargo test");
    }

    #[test]
    fn parse_trims_scope_and_strips_trailing_slash() {
        let text = r#"
[[check]]
command = "cargo test"
path = " crates/quasi-mir/ "
"#;
        let checks = parse_kongchi_checks(text).expect("valid");
        assert_eq!(checks[0].path.as_deref(), Some("crates/quasi-mir"));
    }

    #[test]
    fn parse_rejects_missing_command() {
        let text = r#"
[[check]]
path = "crates/quasi-mir"
"#;
        assert!(parse_kongchi_checks(text).is_err());
    }

    #[test]
    fn parse_rejects_absolute_scope() {
        let text = r#"
[[check]]
command = "cargo test"
path = "/crates/quasi-mir"
"#;
        assert!(parse_kongchi_checks(text).is_err());
    }

    #[test]
    fn parse_rejects_malformed_toml() {
        assert!(parse_kongchi_checks("this is not = valid [ toml").is_err());
    }

    #[test]
    fn file_in_scope_matches_prefix_and_exact() {
        // No scope: everything matches.
        assert!(file_in_scope(None, "anything/at/all.rs"));
        // Directory prefix.
        assert!(file_in_scope(
            Some("crates/quasi-mir"),
            "crates/quasi-mir/src/lib.rs"
        ));
        // Exact file.
        assert!(file_in_scope(Some("README.md"), "README.md"));
        // Outside the scope.
        assert!(!file_in_scope(
            Some("crates/quasi-mir"),
            "crates/quasi-parse/src/lib.rs"
        ));
        // A sibling directory sharing the prefix is not a match.
        assert!(!file_in_scope(
            Some("crates/quasi-mir"),
            "crates/quasi-mirror/src/lib.rs"
        ));
    }

    #[test]
    fn file_in_scope_normalizes_separators_and_edges() {
        assert!(file_in_scope(
            Some("crates\\quasi-mir"),
            "crates/quasi-mir/src/lib.rs"
        ));
        assert!(file_in_scope(
            Some("./crates/quasi-mir"),
            "crates/quasi-mir/src/lib.rs"
        ));
        assert!(file_in_scope(
            Some("crates/quasi-mir/"),
            "crates/quasi-mir/src/lib.rs"
        ));
    }

    #[test]
    fn checks_for_changeset_applies_scoped_checks_by_touched_files() {
        let checks = vec![
            RepoCheck {
                command: "cargo test --workspace".into(),
                path: None,
                name: None,
            },
            RepoCheck {
                command: "cargo test -p quasi-mir".into(),
                path: Some("crates/quasi-mir".into()),
                name: None,
            },
        ];
        // A changeset touching only MIR runs both the repo-wide and scoped check.
        let mir = checks_for_changeset(&checks, &changed(&["crates/quasi-mir/src/lib.rs"]));
        assert_eq!(
            mir,
            vec!["cargo test --workspace", "cargo test -p quasi-mir"]
        );
        // A changeset touching only parse runs just the repo-wide check.
        let parse = checks_for_changeset(&checks, &changed(&["crates/quasi-parse/src/lib.rs"]));
        assert_eq!(parse, vec!["cargo test --workspace"]);
    }

    #[test]
    fn checks_for_changeset_with_empty_changeset_runs_everything() {
        // Fail closed: with no changeset information, every declared check runs.
        let checks = vec![
            RepoCheck {
                command: "cargo test".into(),
                path: Some("crates/quasi-mir".into()),
                name: None,
            },
            RepoCheck {
                command: "npm test".into(),
                path: None,
                name: None,
            },
        ];
        let selected = checks_for_changeset(&checks, &[]);
        assert_eq!(selected, vec!["cargo test", "npm test"]);
    }

    #[test]
    fn classifies_ecosystem_by_leading_program() {
        use super::Ecosystem::*;
        assert_eq!(
            super::ecosystem_for_command("cargo test --workspace"),
            Some(Cargo)
        );
        assert_eq!(super::ecosystem_for_command("npm test"), Some(Npm));
        assert_eq!(super::ecosystem_for_command("yarn test"), Some(Npm));
        assert_eq!(super::ecosystem_for_command("pytest"), Some(Pip));
        assert_eq!(super::ecosystem_for_command("python3 -m pytest"), Some(Pip));
        assert_eq!(super::ecosystem_for_command("uv run pytest"), Some(Pip));
        assert_eq!(
            super::ecosystem_for_command("uv run python -m unittest discover -v"),
            Some(Pip)
        );
        assert_eq!(super::ecosystem_for_command("go test ./..."), Some(Go));
        assert_eq!(
            super::ecosystem_for_command("bundle exec rspec"),
            Some(Bundle)
        );
        assert_eq!(super::ecosystem_for_command("rspec"), Some(Bundle));
        // Unknown programs get no cache management.
        assert_eq!(super::ecosystem_for_command("make check"), None);
        assert_eq!(super::ecosystem_for_command(""), None);
    }

    #[test]
    fn union_checks_keeps_order_and_deduplicates_exact_matches_only() {
        // Task checks come first, then configured, then detected; every
        // source contributes and all must run (the caller treats a failing
        // member as a failed verification).
        let checks = super::union_checks(vec![
            vec![
                "python -m unittest discover -s tests".to_owned(),
                "pytest".to_owned(),
            ],
            vec![" pytest ".to_owned()], // exact match after trim: dedup
            vec![
                "pytest tests/".to_owned(), // near-duplicate: both survive
                String::new(),              // empty: skipped
                "cargo test --workspace".to_owned(),
            ],
        ]);
        assert_eq!(
            checks,
            vec![
                "python -m unittest discover -s tests".to_owned(),
                "pytest".to_owned(),
                "pytest tests/".to_owned(),
                "cargo test --workspace".to_owned(),
            ]
        );
    }

    #[test]
    fn union_checks_of_empty_sources_is_empty() {
        assert!(super::union_checks(vec![vec![], vec![], vec![]]).is_empty());
        assert!(super::union_checks(vec![vec!["  ".to_owned()]]).is_empty());
    }

    #[test]
    fn every_ecosystem_has_a_warm_command() {
        use super::Ecosystem::*;
        for ecosystem in [Cargo, Npm, Pip, Go, Bundle] {
            let command = super::warm_command(ecosystem).expect("warm command");
            assert!(!command.is_empty(), "{ecosystem:?}");
            // The warm command's leading program must classify back to the
            // same ecosystem, so warm and build stay consistent.
            assert_eq!(
                super::ecosystem_for_command(command),
                Some(ecosystem),
                "warm command {command:?} for {ecosystem:?}"
            );
        }
    }
}
