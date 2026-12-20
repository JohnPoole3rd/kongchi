//! Pure check-command autodetection from repository paths.
//!
//! The caller owns fail-closed policy. An empty result only means "no marker
//! was recognized" and must never be treated as a passing check by itself.

/// Marker filename and the command it suggests, in deterministic precedence
/// order. The order is part of the helper's contract because it fixes the
/// output order independently of input order.
const MARKERS: &[(&str, &str)] = &[
    ("Cargo.toml", "cargo test --workspace"),
    ("package.json", "npm test"),
    ("pyproject.toml", "uv run python -m unittest discover -v"),
    ("setup.py", "uv run python -m unittest discover -v"),
    ("go.mod", "go test ./..."),
    ("Gemfile", "bundle exec rspec"),
];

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

/// Detect check commands from repository-relative or absolute `paths`.
///
/// Matching uses the exact final path component (basename). It is
/// case-sensitive and works at any depth. Both `/` and `\` are accepted as
/// separators, so callers do not need to normalize Windows-style paths.
///
/// This function is pure: it performs no filesystem, environment, clock,
/// network, or process access. The result is deduplicated and ordered by
/// [`MARKERS`], so it is stable across input order and duplicate paths.
///
/// A Python project gets a hermetic stdlib unittest discovery check under
/// `uv run` — no third-party packages are required, so it works even on
/// loopback-only networks. The discovery root is refined by the test
/// layout: a `tests/` directory is discovered from there, root-level test
/// files use the default discovery root. The check never touches host Python.
///
/// An empty vector means no marker was recognized. The caller is responsible
/// for fail-closed handling of that case.
pub fn detect_check_commands(paths: &[&str]) -> Vec<String> {
    let mut commands = Vec::new();

    for (marker, command) in MARKERS {
        let marker_present = paths.iter().any(|path| file_name(path) == Some(*marker));
        if marker_present && !commands.iter().any(|existing| existing == command) {
            commands.push((*command).to_string());
        }
    }

    // Refine the Python check with layout-aware stdlib unittest discovery so
    // it is hermetic (no third-party packages) and never leaks into host
    // Python. Test files under a `tests/` directory are discovered from that
    // directory, which works without `__init__.py`; root-level test files use
    // the default discovery root. The layout-aware command upgrades the
    // generic marker check in place rather than piling on a near-duplicate.
    let test_files: Vec<&&str> = paths
        .iter()
        .filter(|path| {
            let name = file_name(path).unwrap_or_default();
            (name.starts_with("test") && name.ends_with(".py")) || name.ends_with("_test.py")
        })
        .collect();
    if !test_files.is_empty() {
        let under_tests_dir = test_files.iter().any(|path| {
            path.replace('\\', "/")
                .split('/')
                .any(|segment| segment == "tests")
        });
        let generic = "uv run python -m unittest discover -v";
        let discovery = if under_tests_dir {
            "uv run python -m unittest discover -s tests -v"
        } else {
            generic
        };
        match commands.iter().position(|command| command == generic) {
            Some(position) => commands[position] = discovery.to_string(),
            None if !commands.iter().any(|command| command == discovery) => {
                commands.push(discovery.to_string())
            }
            None => {}
        }
    }

    commands
}

/// Merge check sources into one ordered verification list.
///
/// Sources are given most-specific first (task, then configured, then
/// detected). The result keeps first-seen order and deduplicates only on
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

/// Return the final path component without touching the filesystem.
///
/// A path ending in a separator has no file basename and yields `None`, as do
/// empty paths. This keeps directory paths from matching marker filenames.
fn file_name(path: &str) -> Option<&str> {
    match path.rsplit(['/', '\\']).next() {
        Some(name) if !name.is_empty() => Some(name),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::detect_check_commands;

    fn commands(paths: &[&str]) -> Vec<String> {
        detect_check_commands(paths)
    }

    #[test]
    fn empty_input_yields_no_commands() {
        assert!(commands(&[]).is_empty());
    }

    #[test]
    fn detects_each_marker() {
        let markers = [
            ("Cargo.toml", "cargo test --workspace"),
            ("package.json", "npm test"),
            ("pyproject.toml", "uv run python -m unittest discover -v"),
            ("setup.py", "uv run python -m unittest discover -v"),
            ("go.mod", "go test ./..."),
            ("Gemfile", "bundle exec rspec"),
        ];

        for (marker, expected) in markers {
            assert_eq!(
                commands(&[marker]),
                vec![expected.to_string()],
                "marker {marker}"
            );
        }
    }

    #[test]
    fn detects_markers_at_any_depth() {
        assert_eq!(
            commands(&["Cargo.toml", "crates/app/Cargo.toml"]),
            vec!["cargo test --workspace".to_string()]
        );
        assert_eq!(
            commands(&["services/api/go.mod"]),
            vec!["go test ./...".to_string()]
        );
        assert_eq!(
            commands(&["a/b/c/d/package.json"]),
            vec!["npm test".to_string()]
        );
    }

    #[test]
    fn duplicate_markers_are_deduplicated() {
        assert_eq!(
            commands(&["Cargo.toml", "nested/Cargo.toml", "Cargo.toml"]),
            vec!["cargo test --workspace".to_string()]
        );
        // `pyproject.toml` and `setup.py` both suggest the hermetic unittest
        // check, which is deduplicated to a single command.
        assert_eq!(
            commands(&["setup.py", "pyproject.toml", "pkg/setup.py"]),
            vec!["uv run python -m unittest discover -v".to_string()]
        );
    }

    #[test]
    fn python_test_layouts_fall_back_to_unittest_discovery() {
        // Test files under a tests/ directory are discovered from that
        // directory, which works without __init__.py.
        assert_eq!(
            commands(&["teamnotes/db.py", "tests/test_db.py"]),
            vec!["uv run python -m unittest discover -s tests -v".to_string()]
        );
        // Root-level test files use the default discovery root.
        assert_eq!(
            commands(&["test_thing.py", "teamnotes/cli.py"]),
            vec!["uv run python -m unittest discover -v".to_string()]
        );
        // A Python framework marker is refined by the test layout: tests
        // under tests/ are discovered from that directory.
        assert_eq!(
            commands(&["pyproject.toml", "tests/test_db.py"]),
            vec!["uv run python -m unittest discover -s tests -v".to_string()]
        );
    }

    #[test]
    fn ordering_is_stable_and_independent_of_input_order() {
        let expected = vec![
            "cargo test --workspace".to_string(),
            "npm test".to_string(),
            "uv run python -m unittest discover -v".to_string(),
            "go test ./...".to_string(),
            "bundle exec rspec".to_string(),
        ];

        let forward = [
            "Cargo.toml",
            "package.json",
            "pyproject.toml",
            "go.mod",
            "Gemfile",
        ];
        let reversed = [
            "Gemfile",
            "go.mod",
            "pyproject.toml",
            "package.json",
            "Cargo.toml",
        ];

        assert_eq!(commands(&forward), expected);
        assert_eq!(commands(&reversed), expected);
    }

    #[test]
    fn non_marker_files_produce_no_commands() {
        assert!(commands(&[
            "README.md",
            "Cargo.lock",
            "src/lib.rs",
            "Makefile",
            ".github/workflows/ci.yml",
        ])
        .is_empty());

        // Near-misses are not markers; matching is exact.
        assert!(commands(&["MyCargo.toml", "cargo.toml.bak", "not-package.json"]).is_empty());
    }

    #[test]
    fn matching_is_case_sensitive() {
        assert!(commands(&[
            "cargo.toml",
            "Package.json",
            "PYPROJECT.TOML",
            "Setup.py",
            "GO.MOD",
            "gemfile",
        ])
        .is_empty());
    }

    #[test]
    fn directories_do_not_match_marker_basenames() {
        assert!(commands(&["Cargo.toml/", "nested\\package.json\\", ""]).is_empty());
    }

    #[test]
    fn accepts_windows_style_separators() {
        assert_eq!(
            commands(&["nested\\Cargo.toml"]),
            vec!["cargo test --workspace".to_string()]
        );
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
