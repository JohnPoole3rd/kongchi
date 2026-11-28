//! Pure check-command autodetection from repository paths.
//!
//! This module is intentionally standalone for now. Wiring it into
//! verification is a later slice; the caller owns fail-closed policy. An empty
//! result only means "no marker was recognized" and must never be treated as a
//! passing check by itself.

#![allow(dead_code)] // Wired into verification in a later slice.

/// Marker filename and the command it suggests, in deterministic precedence
/// order. The order is part of the helper's contract because it fixes the
/// output order independently of input order.
const MARKERS: &[(&str, &str)] = &[
    ("Cargo.toml", "cargo test"),
    ("package.json", "npm test"),
    ("pyproject.toml", "pytest"),
    ("setup.py", "pytest"),
    ("go.mod", "go test ./..."),
    ("Gemfile", "bundle exec rspec"),
];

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

    commands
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
            ("Cargo.toml", "cargo test"),
            ("package.json", "npm test"),
            ("pyproject.toml", "pytest"),
            ("setup.py", "pytest"),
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
            vec!["cargo test".to_string()]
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
            vec!["cargo test".to_string()]
        );
        // `pyproject.toml` and `setup.py` both suggest pytest.
        assert_eq!(
            commands(&["setup.py", "pyproject.toml", "pkg/setup.py"]),
            vec!["pytest".to_string()]
        );
    }

    #[test]
    fn ordering_is_stable_and_independent_of_input_order() {
        let expected = vec![
            "cargo test".to_string(),
            "npm test".to_string(),
            "pytest".to_string(),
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
            vec!["cargo test".to_string()]
        );
    }
}
