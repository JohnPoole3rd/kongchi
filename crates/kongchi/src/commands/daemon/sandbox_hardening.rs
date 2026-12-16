//! Sandbox path hardening helpers for the daemon's file and shell tools.
//!
//! Task-supplied paths cross a trust boundary: a task (or a prompt-injected
//! tool call) can hand the daemon `../`, absolute, or symlink-laden paths
//! that escape the workspace, or race a check-then-use window by swapping a
//! path component after validation. This module provides the three pieces
//! the tools need, all std-only and platform-neutral:
//!
//! 1. [`normalize_under`] — lexical normalization *before* use: joins
//!    relative candidates onto the workspace root, collapses `.`/`..`, and
//!    fails closed when a path escapes the root.
//! 2. [`resolve_and_check`] — the TOCTOU-safe check: normalizes, then
//!    canonicalizes (following symlinks) and re-verifies the result is still
//!    under the canonicalized root. Callers must use this *after* any
//!    operation that could race (open, stat, mkdir) and before trusting the
//!    resolved location.
//! 3. [`unique_child`] — unpredictable names for files the daemon creates on
//!    a task's behalf, so a local attacker cannot pre-create or symlink the
//!    path (the temp-file predictability class).
//!
//! ## Wiring points (for the integrator)
//!
//! - Add `mod sandbox_hardening;` to `crates/kongchi/src/commands/daemon.rs`
//!   next to the existing `mod auth;` / `mod web;` declarations.
//! - In the daemon's file tools (read/write/edit/list/move/delete handlers),
//!   call `normalize_under(&workspace_root, &task_path)` before any I/O, and
//!   `resolve_and_check` before returning a resolved path to the task or
//!   using it for a destructive operation.
//! - In the shell tool, pass `normalize_under`-cleaned paths into the
//!   sandbox launcher (`kongchi_sandbox::run_command`) as the `--root`-relative
//!   command arguments.
//! - Use `unique_child` for any daemon-created temp/staging file inside a
//!   task workspace.

use std::io;
use std::path::{Component, Path, PathBuf};

/// Lexically normalize a task-supplied path against the workspace root.
///
/// Relative candidates are joined onto `root`; absolute candidates must live
/// under `root`. `.` components collapse and `..` components pop, failing
/// closed when the candidate would escape the root. The result is the
/// cleaned absolute path `root.join(cleaned)`.
///
/// `root` may be relative or absolute: a relative root is resolved against
/// the current working directory first, so the containment check and the
/// result are always absolute. (Comparing a relative root literally against
/// absolute candidates would fail the containment check even for paths that
/// are genuinely under the workspace.)
pub fn normalize_under(root: &Path, candidate: &Path) -> io::Result<PathBuf> {
    // Resolve the root to an absolute path first: a relative root would
    // otherwise fail the containment check for absolute candidates.
    let root = if root.is_absolute() {
        root.to_path_buf()
    } else {
        std::env::current_dir()?.join(root)
    };
    // Relative candidates (including the empty candidate, which means "the
    // workspace itself") join onto root; absolute candidates are taken as-is
    // and must still live under root.
    let base = if candidate.is_absolute() {
        PathBuf::new()
    } else {
        root.to_path_buf()
    };
    let mut cleaned = base;
    for component in candidate.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !cleaned.pop() {
                    return Err(escape_error(candidate));
                }
            }
            Component::Normal(part) => cleaned.push(part),
            Component::RootDir | Component::Prefix(_) => {
                // Keep the absolute shape of the candidate: the root
                // separator (and, on Windows, a drive prefix) is part of
                // the path, so push it through instead of skipping it.
                cleaned.push(component.as_os_str());
            }
        }
    }
    // Fail closed: the result must be non-empty and stay under root, so a
    // `..` that pops past the root (e.g. `../escape`) is rejected rather
    // than silently re-rooted somewhere else.
    if cleaned.as_os_str().is_empty() || !cleaned.starts_with(root) {
        return Err(escape_error(candidate));
    }
    Ok(cleaned)
}

/// TOCTOU-safe resolution: normalize, canonicalize (following symlinks and
/// existing prefixes), then re-check that the resolved path is still under
/// the canonicalized root. Fails closed on any escape or canonicalization
/// error, so callers can treat `Ok` as "safe to use now".
///
/// For not-yet-existing targets, canonicalize the deepest existing ancestor
/// and re-append the remainder; the caller must still re-verify after
/// creation if the operation is destructive.
pub fn resolve_and_check(root: &Path, candidate: &Path) -> io::Result<PathBuf> {
    let normalized = normalize_under(root, candidate)?;
    let root = std::fs::canonicalize(root)?;
    let resolved = match std::fs::canonicalize(&normalized) {
        Ok(path) => path,
        Err(_) => {
            // Path does not exist yet: canonicalize the deepest existing
            // ancestor and re-append the missing tail, one component at a
            // time, so each popped level accumulates into the tail.
            let mut ancestor = normalized.clone();
            let mut tail: Vec<std::ffi::OsString> = Vec::new();
            loop {
                match std::fs::canonicalize(&ancestor) {
                    Ok(base) => {
                        let mut result = base;
                        for part in tail.iter().rev() {
                            result.push(part);
                        }
                        return check_within(&root, &result, candidate);
                    }
                    Err(_) => {
                        let Some(name) = ancestor.file_name() else {
                            return Err(escape_error(candidate));
                        };
                        tail.push(name.to_os_string());
                        if !ancestor.pop() {
                            return Err(escape_error(candidate));
                        }
                    }
                }
            }
        }
    };
    check_within(&root, &resolved, candidate)
}

/// Unpredictable child path `root/<stem>-<random>-<nanos>` for files the
/// daemon creates on a task's behalf. The random component prevents
/// pre-creation/symlink races on shared temp locations.
pub fn unique_child(root: &Path, stem: &str) -> PathBuf {
    use std::hash::{BuildHasher, Hasher};
    use std::time::{SystemTime, UNIX_EPOCH};
    let random = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    root.join(format!("{stem}-{random:x}-{nanos:x}"))
}

fn check_within(root: &Path, resolved: &Path, candidate: &Path) -> io::Result<PathBuf> {
    if resolved.starts_with(root) {
        Ok(resolved.to_path_buf())
    } else {
        Err(escape_error(candidate))
    }
}

fn escape_error(candidate: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("path escapes the workspace: {}", candidate.display()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> PathBuf {
        Path::new("/work/task-1").to_path_buf()
    }

    #[test]
    fn relative_paths_join_onto_root() {
        assert_eq!(
            normalize_under(&root(), Path::new("src/main.rs")).unwrap(),
            PathBuf::from("/work/task-1/src/main.rs")
        );
        assert_eq!(
            normalize_under(&root(), Path::new("")).unwrap(),
            PathBuf::from("/work/task-1")
        );
    }

    #[test]
    fn dot_components_collapse() {
        assert_eq!(
            normalize_under(&root(), Path::new("./a/./b/../c")).unwrap(),
            PathBuf::from("/work/task-1/a/c")
        );
    }

    #[test]
    fn absolute_paths_under_root_are_accepted() {
        assert_eq!(
            normalize_under(&root(), Path::new("/work/task-1/deep/x")).unwrap(),
            PathBuf::from("/work/task-1/deep/x")
        );
    }

    #[test]
    fn escaping_paths_fail_closed() {
        assert!(normalize_under(&root(), Path::new("../escape")).is_err());
        assert!(normalize_under(&root(), Path::new("a/../../escape")).is_err());
        assert!(normalize_under(&root(), Path::new("/elsewhere/x")).is_err());
    }

    #[test]
    fn relative_root_is_resolved_against_cwd() {
        // A relative workspace root is absolutized against the current
        // working directory, so absolute candidates are checked against a
        // real absolute root instead of failing `starts_with` outright.
        let normalized = normalize_under(Path::new("task-root"), Path::new("src/main.rs")).unwrap();
        assert!(normalized.is_absolute());
        assert!(normalized.ends_with("task-root/src/main.rs"));
        // An absolute candidate from a different tree still fails closed.
        assert!(normalize_under(Path::new("task-root"), Path::new("/elsewhere/x")).is_err());
    }

    #[test]
    fn resolve_check_follows_existing_prefixes() {
        let dir = std::env::temp_dir().join(format!(
            "kongchi-sandbox-hardening-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let resolved = resolve_and_check(&dir, Path::new("sub/new/file.txt")).unwrap();
        assert!(resolved.starts_with(std::fs::canonicalize(&dir).unwrap()));
        assert!(resolved.ends_with("sub/new/file.txt"));
        // An escaping candidate fails even when the root exists.
        assert!(resolve_and_check(&dir, Path::new("../../etc/passwd")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unique_child_names_are_unpredictable_and_distinct() {
        let first = unique_child(Path::new("/work/task-1"), "staging");
        let second = unique_child(Path::new("/work/task-1"), "staging");
        assert_ne!(first, second);
        assert!(first.to_string_lossy().starts_with("/work/task-1/staging-"));
    }
}
