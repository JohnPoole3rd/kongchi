//! Shared per-repo build cache: layout, content keying, offline-first
//! environment generation, and sandbox env-file merging.
//!
//! One cache directory per repo (never shared across repos, to limit the
//! blast radius of a poisoned entry). The directory holds dependency
//! directories and build output for every ecosystem; entries are keyed by a
//! content hash of the repo's lockfiles plus the toolchain, so a stale or
//! tampered cache is detected and rebuilt cold rather than silently reused.
//!
//! After the one-time dependency warm (the only networked step), checks run
//! fully offline from the cache.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::check_commands::Ecosystem;

/// In-sandbox mount point for the cache. The launcher bind-mounts the repo's
/// host cache directory here (read-write) when `--cache` is passed, so cache
/// environment variables can use fixed in-sandbox paths.
pub const SANDBOX_CACHE_MOUNT: &str = "/cache";

/// Subdirectories created under every repo cache root. `cargo-home` holds the
/// registry warmed by `cargo fetch`; `go-build` and `bundle-cache` are the
/// build/script caches for those ecosystems.
pub const CACHE_DIRS: [&str; 8] = [
    "cargo",
    "cargo-home",
    "npm",
    "pip",
    "go",
    "go-build",
    "bundle",
    "bundle-cache",
];

/// Lockfiles honored as cache-key inputs. A repo with none of these keys its
/// cache on the toolchain alone (still deterministic, just coarser).
const LOCKFILES: [&str; 8] = [
    "Cargo.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "Pipfile.lock",
    "go.sum",
    "Gemfile.lock",
];

/// A prepared per-repo cache directory.
pub struct RepoCache {
    /// Host path: `<cache_root>/<slug>`.
    pub root: PathBuf,
    /// Content key (lockfiles + toolchain hash), hex-encoded.
    pub key: String,
    /// True when the cache was cold or stale and the dependency warm step is
    /// required before an offline build. False means the cache validated
    /// against the current key and can be reused as-is.
    pub needs_warm: bool,
}

impl RepoCache {
    /// Create (or validate) the cache directory for `repo`, keyed on the
    /// worktree's lockfiles plus toolchain. Fail-closed: an unusable cache
    /// path is recreated rather than silently reused, and a stale key clears
    /// the ecosystem directories so old or poisoned artifacts are never
    /// picked up by an offline build.
    pub fn prepare(cache_root: &Path, repo: &str, worktree: &Path) -> std::io::Result<Self> {
        let root = cache_root.join(cache_slug(repo));
        if let Ok(meta) = std::fs::symlink_metadata(&root) {
            if !meta.is_dir() {
                std::fs::remove_file(&root)?;
            }
        }
        let key = deps_key(worktree)?;
        let key_file = root.join("KEY");
        // The KEY file is written with a trailing newline; trim on read so the
        // comparison matches the bare key.
        let existing_key = std::fs::read_to_string(&key_file)
            .ok()
            .map(|stored| stored.trim().to_string());
        let needs_warm = existing_key.as_deref() != Some(key.as_str());
        for dir in CACHE_DIRS {
            std::fs::create_dir_all(root.join(dir))?;
        }
        if needs_warm {
            // Cold or stale: drop prior ecosystem contents so the offline
            // build starts from a known-good state, then record the new key.
            if existing_key.is_some() {
                for dir in CACHE_DIRS {
                    let path = root.join(dir);
                    if path.is_dir() {
                        let _ = std::fs::remove_dir_all(&path);
                        let _ = std::fs::create_dir_all(&path);
                    }
                }
            }
            std::fs::write(&key_file, format!("{key}\n"))?;
        }
        Ok(Self { root, key, needs_warm })
    }

    /// Offline-first environment for a sandboxed build. Paths are the fixed
    /// in-sandbox cache mount; `ecosystem` of `None` (unrecognized command)
    /// injects nothing, and `offline` false leaves network access open.
    pub fn sandbox_env(
        &self,
        ecosystem: Option<Ecosystem>,
        offline: bool,
    ) -> Vec<(String, String)> {
        cache_vars(ecosystem, offline, &|sub| {
            Path::new(SANDBOX_CACHE_MOUNT).join(sub)
        })
    }

    /// Host-side environment for the one-time dependency warm, which runs
    /// outside the sandbox. Same variables, real host cache paths.
    pub fn host_env(&self, ecosystem: Ecosystem, offline: bool) -> Vec<(String, String)> {
        let root = self.root.clone();
        cache_vars(Some(ecosystem), offline, &|sub| root.join(sub))
    }

    /// Write the merged sandbox environment file: the task's captured Nix
    /// environment (toolchain PATH and friends) plus the cache/offline
    /// variables for this check. The file lives in the cache directory,
    /// outside the worktree, as the sandbox env-file policy requires.
    pub fn merged_env_file(
        &self,
        task_id: &str,
        base_env_file: Option<&Path>,
        extra: &[(String, String)],
    ) -> std::io::Result<PathBuf> {
        let mut env = match base_env_file {
            Some(path) if path.is_file() => {
                let text = std::fs::read_to_string(path)?;
                serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&text)
                    .map_err(|error| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("base env file {path:?} is not a JSON object: {error}"),
                        )
                    })?
            }
            _ => serde_json::Map::new(),
        };
        for (key, value) in extra {
            env.insert(key.clone(), serde_json::Value::String(value.clone()));
        }
        let file_name = format!(
            ".env-{}.json",
            task_id
                .chars()
                .map(|ch| if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' || ch == '_' {
                    ch
                } else {
                    '-'
                })
                .collect::<String>()
        );
        let path = self.root.join(file_name);
        std::fs::write(&path, serde_json::to_vec_pretty(&env)?)?;
        Ok(path)
    }
}

/// Build the cache variable set for one ecosystem. `base` maps a cache
/// subdirectory name to its full path (in-sandbox or host).
fn cache_vars(
    ecosystem: Option<Ecosystem>,
    offline: bool,
    base: &dyn Fn(&str) -> PathBuf,
) -> Vec<(String, String)> {
    let mut env = Vec::new();
    match ecosystem {
        Some(Ecosystem::Cargo) => {
            env.push((
                "CARGO_TARGET_DIR".to_string(),
                base("cargo").to_string_lossy().into_owned(),
            ));
            env.push((
                "CARGO_HOME".to_string(),
                base("cargo-home").to_string_lossy().into_owned(),
            ));
            if offline {
                env.push(("CARGO_NET_OFFLINE".to_string(), "true".to_string()));
            }
        }
        Some(Ecosystem::Npm) => {
            env.push((
                "npm_config_cache".to_string(),
                base("npm").to_string_lossy().into_owned(),
            ));
            if offline {
                env.push(("npm_config_offline".to_string(), "true".to_string()));
            }
        }
        Some(Ecosystem::Pip) => {
            env.push((
                "PIP_CACHE_DIR".to_string(),
                base("pip").to_string_lossy().into_owned(),
            ));
            if offline {
                env.push(("PIP_NO_INDEX".to_string(), "1".to_string()));
            }
        }
        Some(Ecosystem::Go) => {
            env.push((
                "GOMODCACHE".to_string(),
                base("go").to_string_lossy().into_owned(),
            ));
            env.push((
                "GOCACHE".to_string(),
                base("go-build").to_string_lossy().into_owned(),
            ));
            if offline {
                env.push(("GOPROXY".to_string(), "off".to_string()));
            }
        }
        Some(Ecosystem::Bundle) => {
            env.push((
                "BUNDLE_PATH".to_string(),
                base("bundle").to_string_lossy().into_owned(),
            ));
            env.push((
                "BUNDLE_CACHE_PATH".to_string(),
                base("bundle-cache").to_string_lossy().into_owned(),
            ));
            if offline {
                env.push(("BUNDLE_FROZEN".to_string(), "true".to_string()));
            }
        }
        None => {}
    }
    env
}

/// A deterministic, collision-resistant cache directory name for a repo:
/// the sanitized repo basename plus a short hash of the full repo identity.
pub fn cache_slug(repo: &str) -> String {
    let basename = repo
        .trim_end_matches('/')
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(repo);
    let sanitized: String = basename
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .collect();
    let digest = Sha256::digest(repo.as_bytes());
    let hash: String = digest.iter().take(6).map(|byte| format!("{byte:02x}")).collect();
    format!("{sanitized}-{hash}")
}

/// The content key for a worktree: a hash over its lockfile contents plus the
/// toolchain (`flake.nix` when present). Same dependencies + same toolchain
/// means the warmed cache is valid; anything else is a cold rebuild.
pub fn deps_key(worktree: &Path) -> std::io::Result<String> {
    let mut hasher = Sha256::new();
    let mut found = false;
    for name in LOCKFILES {
        let path = worktree.join(name);
        if path.is_file() {
            found = true;
            hasher.update(name.as_bytes());
            match std::fs::read(&path) {
                Ok(bytes) => hasher.update(&bytes),
                // An unreadable lockfile still keys the cache; the build will
                // fail closed on its own if it is genuinely broken.
                Err(_) => hasher.update(b"<unreadable>"),
            }
        }
    }
    if !found {
        hasher.update(b"no-lockfiles");
    }
    let flake = worktree.join("flake.nix");
    if flake.is_file() {
        hasher.update(b"flake.nix");
        match std::fs::read(&flake) {
            Ok(bytes) => hasher.update(&bytes),
            Err(_) => hasher.update(b"<unreadable>"),
        }
    } else {
        hasher.update(b"no-flake");
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest.iter() {
        hex.push_str(&format!("{byte:02x}"));
    }
    Ok(hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_repo(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (name, content) in files {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        dir
    }

    #[test]
    fn slug_is_deterministic_and_distinct() {
        assert_eq!(cache_slug("/home/john/kongchi"), cache_slug("/home/john/kongchi"));
        assert_ne!(cache_slug("/home/john/kongchi"), cache_slug("/home/john/other"));
        // Different repos with the same basename still get distinct slugs.
        assert_ne!(cache_slug("/a/kongchi"), cache_slug("/b/kongchi"));
        // Slugs are filesystem-safe.
        let slug = cache_slug("/home/john/my repo (dev)");
        assert!(slug
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_'));
    }

    #[test]
    fn prepare_creates_ecosystem_dirs_and_key() {
        let repo = temp_repo(&[("Cargo.toml", "[package]\n"), ("Cargo.lock", "version = 1\n")]);
        let cache_root = repo.path().join("cache");
        let cache = RepoCache::prepare(&cache_root, "/home/john/kongchi", repo.path()).unwrap();
        assert!(cache.needs_warm, "fresh cache must request a warm");
        for dir in CACHE_DIRS {
            assert!(
                cache.root.join(dir).is_dir(),
                "missing cache dir {dir}"
            );
        }
        let key_file = std::fs::read_to_string(cache.root.join("KEY")).unwrap();
        assert_eq!(key_file.trim(), cache.key);
    }

    #[test]
    fn warm_cache_validates_against_key() {
        let repo = temp_repo(&[("Cargo.lock", "version = 1\n")]);
        let cache_root = repo.path().join("cache");
        let first = RepoCache::prepare(&cache_root, "/repo", repo.path()).unwrap();
        assert!(first.needs_warm);
        // Second prepare with unchanged inputs: cache is warm, no re-warm.
        let second = RepoCache::prepare(&cache_root, "/repo", repo.path()).unwrap();
        assert!(!second.needs_warm);
        assert_eq!(first.root, second.root);
    }

    #[test]
    fn stale_key_invalidates_cache() {
        let repo = temp_repo(&[("Cargo.lock", "version = 1\n")]);
        let cache_root = repo.path().join("cache");
        let first = RepoCache::prepare(&cache_root, "/repo", repo.path()).unwrap();
        // Simulate a warmed cache with artifacts.
        std::fs::write(first.root.join("cargo").join("artifact.o"), b"old").unwrap();
        // Dependencies change: the cache goes stale and is rebuilt cold.
        std::fs::write(repo.path().join("Cargo.lock"), "version = 2\n").unwrap();
        let second = RepoCache::prepare(&cache_root, "/repo", repo.path()).unwrap();
        assert!(second.needs_warm, "changed lockfile must re-warm");
        assert_ne!(first.key, second.key);
        assert!(
            !first.root.join("cargo").join("artifact.o").exists(),
            "stale artifacts must be cleared"
        );
    }

    #[test]
    fn deps_key_changes_with_lockfile_and_toolchain() {
        let a = temp_repo(&[("Cargo.lock", "version = 1\n")]);
        let b = temp_repo(&[("Cargo.lock", "version = 2\n")]);
        let c = temp_repo(&[
            ("Cargo.lock", "version = 1\n"),
            ("flake.nix", "{ outputs = ...; }\n"),
        ]);
        assert_ne!(deps_key(a.path()).unwrap(), deps_key(b.path()).unwrap());
        // Same lockfile, different toolchain file: different key.
        let a_plain = deps_key(a.path()).unwrap();
        let c_key = deps_key(c.path()).unwrap();
        assert_ne!(a_plain, c_key);
    }

    #[test]
    fn offline_env_per_ecosystem() {
        let repo = temp_repo(&[]);
        let cache = RepoCache::prepare(&repo.path().join("cache"), "/repo", repo.path()).unwrap();
        let cargo = cache.sandbox_env(Some(Ecosystem::Cargo), true);
        assert!(cargo.contains(&("CARGO_TARGET_DIR".to_string(), "/cache/cargo".to_string())));
        assert!(cargo.contains(&("CARGO_HOME".to_string(), "/cache/cargo-home".to_string())));
        assert!(cargo.contains(&("CARGO_NET_OFFLINE".to_string(), "true".to_string())));

        let go = cache.sandbox_env(Some(Ecosystem::Go), true);
        assert!(go.contains(&("GOPROXY".to_string(), "off".to_string())));
        assert!(go.contains(&("GOMODCACHE".to_string(), "/cache/go".to_string())));

        // Offline disabled: cache paths still apply, network knobs do not.
        let online = cache.sandbox_env(Some(Ecosystem::Cargo), false);
        assert!(online.contains(&("CARGO_TARGET_DIR".to_string(), "/cache/cargo".to_string())));
        assert!(!online.iter().any(|(key, _)| key == "CARGO_NET_OFFLINE"));

        // Unrecognized command: no cache management.
        assert!(cache.sandbox_env(None, true).is_empty());
    }

    #[test]
    fn host_env_uses_real_cache_paths() {
        let repo = temp_repo(&[]);
        let cache = RepoCache::prepare(&repo.path().join("cache"), "/repo", repo.path()).unwrap();
        let env = cache.host_env(Ecosystem::Npm, true);
        let expected_root = cache.root.join("npm");
        assert!(env.contains(&(
            "npm_config_cache".to_string(),
            expected_root.to_string_lossy().into_owned()
        )));
        assert!(env.contains(&("npm_config_offline".to_string(), "true".to_string())));
    }

    #[test]
    fn merged_env_file_combines_base_and_cache_vars() {
        let repo = temp_repo(&[]);
        let base = repo.path().join("base-env.json");
        std::fs::write(
            &base,
            r#"{"PATH":"/nix/store/rust/bin","HOME":"/home/agent"}"#,
        )
        .unwrap();
        let cache = RepoCache::prepare(&repo.path().join("cache"), "/repo", repo.path()).unwrap();
        let extra = vec![(
            "CARGO_TARGET_DIR".to_string(),
            "/cache/cargo".to_string(),
        )];
        let merged = cache
            .merged_env_file("task_1", Some(&base), &extra)
            .unwrap();
        // Merged file lives in the cache dir, outside the worktree.
        assert!(merged.starts_with(&cache.root));
        let value: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&merged).unwrap()).unwrap();
        assert_eq!(value["PATH"], "/nix/store/rust/bin");
        assert_eq!(value["CARGO_TARGET_DIR"], "/cache/cargo");
    }

    #[test]
    fn merged_env_file_without_base_still_writes_cache_vars() {
        let repo = temp_repo(&[]);
        let cache = RepoCache::prepare(&repo.path().join("cache"), "/repo", repo.path()).unwrap();
        let merged = cache
            .merged_env_file("task/2", None, &[("GOPROXY".to_string(), "off".to_string())])
            .unwrap();
        let value: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&merged).unwrap()).unwrap();
        assert_eq!(value["GOPROXY"], "off");
        // Task ids with path separators are sanitized into the file name.
        assert!(merged.to_string_lossy().contains(".env-task-2.json"));
    }

    #[test]
    fn fail_closed_recreates_corrupt_cache_path() {
        let repo = temp_repo(&[]);
        let cache_root = repo.path().join("cache");
        std::fs::create_dir_all(&cache_root).unwrap();
        // A file (not a directory) squatting on the cache path is replaced.
        let slug = cache_slug("/repo");
        std::fs::write(cache_root.join(&slug), b"corrupt").unwrap();
        let cache = RepoCache::prepare(&cache_root, "/repo", repo.path()).unwrap();
        assert!(cache.root.is_dir());
        assert!(cache.root.join("cargo").is_dir());
    }
}