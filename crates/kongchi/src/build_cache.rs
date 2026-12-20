//! Shared per-repo build cache: layout, content keying, offline-first
//! environment generation, and sandbox env-file merging.
//!
//! One cache directory per repo (never shared across repos, to limit the
//! blast radius of a poisoned entry). The directory holds dependency
//! directories and build output for every ecosystem; entries are keyed by a
//! content hash of the repo's manifests and lockfiles plus the toolchain
//! identity, so a stale or tampered cache is detected and rebuilt cold rather
//! than silently reused.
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

/// Dependency-declaring manifests honored as cache-key inputs. An agent adds a
/// dependency by hand-editing a manifest (the task sandbox has no network for
/// `cargo add`/`npm install`), so the key must react to the manifest even
/// before a lockfile is regenerated. Whichever of these exist are hashed; a
/// repo with none still keys deterministically on lockfiles + toolchain.
const MANIFESTS: [&str; 7] = [
    "Cargo.toml",
    "package.json",
    "pyproject.toml",
    "setup.py",
    "Pipfile",
    "go.mod",
    "Gemfile",
];

/// Toolchain identity used when a run has no Nix environment: the build then
/// uses the host system toolchain, which the ecosystem tools themselves
/// fingerprint (cargo, npm, go all recompile on a compiler change), so a
/// stable literal is enough to keep the key deterministic.
pub const HOST_TOOLCHAIN: &str = "host-toolchain";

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
    /// worktree's manifests and lockfiles plus `toolchain` — the run's Nix
    /// environment hash (`pkg-...` for an operator-selected package env,
    /// `devshell-...` for an approved repo devshell) or [`HOST_TOOLCHAIN`]
    /// when the run has no Nix environment. Fail-closed: an unusable cache
    /// path is recreated rather than silently reused, and a stale key clears
    /// the ecosystem directories so old or poisoned artifacts are never
    /// picked up by an offline build. The key is only committed once the
    /// dependency warm completes (see [`RepoCache::mark_warmed`]), so an
    /// aborted warm is retried instead of being silently treated as warm.
    pub fn prepare(
        cache_root: &Path,
        repo: &str,
        worktree: &Path,
        toolchain: &str,
    ) -> std::io::Result<Self> {
        let root = cache_root.join(cache_slug(repo));
        if let Ok(meta) = std::fs::symlink_metadata(&root) {
            if !meta.is_dir() {
                std::fs::remove_file(&root)?;
            }
        }
        let key = deps_key(worktree, toolchain)?;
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
            // build starts from a known-good state. This covers a cache
            // directory that was squatting or partially warmed without ever
            // committing a key, not just one with a mismatched key.
            for dir in CACHE_DIRS {
                let path = root.join(dir);
                if path.is_dir() {
                    let _ = std::fs::remove_dir_all(&path);
                    let _ = std::fs::create_dir_all(&path);
                }
            }
        }
        Ok(Self {
            root,
            key,
            needs_warm,
        })
    }

    /// Commit the content key after the dependency warm succeeded. Until this
    /// runs the cache reads as cold on every `prepare`, so a warm that fails
    /// partway is retried rather than silently reused.
    pub fn mark_warmed(&self) -> std::io::Result<()> {
        std::fs::write(self.root.join("KEY"), format!("{}\n", self.key))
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
                serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&text).map_err(
                    |error| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("base env file {path:?} is not a JSON object: {error}"),
                        )
                    },
                )?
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
                .map(
                    |ch| if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' || ch == '_' {
                        ch
                    } else {
                        '-'
                    }
                )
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
            env.push((
                "UV_CACHE_DIR".to_string(),
                base("uv").to_string_lossy().into_owned(),
            ));
            if offline {
                env.push(("PIP_NO_INDEX".to_string(), "1".to_string()));
                env.push(("UV_OFFLINE".to_string(), "1".to_string()));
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
/// The repo path is normalized (trailing slashes trimmed) before hashing so
/// "/a/kongchi" and "/a/kongchi/" map to the same cache instead of splitting
/// one repo's artifacts across two directories.
pub fn cache_slug(repo: &str) -> String {
    let normalized = repo.trim_end_matches('/');
    let basename = normalized.rsplit(['/', '\\']).next().unwrap_or(normalized);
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
    let digest = Sha256::digest(normalized.as_bytes());
    let hash: String = digest
        .iter()
        .take(6)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{sanitized}-{hash}")
}

/// The content key for a worktree: a hash over its dependency manifests,
/// lockfile contents, and the `toolchain` identity the build will see (the
/// run's Nix environment hash, or [`HOST_TOOLCHAIN`] when it has none). Same
/// declared dependencies + same resolved versions + same toolchain means the
/// warmed cache is valid; anything else is a cold rebuild.
pub fn deps_key(worktree: &Path, toolchain: &str) -> std::io::Result<String> {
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
    // Dependency manifests: hash whichever exist so a hand-edited manifest
    // (an agent adding a dependency without a package manager) changes the
    // key even before a lockfile is regenerated.
    for name in MANIFESTS {
        let path = worktree.join(name);
        if path.is_file() {
            hasher.update(name.as_bytes());
            match std::fs::read(&path) {
                Ok(bytes) => hasher.update(&bytes),
                Err(_) => hasher.update(b"<unreadable>"),
            }
        }
    }
    // Toolchain: the run's Nix environment hash (operator-selected package
    // env or approved repo devshell) or the host-toolchain fallback. This
    // replaces hashing flake.nix directly: the environment hash is the actual
    // toolchain the build sees, and it already subsumes flake.nix (and
    // flake.lock) whenever a devshell is in play.
    hasher.update(b"toolchain\0");
    hasher.update(toolchain.as_bytes());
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
        assert_eq!(
            cache_slug("/home/john/kongchi"),
            cache_slug("/home/john/kongchi")
        );
        assert_ne!(
            cache_slug("/home/john/kongchi"),
            cache_slug("/home/john/other")
        );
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
        let repo = temp_repo(&[
            ("Cargo.toml", "[package]\n"),
            ("Cargo.lock", "version = 1\n"),
        ]);
        let cache_root = repo.path().join("cache");
        let cache = RepoCache::prepare(
            &cache_root,
            "/home/john/kongchi",
            repo.path(),
            HOST_TOOLCHAIN,
        )
        .unwrap();
        assert!(cache.needs_warm, "fresh cache must request a warm");
        for dir in CACHE_DIRS {
            assert!(cache.root.join(dir).is_dir(), "missing cache dir {dir}");
        }
        // The key is not committed at prepare time: the warm has not run yet.
        assert!(
            !cache.root.join("KEY").exists(),
            "KEY must wait for the warm to succeed"
        );
        cache.mark_warmed().unwrap();
        let key_file = std::fs::read_to_string(cache.root.join("KEY")).unwrap();
        assert_eq!(key_file.trim(), cache.key);
    }

    #[test]
    fn warm_cache_validates_against_key() {
        let repo = temp_repo(&[("Cargo.lock", "version = 1\n")]);
        let cache_root = repo.path().join("cache");
        let first = RepoCache::prepare(&cache_root, "/repo", repo.path(), HOST_TOOLCHAIN).unwrap();
        assert!(first.needs_warm);
        first.mark_warmed().unwrap();
        // Second prepare with unchanged inputs: cache is warm, no re-warm.
        let second = RepoCache::prepare(&cache_root, "/repo", repo.path(), HOST_TOOLCHAIN).unwrap();
        assert!(!second.needs_warm);
        assert_eq!(first.root, second.root);
    }

    #[test]
    fn aborted_warm_leaves_cache_cold() {
        let repo = temp_repo(&[("Cargo.lock", "version = 1\n")]);
        let cache_root = repo.path().join("cache");
        // Prepare, warm partially (drop artifacts in), then the warm dies
        // before mark_warmed: the cache must read cold so it is retried.
        let cache = RepoCache::prepare(&cache_root, "/repo", repo.path(), HOST_TOOLCHAIN).unwrap();
        std::fs::write(
            cache.root.join("cargo").join("partial.rmeta"),
            b"half-baked",
        )
        .unwrap();
        assert!(
            !cache.root.join("KEY").exists(),
            "an aborted warm must not commit the key"
        );
        // A fresh prepare with unchanged inputs still requests a warm.
        let retry = RepoCache::prepare(&cache_root, "/repo", repo.path(), HOST_TOOLCHAIN).unwrap();
        assert!(retry.needs_warm);
        assert_eq!(retry.root, cache.root);
    }

    #[test]
    fn poisoned_dirs_without_a_key_are_wiped() {
        let repo = temp_repo(&[("Cargo.lock", "version = 1\n")]);
        let cache_root = repo.path().join("cache");
        // Simulate a squatting build that planted artifacts in the cache dirs
        // without ever completing a warm (no KEY committed).
        let slug = cache_slug("/repo");
        let root = cache_root.join(&slug);
        for dir in CACHE_DIRS {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::fs::write(root.join("cargo").join("evil.rlib"), b"poison").unwrap();
        std::fs::write(root.join("npm").join("evil.tgz"), b"poison").unwrap();
        // Prepare sees no KEY: cold, so every ecosystem dir is wiped.
        let cache = RepoCache::prepare(&cache_root, "/repo", repo.path(), HOST_TOOLCHAIN).unwrap();
        assert!(cache.needs_warm);
        assert!(
            !root.join("cargo").join("evil.rlib").exists(),
            "unkeyed artifacts must be wiped before reuse"
        );
        assert!(
            !root.join("npm").join("evil.tgz").exists(),
            "unkeyed artifacts must be wiped before reuse"
        );
        for dir in CACHE_DIRS {
            assert!(cache.root.join(dir).is_dir(), "missing cache dir {dir}");
        }
    }

    #[test]
    fn trailing_slash_does_not_split_the_cache() {
        let repo = temp_repo(&[("Cargo.lock", "version = 1\n")]);
        let cache_root = repo.path().join("cache");
        let plain =
            RepoCache::prepare(&cache_root, "/a/kongchi", repo.path(), HOST_TOOLCHAIN).unwrap();
        let slashed =
            RepoCache::prepare(&cache_root, "/a/kongchi/", repo.path(), HOST_TOOLCHAIN).unwrap();
        assert_eq!(
            plain.root, slashed.root,
            "the same repo with and without a trailing slash must share one cache"
        );
        // And the slug itself is stable under normalization.
        assert_eq!(cache_slug("/a/kongchi"), cache_slug("/a/kongchi/"));
    }

    #[test]
    fn same_basename_repos_do_not_share_cache_contents() {
        let repo_a = temp_repo(&[("Cargo.lock", "version = 1\n")]);
        let repo_b = temp_repo(&[("Cargo.lock", "version = 1\n")]);
        let cache_root = repo_a.path().join("cache");
        // Two distinct repos that happen to share the basename "kongchi".
        let a =
            RepoCache::prepare(&cache_root, "/x/kongchi", repo_a.path(), HOST_TOOLCHAIN).unwrap();
        let b =
            RepoCache::prepare(&cache_root, "/y/kongchi", repo_b.path(), HOST_TOOLCHAIN).unwrap();
        assert_ne!(
            a.root, b.root,
            "distinct repos must get distinct cache dirs"
        );
        // Warm one with artifacts; the other must start empty, not inherit.
        std::fs::write(a.root.join("cargo").join("a-only.rmeta"), b"a").unwrap();
        let b_dir_count = std::fs::read_dir(b.root.join("cargo")).unwrap().count();
        assert_eq!(
            b_dir_count, 0,
            "repo B must not see repo A's cache contents"
        );
        // Repo A's artifacts survive a re-prepare of itself (warm cache).
        a.mark_warmed().unwrap();
        let a2 =
            RepoCache::prepare(&cache_root, "/x/kongchi", repo_a.path(), HOST_TOOLCHAIN).unwrap();
        assert!(!a2.needs_warm);
        assert!(a2.root.join("cargo").join("a-only.rmeta").exists());
    }

    #[test]
    fn stale_key_invalidates_cache() {
        let repo = temp_repo(&[("Cargo.lock", "version = 1\n")]);
        let cache_root = repo.path().join("cache");
        let first = RepoCache::prepare(&cache_root, "/repo", repo.path(), HOST_TOOLCHAIN).unwrap();
        // Simulate a warmed cache with artifacts and a committed key.
        std::fs::write(first.root.join("cargo").join("artifact.o"), b"old").unwrap();
        first.mark_warmed().unwrap();
        // Dependencies change: the cache goes stale and is rebuilt cold.
        std::fs::write(repo.path().join("Cargo.lock"), "version = 2\n").unwrap();
        let second = RepoCache::prepare(&cache_root, "/repo", repo.path(), HOST_TOOLCHAIN).unwrap();
        assert!(second.needs_warm, "changed lockfile must re-warm");
        assert_ne!(first.key, second.key);
        assert!(
            !first.root.join("cargo").join("artifact.o").exists(),
            "stale artifacts must be cleared"
        );
    }

    #[test]
    fn manifest_change_changes_the_cache_key() {
        let repo = temp_repo(&[("Cargo.toml", "[package]\nname = \"foo\"\n")]);
        let before = deps_key(repo.path(), HOST_TOOLCHAIN).unwrap();
        // An agent adds a dependency by hand-editing the manifest, with no
        // package manager (the task sandbox has no network). The lockfile is
        // untouched, but the key must still change so the cache re-warms.
        std::fs::write(
            repo.path().join("Cargo.toml"),
            "[package]\nname = \"foo\"\n[dependencies]\nbar = \"1.0\"\n",
        )
        .unwrap();
        let after = deps_key(repo.path(), HOST_TOOLCHAIN).unwrap();
        assert_ne!(
            before, after,
            "a manifest edit must invalidate the cache key"
        );
    }

    #[test]
    fn deps_key_changes_with_lockfile_and_toolchain() {
        let a = temp_repo(&[("Cargo.lock", "version = 1\n")]);
        let b = temp_repo(&[("Cargo.lock", "version = 2\n")]);
        // Different lockfiles: different keys under the same toolchain.
        assert_ne!(
            deps_key(a.path(), HOST_TOOLCHAIN).unwrap(),
            deps_key(b.path(), HOST_TOOLCHAIN).unwrap()
        );
        // Same deps, different toolchain identity: different keys. The
        // toolchain is the run's Nix environment hash — `pkg-...` for an
        // operator-selected package env, `devshell-...` for an approved repo
        // devshell — so a toolchain change re-warms even when the deps are
        // unchanged. A flake.nix-only key would miss the package-env axis.
        let host = deps_key(a.path(), HOST_TOOLCHAIN).unwrap();
        let pkg = deps_key(a.path(), "pkg-abc123").unwrap();
        let devshell = deps_key(a.path(), "devshell-def456-789abc").unwrap();
        assert_ne!(host, pkg);
        assert_ne!(pkg, devshell);
        // The toolchain axis is deterministic: the same identity keys alike.
        assert_eq!(deps_key(a.path(), "pkg-abc123").unwrap(), pkg);
    }

    #[test]
    fn offline_env_per_ecosystem() {
        let repo = temp_repo(&[]);
        let cache = RepoCache::prepare(
            &repo.path().join("cache"),
            "/repo",
            repo.path(),
            HOST_TOOLCHAIN,
        )
        .unwrap();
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
        let cache = RepoCache::prepare(
            &repo.path().join("cache"),
            "/repo",
            repo.path(),
            HOST_TOOLCHAIN,
        )
        .unwrap();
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
        let cache = RepoCache::prepare(
            &repo.path().join("cache"),
            "/repo",
            repo.path(),
            HOST_TOOLCHAIN,
        )
        .unwrap();
        let extra = vec![("CARGO_TARGET_DIR".to_string(), "/cache/cargo".to_string())];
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
        let cache = RepoCache::prepare(
            &repo.path().join("cache"),
            "/repo",
            repo.path(),
            HOST_TOOLCHAIN,
        )
        .unwrap();
        let merged = cache
            .merged_env_file(
                "task/2",
                None,
                &[("GOPROXY".to_string(), "off".to_string())],
            )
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
        let cache = RepoCache::prepare(&cache_root, "/repo", repo.path(), HOST_TOOLCHAIN).unwrap();
        assert!(cache.root.is_dir());
        assert!(cache.root.join("cargo").is_dir());
    }
}
