//! Kongchi-owned Nix package environments and approved repository devshells.
//!
//! Builds happen on the host. The sandbox only receives a host-side JSON file
//! whose allowlisted environment points at read-only `/nix/store` paths.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use kongchi_core::{NixConfig, Paths, RepoDevshellMode};
use kongchi_store::{NewNixEnv, NixEnv, RepoDevshell, Run, Store};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use uuid::Uuid;

const DEFAULT_PATH: &str =
    "/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin:/usr/bin:/bin";
const MAX_LOG_BYTES: usize = 100 * 1024;
const MAX_ENV_BYTES: usize = 4 * 1024 * 1024;
const MAX_DEVSHELL_FILES: usize = 1000;
const MAX_DEVSHELL_BYTES: usize = 8 * 1024 * 1024;

/// One serialized build at a time. Package and devshell builds are rare; this
/// avoids duplicate host Nix work without creating a lock per spec.
static BUILD_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Debug, Clone)]
pub struct NixRuntime {
    pub binary: String,
    pub nixpkgs: PathBuf,
}

#[derive(Debug, Clone)]
pub struct DevshellSource {
    pub source_hash: String,
    pub source_sha: String,
    /// Devshell file path to content at the base commit, snapshotted so the
    /// console can diff a change request against the last approved revision.
    pub files: BTreeMap<String, String>,
}

/// Validate the hard runtime dependency. `required = false` is only useful for
/// tests and for a deployment that deliberately does not use package
/// environments.
pub fn check_runtime(config: &NixConfig) -> anyhow::Result<NixRuntime> {
    let binary = config.binary.trim();
    if binary.is_empty() {
        bail!("nix.binary must not be empty");
    }
    let output = std::process::Command::new(binary)
        .arg("--version")
        .output()
        .with_context(|| format!("running {binary} --version"))?;
    if !output.status.success() {
        bail!(
            "{binary} --version failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let sandbox = std::process::Command::new(binary)
        .args(["config", "show", "sandbox"])
        .output()
        .with_context(|| format!("checking {binary} build sandbox configuration"))?;
    if !sandbox.status.success() {
        bail!(
            "{binary} config show sandbox failed: {}",
            String::from_utf8_lossy(&sandbox.stderr).trim()
        );
    }
    let sandbox = String::from_utf8_lossy(&sandbox.stdout);
    let sandbox = sandbox.trim().to_ascii_lowercase();
    if sandbox != "true" && sandbox != "relaxed" {
        bail!("Nix build sandbox is {sandbox:?}; enable it before using package or devshell environments");
    }
    let nixpkgs = resolve_nixpkgs(config)?;
    validate_packages(config, &config.packages)?;
    Ok(NixRuntime {
        binary: binary.to_owned(),
        nixpkgs,
    })
}

pub fn resolve_nixpkgs(config: &NixConfig) -> anyhow::Result<PathBuf> {
    if let Some(path) = &config.nixpkgs {
        return validate_nixpkgs(path);
    }
    if let Ok(path) = std::env::var("KONGCHI_NIXPKGS") {
        if !path.trim().is_empty() {
            return validate_nixpkgs(Path::new(path.trim()));
        }
    }
    let output = std::process::Command::new("nix-instantiate")
        .args(["--find-file", "nixpkgs"])
        .output()
        .context("running nix-instantiate --find-file nixpkgs; set [nix].nixpkgs")?;
    if !output.status.success() {
        bail!(
            "nix-instantiate --find-file nixpkgs failed; set [nix].nixpkgs: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let path = String::from_utf8(output.stdout)
        .context("nixpkgs path was not UTF-8")?
        .trim()
        .to_owned();
    if path.is_empty() {
        bail!("nix-instantiate returned an empty nixpkgs path");
    }
    validate_nixpkgs(Path::new(&path))
}

fn validate_nixpkgs(path: &Path) -> anyhow::Result<PathBuf> {
    let path = std::fs::canonicalize(path)
        .with_context(|| format!("resolving nixpkgs source {}", path.display()))?;
    if !path.is_dir() || !path.join("default.nix").is_file() {
        bail!(
            "nixpkgs source {} must be a directory containing default.nix",
            path.display()
        );
    }
    Ok(path)
}

/// Validate and normalize nixpkgs attribute selectors. Only dotted attribute
/// paths are accepted; no Nix expression syntax and no path components.
pub fn validate_packages(config: &NixConfig, packages: &[String]) -> anyhow::Result<Vec<String>> {
    let mut normalized = Vec::new();
    for raw in packages {
        let value = raw.trim();
        let value = value.strip_prefix("pkgs.").unwrap_or(value);
        if value.is_empty() {
            continue;
        }
        if value.len() > 200 {
            bail!("package selector {value:?} is too long");
        }
        if value.contains('/') || value.contains('"') || value.contains('\'') {
            bail!("package selector {value:?} contains an invalid character");
        }
        let mut segments = 0usize;
        for segment in value.split('.') {
            segments += 1;
            if segment.is_empty() || segment.len() > 64 {
                bail!("package selector {value:?} has an invalid segment");
            }
            let mut chars = segment.chars();
            let Some(first) = chars.next() else {
                bail!("package selector {value:?} has an empty segment");
            };
            if !(first.is_ascii_alphabetic() || first == '_') {
                bail!("package selector {value:?} must start with a letter or underscore");
            }
            if !chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
                bail!("package selector {value:?} contains an unsupported character");
            }
        }
        if segments == 0 {
            bail!("package selector {value:?} is empty");
        }
        if value == "builtins" || value.starts_with("builtins.") {
            bail!("package selector {value:?} is not a package");
        }
        if !normalized.contains(&value.to_owned()) {
            normalized.push(value.to_owned());
        }
    }
    normalized.sort();
    if normalized.len() > config.max_packages {
        bail!(
            "at most {} Nix packages may be selected",
            config.max_packages
        );
    }
    Ok(normalized)
}

pub fn effective_packages(
    config: &NixConfig,
    run_packages: &[String],
) -> anyhow::Result<Vec<String>> {
    let mut packages = config.packages.clone();
    packages.extend(run_packages.iter().cloned());
    validate_packages(config, &packages)
}

pub fn package_spec_hash(config: &NixConfig, nixpkgs: &Path, packages: &[String]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(nixpkgs.to_string_lossy().as_bytes());
    hasher.update(b"\0");
    hasher.update(config.system.as_bytes());
    hasher.update(b"\0");
    hasher.update([config.allow_unfree as u8, config.allow_broken as u8]);
    for package in packages {
        hasher.update(package.as_bytes());
        hasher.update(b"\0");
    }
    hasher.update(b"pathsToLink=/bin,/lib,/include,/share,/man");
    format!("pkg-{}", hex(&hasher.finalize()))
}

pub async fn ensure_package_env(
    config: &NixConfig,
    paths: &Paths,
    store: &Store,
    packages: &[String],
) -> anyhow::Result<NixEnv> {
    // Fail closed on selector syntax before any I/O: package names are
    // interpolated into the generated Nix expression, so a caller that
    // skips validation cannot inject expression syntax.
    let packages = validate_packages(config, packages)?;
    if packages.is_empty() {
        bail!("cannot build an empty package environment");
    }
    let nixpkgs = resolve_nixpkgs(config)?;
    let hash = package_spec_hash(config, &nixpkgs, &packages);
    if let Some(existing) = store.nix_env(&hash)? {
        if existing.state == "ready" && Path::new(&existing.env_file).is_file() {
            return Ok(existing);
        }
    }
    let _guard = BUILD_LOCK.lock().await;
    if let Some(existing) = store.nix_env(&hash)? {
        if existing.state == "ready" && Path::new(&existing.env_file).is_file() {
            return Ok(existing);
        }
    }
    let env_file = env_file_path(paths, &hash);
    store.upsert_nix_env(NewNixEnv {
        hash: hash.clone(),
        kind: "packages".into(),
        repo: None,
        source_sha: None,
        source_hash: None,
        packages: packages.to_vec(),
        env: BTreeMap::new(),
        env_file: env_file.to_string_lossy().into_owned(),
        store_path: None,
        state: "building".into(),
        error: None,
    })?;

    let outcome = build_package_env(config, paths, &hash, &nixpkgs, &packages).await;
    match outcome {
        Ok(store_path) => {
            let env = package_env_map(&store_path);
            write_env_file(&env_file, &env)?;
            let env = store.upsert_nix_env(NewNixEnv {
                hash,
                kind: "packages".into(),
                repo: None,
                source_sha: None,
                source_hash: None,
                packages: packages.to_vec(),
                env,
                env_file: env_file.to_string_lossy().into_owned(),
                store_path: Some(store_path),
                state: "ready".into(),
                error: None,
            })?;
            Ok(env)
        }
        Err(error) => {
            let detail = format!("{error:#}");
            let _ = store.upsert_nix_env(NewNixEnv {
                hash,
                kind: "packages".into(),
                repo: None,
                source_sha: None,
                source_hash: None,
                packages: packages.to_vec(),
                env: BTreeMap::new(),
                env_file: env_file.to_string_lossy().into_owned(),
                store_path: None,
                state: "failed".into(),
                error: Some(clip(&detail, MAX_LOG_BYTES)),
            });
            Err(error)
        }
    }
}

/// The Nix `system` string is interpolated into the generated build
/// expression; keep it to identifier-like characters so config values
/// cannot inject Nix syntax.
fn validate_system(system: &str) -> anyhow::Result<()> {
    if system.is_empty() {
        bail!("nix system must not be empty");
    }
    if system.len() > 64
        || !system
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
    {
        bail!("nix system {system:?} must use only letters, digits, '-', '_', and '.'");
    }
    Ok(())
}

async fn build_package_env(
    config: &NixConfig,
    paths: &Paths,
    hash: &str,
    nixpkgs: &Path,
    packages: &[String],
) -> anyhow::Result<String> {
    validate_system(&config.system)?;
    let out_link = paths.data_dir.join("nix").join("envs").join(hash);
    if let Some(parent) = out_link.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let package_paths = packages
        .iter()
        .map(|package| format!("pkgs.{package}"))
        .collect::<Vec<_>>()
        .join(" ");
    let expression = format!(
        "let pkgs = import {nixpkgs} {{ system = \"{system}\"; config = {{ allowUnfree = {unfree}; allowBroken = {broken}; }}; }}; in pkgs.buildEnv {{ name = \"kongchi-nix-{hash}\"; paths = [ {package_paths} ]; pathsToLink = [ \"/bin\" \"/lib\" \"/include\" \"/share\" \"/man\" ]; ignoreCollisions = true; }}",
        nixpkgs = nixpkgs.display(),
        system = config.system,
        unfree = config.allow_unfree,
        broken = config.allow_broken,
        package_paths = package_paths,
    );
    let mut command = Command::new(&config.binary);
    command
        .args([
            "build",
            "--print-out-paths",
            "--out-link",
            &out_link.to_string_lossy(),
            "--extra-experimental-features",
            "nix-command flakes",
            "--option",
            "sandbox",
            "true",
            // The expression is generated from a pinned store path, never
            // caller-provided Nix source. Pure evaluation rejects absolute
            // store paths in this form.
            "--impure",
            "--expr",
            &expression,
        ])
        .current_dir(&paths.data_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let output = run_capture(&mut command, config.build_timeout_secs).await?;
    if !output.status.success() {
        bail!(
            "nix package environment build failed: {}",
            clip(&output.stderr, MAX_LOG_BYTES)
        );
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let store_path = stdout
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| line.starts_with("/nix/store/"))
        .ok_or_else(|| anyhow!("nix build did not return a /nix/store path"))?
        .to_owned();
    if !Path::new(&store_path).is_dir() {
        bail!("nix build returned missing store path {store_path}");
    }
    Ok(store_path)
}

fn package_env_map(store_path: &str) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert(
        "PATH".into(),
        format!("{store_path}/bin:{store_path}/sbin:{DEFAULT_PATH}"),
    );
    env.insert(
        "PKG_CONFIG_PATH".into(),
        format!("{store_path}/lib/pkgconfig:{store_path}/share/pkgconfig"),
    );
    env.insert("CPATH".into(), format!("{store_path}/include"));
    env.insert("LIBRARY_PATH".into(), format!("{store_path}/lib"));
    env.insert("NIX_PROFILES".into(), store_path.to_owned());
    env.insert(
        "XDG_DATA_DIRS".into(),
        format!("{store_path}/share:/run/current-system/sw/share"),
    );
    env.insert(
        "MANPATH".into(),
        format!("{store_path}/man:/run/current-system/sw/share/man"),
    );
    env
}

pub async fn ensure_devshell_revision(
    config: &NixConfig,
    store: &Store,
    repo: &str,
    base_sha: Option<&str>,
) -> anyhow::Result<Option<RepoDevshell>> {
    if config.repo_devshell == RepoDevshellMode::Off {
        return Ok(None);
    }
    let Some(base_sha) = base_sha else {
        return Ok(None);
    };
    let Some(source) = detect_devshell(repo, base_sha).await? else {
        return Ok(None);
    };
    Ok(Some(store.ensure_repo_devshell(
        repo,
        &source.source_hash,
        &source.source_sha,
        &source.files,
    )?))
}

pub async fn devshell_status(
    config: &NixConfig,
    store: &Store,
    run: &Run,
) -> anyhow::Result<Option<RepoDevshell>> {
    ensure_devshell_revision(config, store, &run.repo, run.base_sha.as_deref()).await
}

pub async fn approve_devshell(
    config: &NixConfig,
    paths: &Paths,
    store: &Store,
    repo: &str,
    source_hash: &str,
    actor: &str,
) -> anyhow::Result<RepoDevshell> {
    if config.repo_devshell == RepoDevshellMode::Off {
        bail!("repository devshells are disabled by policy");
    }
    if store.repo_devshell(repo, source_hash)?.is_none() {
        return Err(anyhow!("devshell revision {source_hash} was not detected"));
    }
    // The row stays `building` until capture succeeds. If the request is
    // cancelled mid-build, an unapproved environment can never be used.
    let row = store.set_repo_devshell_building(repo, source_hash)?;
    match capture_devshell(config, paths, store, &row).await {
        Ok(env) => {
            let row = store.finish_repo_devshell_capture(repo, source_hash, &env.hash, actor)?;
            if row.status != "approved" || row.env_hash.as_deref() != Some(env.hash.as_str()) {
                bail!(
                    "devshell revision {source_hash} was rejected or superseded while capture was running"
                );
            }
            Ok(row)
        }
        Err(error) => {
            let _ = store.set_repo_devshell_error(repo, source_hash, &format!("{error:#}"));
            Err(error)
        }
    }
}

pub async fn resolve_run_env(
    config: &NixConfig,
    paths: &Paths,
    store: &Store,
    run: &Run,
) -> anyhow::Result<Option<NixEnv>> {
    if config.repo_devshell != RepoDevshellMode::Off {
        match ensure_devshell_revision(config, store, &run.repo, run.base_sha.as_deref()).await {
            Ok(Some(row)) if row.status == "approved" => {
                if let Some(env_hash) = &row.env_hash {
                    if let Some(env) = store.nix_env(env_hash)? {
                        if env.state == "ready" && Path::new(&env.env_file).is_file() {
                            return Ok(Some(env));
                        }
                    }
                }
            }
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(run = %run.id, error = %format!("{error:#}"), "inspecting repository devshell");
            }
        }
    }
    let packages = effective_packages(config, &store.run_nix_packages(&run.id)?)?;
    if packages.is_empty() {
        return Ok(None);
    }
    ensure_package_env(config, paths, store, &packages)
        .await
        .map(Some)
}

async fn capture_devshell(
    config: &NixConfig,
    paths: &Paths,
    store: &Store,
    row: &RepoDevshell,
) -> anyhow::Result<NixEnv> {
    let _guard = BUILD_LOCK.lock().await;
    let worktree = paths
        .data_dir
        .join("nix")
        .join("devshell-worktrees")
        .join(Uuid::new_v4().simple().to_string());
    if let Some(parent) = worktree.parent() {
        std::fs::create_dir_all(parent)?;
    }
    run_git(
        &row.repo,
        &[
            "worktree",
            "add",
            "--detach",
            &worktree.to_string_lossy(),
            &row.source_sha,
        ],
    )?;
    let result = capture_devshell_in_worktree(config, paths, store, row, &worktree).await;
    let _ = run_git(
        &row.repo,
        &["worktree", "remove", "--force", &worktree.to_string_lossy()],
    );
    let _ = std::fs::remove_dir_all(&worktree);
    result
}

async fn capture_devshell_in_worktree(
    config: &NixConfig,
    paths: &Paths,
    store: &Store,
    row: &RepoDevshell,
    worktree: &Path,
) -> anyhow::Result<NixEnv> {
    let temp_home = paths
        .data_dir
        .join("nix")
        .join("devshell-home")
        .join(Uuid::new_v4().simple().to_string());
    std::fs::create_dir_all(&temp_home)?;
    let profile = paths
        .data_dir
        .join("nix")
        .join("envs")
        .join(format!("devshell-{}", row.source_hash));
    if let Some(parent) = profile.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut command = Command::new(&config.binary);
    command
        .args([
            "develop",
            "--profile",
            &profile.to_string_lossy(),
            "--no-write-lock-file",
            "--option",
            "sandbox",
            "true",
            "--extra-experimental-features",
            "nix-command flakes",
            "--command",
            "env",
            "-0",
        ])
        .current_dir(worktree)
        .env_clear()
        .env("PATH", DEFAULT_PATH)
        .env("HOME", &temp_home)
        .env("TMPDIR", &temp_home)
        .env("USER", "kongchi")
        .env("LOGNAME", "kongchi")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let output = run_capture(&mut command, config.build_timeout_secs).await;
    let _ = std::fs::remove_dir_all(&temp_home);
    let output = output?;
    if !output.status.success() {
        bail!(
            "repository devshell capture failed: {}",
            clip(&output.stderr, MAX_LOG_BYTES)
        );
    }
    if output.stdout.len() > MAX_ENV_BYTES {
        bail!("repository devshell environment exceeded {MAX_ENV_BYTES} bytes");
    }
    let mut env = BTreeMap::new();
    for item in output.stdout.split(|byte| *byte == 0) {
        if item.is_empty() {
            continue;
        }
        let Ok(item) = std::str::from_utf8(item) else {
            continue;
        };
        let Some((key, value)) = item.split_once('=') else {
            continue;
        };
        if allow_devshell_key(key) {
            env.insert(key.to_owned(), value.to_owned());
        }
    }
    let Some(_) = env.get("PATH") else {
        bail!("repository devshell did not produce a PATH");
    };
    sanitize_devshell_env(&mut env);
    let env_hash = hash_env(&env);
    let hash = format!("devshell-{}-{}", row.source_hash, env_hash);
    let env_file = env_file_path(paths, &hash);
    write_env_file(&env_file, &env)?;
    let value = store.upsert_nix_env(NewNixEnv {
        hash: hash.clone(),
        kind: "devshell".into(),
        repo: Some(row.repo.clone()),
        source_sha: Some(row.source_sha.clone()),
        source_hash: Some(row.source_hash.clone()),
        packages: Vec::new(),
        env,
        env_file: env_file.to_string_lossy().into_owned(),
        store_path: None,
        state: "ready".into(),
        error: None,
    })?;
    Ok(value)
}

pub async fn detect_devshell(repo: &str, base_sha: &str) -> anyhow::Result<Option<DevshellSource>> {
    let Some(flake) = git_show(repo, base_sha, "flake.nix")? else {
        return Ok(None);
    };
    if !String::from_utf8_lossy(&flake).contains("devShell") {
        return Ok(None);
    }
    let listing = git_output(repo, &["ls-tree", "-r", "--name-only", base_sha])?;
    let paths = devshell_paths(&listing)?;
    let mut hasher = Sha256::new();
    // The devshell identity is its content: the Nix files and flake.lock that
    // define the environment. The base commit is recorded as metadata
    // (source_sha) rather than hashed, so an ordinary branch advance does not
    // re-request approval when the devshell definition is unchanged.
    hasher.update(b"kongchi-devshell-v3\0");
    let mut total = 0usize;
    let mut files = BTreeMap::new();
    for path in &paths {
        let Some(bytes) = git_show(repo, base_sha, path)? else {
            bail!("repository devshell file {path} disappeared while hashing");
        };
        total = total.saturating_add(bytes.len());
        if total > MAX_DEVSHELL_BYTES {
            bail!("repository devshell definition exceeds {MAX_DEVSHELL_BYTES} bytes");
        }
        hasher.update((path.len() as u64).to_le_bytes());
        hasher.update(path.as_bytes());
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
        files.insert(path.clone(), String::from_utf8_lossy(&bytes).into_owned());
    }
    Ok(Some(DevshellSource {
        source_hash: hex(&hasher.finalize()),
        source_sha: base_sha.to_owned(),
        files,
    }))
}

/// The approval hash must cover a complete, locked definition. A missing lock
/// file would let `nix develop` resolve inputs from the network after approval,
/// and silently skipping files past the cap would let changes escape the hash.
fn devshell_paths(listing: &str) -> anyhow::Result<Vec<String>> {
    let mut paths = listing
        .lines()
        .filter(|path| path.ends_with(".nix") || *path == "flake.lock")
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if !paths.iter().any(|path| path == "flake.lock") {
        bail!("repository devshell requires a committed flake.lock");
    }
    if paths.len() > MAX_DEVSHELL_FILES {
        bail!(
            "repository devshell has {} Nix files, exceeding the {MAX_DEVSHELL_FILES} file limit",
            paths.len()
        );
    }
    paths.sort();
    Ok(paths)
}

/// A captured devshell must not be able to redirect trusted verification
/// commands at task-writable paths. Keep only immutable system/store roots in
/// search paths, and drop compiler/tool overrides that point elsewhere.
fn sanitize_devshell_env(env: &mut BTreeMap<String, String>) {
    const PATH_KEYS: [&str; 14] = [
        "PATH",
        "PKG_CONFIG_PATH",
        "CPATH",
        "C_INCLUDE_PATH",
        "CPLUS_INCLUDE_PATH",
        "LIBRARY_PATH",
        "LD_LIBRARY_PATH",
        "PYTHONPATH",
        "NODE_PATH",
        "PERL5LIB",
        "GEM_PATH",
        "RUBYLIB",
        "XDG_DATA_DIRS",
        "MANPATH",
    ];
    for key in PATH_KEYS {
        let Some(value) = env.get(key).cloned() else {
            continue;
        };
        let mut parts = Vec::new();
        for part in value.split(':') {
            if is_trusted_env_path(part) && !parts.iter().any(|seen| seen == part) {
                parts.push(part.to_owned());
            }
        }
        if key == "PATH" {
            for part in DEFAULT_PATH.split(':') {
                if !parts.iter().any(|seen| seen == part) {
                    parts.push(part.to_owned());
                }
            }
        }
        if parts.is_empty() {
            env.remove(key);
        } else {
            env.insert(key.to_owned(), parts.join(":"));
        }
    }
    if let Some(value) = env.get("LOCALE_ARCHIVE") {
        if !is_trusted_env_path(value) {
            env.remove("LOCALE_ARCHIVE");
        }
    }
    let remove = env
        .iter()
        .filter(|(key, value)| {
            key.starts_with("NIX_")
                && (value.contains("/work")
                    || value.contains("/tmp")
                    || value.contains("/home/agent")
                    || value.contains("/dev/shm")
                    || value.contains("../")
                    || value.contains("./")
                    || value.starts_with('/') && !is_trusted_env_path(value))
        })
        .map(|(key, _)| key.clone())
        .collect::<Vec<_>>();
    for key in remove {
        env.remove(&key);
    }
}

fn is_trusted_env_path(value: &str) -> bool {
    value.starts_with("/nix/store/")
        || value.starts_with("/run/current-system/")
        || value.starts_with("/usr/")
        || value.starts_with("/bin/")
        || value.starts_with("/lib/")
        || value.starts_with("/lib64/")
}

fn allow_devshell_key(key: &str) -> bool {
    if key.is_empty()
        || matches!(
            key,
            "HOME"
                | "PWD"
                | "OLDPWD"
                | "SHLVL"
                | "_"
                | "USER"
                | "LOGNAME"
                | "TMPDIR"
                | "TEMP"
                | "TEMPDIR"
                | "NIX_BUILD_TOP"
                | "NIX_STORE"
                | "NIX_LOG_FD"
                | "NIX_BUILD_CORES"
        )
        || matches!(key, "LD_PRELOAD" | "LD_AUDIT" | "GCONV_PATH" | "BASH_ENV")
    {
        return false;
    }
    key == "PATH"
        || key == "PKG_CONFIG_PATH"
        || key == "CPATH"
        || key == "C_INCLUDE_PATH"
        || key == "CPLUS_INCLUDE_PATH"
        || key == "LIBRARY_PATH"
        || key == "LD_LIBRARY_PATH"
        || key == "PYTHONPATH"
        || key == "NODE_PATH"
        || key == "PERL5LIB"
        || key == "GEM_PATH"
        || key == "RUBYLIB"
        || key == "LOCALE_ARCHIVE"
        || key == "XDG_DATA_DIRS"
        || key == "MANPATH"
        || key.starts_with("NIX_")
}

fn env_file_path(paths: &Paths, hash: &str) -> PathBuf {
    paths
        .data_dir
        .join("nix")
        .join("envs")
        .join(format!("{hash}.json"))
}

fn write_env_file(path: &Path, env: &BTreeMap<String, String>) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let body = serde_json::to_vec(env)?;
    if body.len() > 200 * 1024 {
        bail!("sandbox environment file would exceed 200 KiB");
    }
    let temp = path.with_extension("json.tmp");
    std::fs::write(&temp, body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&temp, path)?;
    Ok(())
}

fn hash_env(env: &BTreeMap<String, String>) -> String {
    let mut hasher = Sha256::new();
    for (key, value) in env {
        hasher.update(key.as_bytes());
        hasher.update(b"=");
        hasher.update(value.as_bytes());
        hasher.update(b"\0");
    }
    hex(&hasher.finalize())
}

fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut result, "{byte:02x}");
    }
    result
}

fn clip(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_owned();
    }
    let end = value
        .char_indices()
        .nth(max)
        .map(|(index, _)| index)
        .unwrap_or(value.len());
    format!("{}…", &value[..end])
}

fn git_output(repo: &str, args: &[&str]) -> anyhow::Result<String> {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .context("running git")?;
    if !output.status.success() {
        bail!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn git_show(repo: &str, sha: &str, path: &str) -> anyhow::Result<Option<Vec<u8>>> {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["show", &format!("{sha}:{path}")])
        .output()
        .context("running git show")?;
    if !output.status.success() {
        return Ok(None);
    }
    Ok(Some(output.stdout))
}

fn run_git(repo: &str, args: &[&str]) -> anyhow::Result<()> {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .context("running git")?;
    if !output.status.success() {
        bail!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

struct CapturedOutput {
    status: std::process::ExitStatus,
    stdout: Vec<u8>,
    stderr: String,
}

async fn run_capture(command: &mut Command, timeout_secs: u64) -> anyhow::Result<CapturedOutput> {
    let mut child = command.spawn().context("starting child process")?;
    let stdout = child.stdout.take().context("child stdout was not piped")?;
    let stderr = child.stderr.take().context("child stderr was not piped")?;
    let stdout = read_limited(stdout, MAX_ENV_BYTES);
    let stderr = read_capped(stderr, MAX_LOG_BYTES);
    let (stdout, stderr) =
        tokio::time::timeout(Duration::from_secs(timeout_secs.max(1)), async move {
            let (stdout, stderr) = tokio::join!(stdout, stderr);
            Ok::<_, anyhow::Error>((stdout?, stderr?))
        })
        .await
        .context("child process timed out")??;
    let status = child.wait().await?;
    Ok(CapturedOutput {
        status,
        stdout,
        stderr,
    })
}

async fn read_limited<R>(mut reader: R, max_bytes: usize) -> anyhow::Result<Vec<u8>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut output = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            return Ok(output);
        }
        output.extend_from_slice(&buffer[..read]);
        if output.len() > max_bytes {
            bail!("child output exceeded {max_bytes} bytes");
        }
    }
}

async fn read_capped<R>(mut reader: R, max_bytes: usize) -> anyhow::Result<String>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut output = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        output.extend_from_slice(&buffer[..read]);
        if output.len() > max_bytes {
            let keep = output.len() - max_bytes;
            output.drain(..keep);
        }
    }
    Ok(String::from_utf8_lossy(&output).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> NixConfig {
        NixConfig {
            required: false,
            nixpkgs: Some(PathBuf::from("/nix/store/test-source")),
            ..NixConfig::default()
        }
    }

    #[test]
    fn validates_package_selectors_and_removes_duplicates() {
        let config = config();
        let packages = validate_packages(
            &config,
            &[
                "jq".into(),
                "pkgs.nodejs_22".into(),
                "jq".into(),
                "hello".into(),
            ],
        )
        .unwrap();
        assert_eq!(packages, vec!["hello", "jq", "nodejs_22"]);
        assert!(validate_packages(&config, &["jq..extra".into()]).is_err());
        assert!(validate_packages(&config, &["jq; rm -rf /".into()]).is_err());
        assert!(validate_packages(&config, &["builtins.currentSystem".into()]).is_err());
    }

    #[test]
    fn package_hash_is_stable_and_covers_policy() {
        let config = config();
        let first = package_spec_hash(&config, Path::new("/nix/store/source"), &["jq".into()]);
        let second = package_spec_hash(&config, Path::new("/nix/store/source"), &["jq".into()]);
        assert_eq!(first, second);
        let mut changed = config.clone();
        changed.allow_unfree = true;
        assert_ne!(
            first,
            package_spec_hash(&changed, Path::new("/nix/store/source"), &["jq".into()])
        );
    }

    #[test]
    fn devshell_environment_filter_rejects_host_and_loader_keys() {
        assert!(allow_devshell_key("PATH"));
        assert!(allow_devshell_key("PYTHONPATH"));
        assert!(allow_devshell_key("NIX_CC"));
        assert!(!allow_devshell_key("HOME"));
        assert!(!allow_devshell_key("LD_PRELOAD"));
        assert!(!allow_devshell_key("BASH_ENV"));
    }

    #[test]
    fn devshell_environment_drops_task_writable_paths() {
        let mut env = BTreeMap::from([
            (
                "PATH".to_owned(),
                "/work/bin:relative/bin:/nix/store/tool/bin:/tmp/evil".to_owned(),
            ),
            (
                "LD_LIBRARY_PATH".to_owned(),
                "/work/lib:/nix/store/lib".to_owned(),
            ),
            ("PYTHONPATH".to_owned(), "/work/python".to_owned()),
            ("NIX_CC".to_owned(), "/work/evil-cc".to_owned()),
            (
                "NIX_CFLAGS_COMPILE".to_owned(),
                "-I/nix/store/include".to_owned(),
            ),
            ("NIX_LDFLAGS".to_owned(), "-L./lib".to_owned()),
        ]);
        sanitize_devshell_env(&mut env);
        assert!(!env.contains_key("NIX_LDFLAGS"));
        assert_eq!(
            env.get("PATH").map(String::as_str),
            Some("/nix/store/tool/bin:/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin:/usr/bin:/bin")
        );
        assert_eq!(
            env.get("LD_LIBRARY_PATH").map(String::as_str),
            Some("/nix/store/lib")
        );
        assert!(!env.contains_key("PYTHONPATH"));
        assert!(!env.contains_key("NIX_CC"));
        assert_eq!(
            env.get("NIX_CFLAGS_COMPILE").map(String::as_str),
            Some("-I/nix/store/include")
        );
    }

    #[test]
    fn devshell_hash_listing_fails_closed() {
        assert!(devshell_paths("flake.nix\nflake.lock\nnix/helper.nix\n").is_ok());
        assert!(devshell_paths("flake.nix\nnix/helper.nix\n").is_err());
        let too_many = (0..=MAX_DEVSHELL_FILES)
            .map(|index| format!("nix/{index}.nix"))
            .chain(std::iter::once("flake.lock".to_owned()))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(devshell_paths(&too_many).is_err());
    }

    #[tokio::test]
    async fn detects_devshell_revisions_from_git_and_hashes_nix_files() {
        let dir = std::env::temp_dir().join(format!("kongchi-nix-detect-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(args)
                .status()
                .unwrap();
            assert!(status.success());
        };
        git(&["init", "-q", "-b", "main"]);
        std::fs::write(
            dir.join("flake.nix"),
            "{ outputs = { self }: { devShells.x86_64-linux.default = null; }; }\n",
        )
        .unwrap();
        std::fs::write(dir.join("flake.lock"), "{}\n").unwrap();
        git(&["add", "flake.nix", "flake.lock"]);
        git(&[
            "-c",
            "user.name=Kongchi Test",
            "-c",
            "user.email=test@kongchi.invalid",
            "commit",
            "-q",
            "-m",
            "base",
        ]);
        let sha = std::process::Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        let sha = String::from_utf8(sha.stdout).unwrap().trim().to_owned();
        let first = detect_devshell(dir.to_string_lossy().as_ref(), &sha)
            .await
            .unwrap()
            .unwrap();
        std::fs::write(
            dir.join("flake.nix"),
            "{ outputs = { self }: { devShells.x86_64-linux.default = { }; }; }\n",
        )
        .unwrap();
        git(&["add", "flake.nix"]);
        git(&[
            "-c",
            "user.name=Kongchi Test",
            "-c",
            "user.email=test@kongchi.invalid",
            "commit",
            "-q",
            "-m",
            "change",
        ]);
        let sha = std::process::Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        let sha = String::from_utf8(sha.stdout).unwrap().trim().to_owned();
        let second = detect_devshell(dir.to_string_lossy().as_ref(), &sha)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(first.source_hash, second.source_hash);
        assert_eq!(second.source_sha, sha);
        // The revision snapshots its file contents so change requests can be
        // diffed against the last approved revision.
        assert_eq!(
            second.files.get("flake.nix").map(String::as_str),
            Some("{ outputs = { self }: { devShells.x86_64-linux.default = { }; }; }\n"),
        );
        assert_eq!(
            second.files.get("flake.lock").map(String::as_str),
            Some("{}\n")
        );

        std::fs::write(dir.join("README.md"), "documentation only\n").unwrap();
        git(&["add", "README.md"]);
        git(&[
            "-c",
            "user.name=Kongchi Test",
            "-c",
            "user.email=test@kongchi.invalid",
            "commit",
            "-q",
            "-m",
            "docs",
        ]);
        let sha = std::process::Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        let sha = String::from_utf8(sha.stdout).unwrap().trim().to_owned();
        let third = detect_devshell(dir.to_string_lossy().as_ref(), &sha)
            .await
            .unwrap()
            .unwrap();
        // A documentation-only commit does not change the devshell definition,
        // so the identity (and thus the approval) is unchanged even though the
        // base commit moved. Only the Nix files + flake.lock feed the hash.
        assert_eq!(second.source_hash, third.source_hash);
        assert_eq!(third.source_sha, sha);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn package_selection_is_fail_closed_for_expression_injection() {
        // Nix config handling: selectors are interpolated into the generated
        // build expression, so only identifier-like dotted paths are accepted.
        let config = config();
        assert!(validate_packages(&config, &["hello world".into()]).is_err());
        assert!(validate_packages(&config, &[r#"pkgs."quoted""#.into()]).is_err());
        assert!(validate_packages(&config, &["path/like".into()]).is_err());
        assert!(validate_packages(&config, &["builtins.foo".into()]).is_err());
        assert!(validate_packages(&config, &["-flag".into()]).is_err());
        assert!(validate_packages(&config, &["pkgs.hello".into()]).is_ok());
    }

    #[tokio::test]
    async fn ensure_package_env_rejects_invalid_selectors_before_io() {
        // The public entry point validates selectors before touching the
        // store, filesystem, or nix, so injection payloads fail fast.
        let dir = std::env::temp_dir().join(format!("kongchi-nix-env-{}", Uuid::new_v4()));
        let paths = Paths {
            config_dir: dir.join("config"),
            data_dir: dir.join("data"),
            cache_dir: dir.join("cache"),
            runtime_dir: dir.join("runtime"),
        };
        let store = Store::open_in_memory().unwrap();
        let error = ensure_package_env(
            &config(),
            &paths,
            &store,
            &[r#"evil'); injection; --"#.into()],
        )
        .await
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("invalid character"),
            "{error:#}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nix_system_string_is_identifier_like() {
        assert!(validate_system("x86_64-linux").is_ok());
        assert!(validate_system("aarch64-darwin").is_ok());
        assert!(validate_system("").is_err());
        assert!(validate_system(r#"x86_64-linux"; evil = "#.into()).is_err());
    }
}
