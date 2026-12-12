//! Read-only diagnostics probes for the operator console.
//!
//! Everything here is served on the loopback-only control API. Probes report
//! host and runtime state but never credentials: secret-shaped config keys and
//! URL query values are redacted, and broker request history stores only
//! method/route/status/repo metadata (never bodies, headers or query strings).

use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::Ordering;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use axum::extract::{Query, State};
use axum::Json;
use chrono::Utc;
use kongchi_core::config::SandboxConfig;
use kongchi_core::{Paths, RepoConfig};
use kongchi_opencode::{Endpoint, OpencodeClient};
use kongchi_sandbox::MIN_LANDLOCK_ABI;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::process::Command as TokioCommand;

use super::{ApiError, AppState};
use crate::broker::MAX_REQUEST_HISTORY;

/// Hard limit for every external probe. A probe that exceeds it is reported as
/// a failed check instead of blocking the daemon handler.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_HISTORY_LIMIT: usize = 50;
const ACTIVE_TASK_STATES: &[&str] = &[
    "assigned",
    "running",
    "submitted",
    "verifying",
    "reviewing",
    "changes_requested",
    "merging",
];

static STARTED_AT: OnceLock<Instant> = OnceLock::new();

/// Record daemon start time once so `/diagnostics/info` can report uptime.
pub(super) fn mark_started() {
    let _ = STARTED_AT.get_or_init(Instant::now);
}

fn started_at() -> Instant {
    *STARTED_AT.get_or_init(Instant::now)
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct RepoQuery {
    #[serde(default)]
    repo: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct HistoryQuery {
    #[serde(default)]
    limit: Option<String>,
    #[serde(default)]
    repo: Option<String>,
}

/// Host readiness checks. A repo scope is optional, but when supplied it must
/// name a known repository; unknown scopes are a 404 so the report cannot be
/// used to probe another repository's existence.
pub(super) async fn doctor(
    State(state): State<AppState>,
    Query(query): Query<RepoQuery>,
) -> Result<Json<Value>, ApiError> {
    let repo = resolve_repo_scope(&state, query.repo.as_deref())?;
    let config_path = state.paths.config_file();
    let config_exists = config_path.exists();
    let mut checks = vec![check(
        "daemon",
        "ok",
        format!("pid {} listening on {}", std::process::id(), state.bind),
        None,
    )];
    checks.push(check(
        "config",
        if config_exists { "ok" } else { "warn" },
        if config_exists {
            config_path.display().to_string()
        } else {
            format!("{} (defaults in use)", config_path.display())
        },
        (!config_exists).then_some("run `kongchi init --repo .` to create it"),
    ));
    checks.push(store_check(&state));
    checks.push(provider_check(&state));
    checks.push(disk_check(&state.paths));
    checks.push(git_check().await);

    let limits = crate::commands::sandbox_limits(&state.config.load());
    let probe = kongchi_sandbox::probe_with_cgroup_limits(&limits);
    checks.extend(sandbox_checks(&probe, &state.config.load().sandbox));
    checks.push(opencode_check(&state).await);

    let ok = !checks.iter().any(|check| check["status"] == "fail");
    Ok(Json(json!({
        "ok": ok,
        "generated_at": Utc::now().to_rfc3339(),
        "repo": repo,
        "checks": checks,
        "sandbox": probe,
    })))
}

/// Runtime identity and bounded counters (no config contents).
pub(super) async fn info(
    State(state): State<AppState>,
    Query(query): Query<RepoQuery>,
) -> Result<Json<Value>, ApiError> {
    let repo = resolve_repo_scope(&state, query.repo.as_deref())?;
    let (repo_root, base_branch) = repo_profile(&state, repo.as_deref())?;
    let counts = info_counts(&state, repo.as_deref())?;
    let config_path = state.paths.config_file();
    let managed_host = state.managed_host.read().ok().and_then(|slot| slot.clone());
    Ok(Json(json!({
        "name": "kongchi",
        "version": env!("CARGO_PKG_VERSION"),
        "build": {
            "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
            "target_os": std::env::consts::OS,
        },
        "uptime_secs": started_at().elapsed().as_secs(),
        "pid": std::process::id(),
        "bind": state.bind,
        "generated_at": Utc::now().to_rfc3339(),
        "repo": repo,
        "repo_root": repo_root,
        "base_branch": base_branch,
        "paths": {
            "config_dir": state.paths.config_dir,
            "data_dir": state.paths.data_dir,
            "cache_dir": state.paths.cache_dir,
            "runtime_dir": state.paths.runtime_dir,
            "database": state.paths.database_file(),
        },
        "config": {
            "path": config_path,
            "exists": config_path.exists(),
        },
        "counts": counts,
        "scheduler": {
            "enabled": state.config.load().scheduler.enabled,
            "max_concurrent": state.max_concurrent.load(Ordering::Relaxed),
        },
        "opencode": {
            "external": state.config.load().opencode.external,
            "managed_host_running": managed_host.is_some(),
            "min_version": state.config.load().opencode.min_version,
        },
        "broker": {
            "enabled": state.broker.is_some(),
            "history_limit": MAX_REQUEST_HISTORY,
        },
    })))
}

/// Effective runtime configuration with every secret-shaped key redacted.
pub(super) async fn config(
    State(state): State<AppState>,
    Query(query): Query<RepoQuery>,
) -> Result<Json<Value>, ApiError> {
    let repo = resolve_repo_scope(&state, query.repo.as_deref())?;
    let config_path = state.paths.config_file();
    let mut effective = serde_json::to_value(state.config.load().as_ref()).unwrap_or(Value::Null);
    redact_value(&mut effective);
    Ok(Json(json!({
        "redacted": true,
        "source": "runtime",
        "repo": repo,
        "path": config_path,
        "exists": config_path.exists(),
        "config": effective,
    })))
}

/// Sandbox capability probe plus the limits the launcher would apply.
pub(super) async fn sandbox(
    State(state): State<AppState>,
    Query(query): Query<RepoQuery>,
) -> Result<Json<Value>, ApiError> {
    let repo = resolve_repo_scope(&state, query.repo.as_deref())?;
    let limits = crate::commands::sandbox_limits(&state.config.load());
    let sizes = crate::commands::sandbox_sizes(&state.config.load());
    let probe = kongchi_sandbox::probe_with_cgroup_limits(&limits);
    let checks = sandbox_checks(&probe, &state.config.load().sandbox);
    Ok(Json(json!({
        "repo": repo,
        "probe": probe,
        "limits": limits,
        "sizes": sizes,
        "binary": state.config.load().sandbox.binary,
        "allow_degraded": state.config.load().sandbox.allow_degraded,
        "require_landlock": state.config.load().sandbox.require_landlock,
        "require_user_namespaces": state.config.load().sandbox.require_user_namespaces,
        "require_cgroup_v2": state.config.load().sandbox.require_cgroup_v2,
        "checks": checks,
    })))
}

/// Run a minimal, bounded process probe with a hard timeout. This never
/// returns raw environment values; a timeout is a failed check, not a hang.
pub(super) async fn sandbox_probe(
    State(state): State<AppState>,
    Query(query): Query<RepoQuery>,
) -> Result<Json<Value>, ApiError> {
    let repo = resolve_repo_scope(&state, query.repo.as_deref())?;
    let mut checks = Vec::new();

    let echo = run_bounded(
        "stdio echo",
        "/bin/sh",
        &["-c", "printf kongchi-probe"],
        None,
        PROBE_TIMEOUT,
    )
    .await;
    checks.push(probe_check("stdio echo", &echo));

    if let Some(root) = repo.as_deref() {
        let git = run_bounded(
            "git rev-parse",
            "git",
            &["rev-parse", "--show-toplevel"],
            Some(Path::new(root)),
            PROBE_TIMEOUT,
        )
        .await;
        checks.push(probe_check("git rev-parse", &git));
    }

    let ok = checks.iter().all(|check| check["status"] == "ok");
    let reason = checks
        .iter()
        .find(|check| check["status"] == "failed")
        .and_then(|check| check["reason"].as_str())
        .map(str::to_owned);
    Ok(Json(json!({
        "ok": ok,
        "status": if ok { "ok" } else { "failed" },
        "reason": reason,
        "repo": repo,
        "timeout_ms": PROBE_TIMEOUT.as_millis() as u64,
        "redacted": true,
        "checks": checks,
    })))
}

/// Bounded, newest-first broker request history. Metadata only, never tokens,
/// bodies, headers or query strings.
pub(super) async fn broker_history(
    State(state): State<AppState>,
    Query(query): Query<HistoryQuery>,
) -> Result<Json<Value>, ApiError> {
    let repo = resolve_history_scope(&state, query.repo.as_deref())?;
    let limit = parse_history_limit(query.limit.as_deref())?;
    let requests: Vec<_> = match state.broker.as_ref() {
        Some(broker) => broker
            .request_history(MAX_REQUEST_HISTORY)
            .map_err(|error| ApiError::internal(error.to_string()))?,
        None => Vec::new(),
    }
    .into_iter()
    .filter(|record| record.repo.as_deref() == Some(repo.as_str()))
    .take(limit)
    .collect();
    Ok(Json(json!({
        "requests": requests,
        "limit": limit,
        "cap": MAX_REQUEST_HISTORY,
        "repo": repo,
        "redacted": true,
    })))
}

/// Clear the in-memory broker history. Idempotent; returns how many went away.
/// A repo scope only clears records attributed to that repo. Persisted
/// `broker_requests` audit rows are retained for Overview/Usage, so the
/// response labels the in-memory-only scope explicitly.
pub(super) async fn clear_broker_history(
    State(state): State<AppState>,
    Query(query): Query<RepoQuery>,
) -> Result<Json<Value>, ApiError> {
    let repo = resolve_history_scope(&state, query.repo.as_deref())?;
    let cleared = match state.broker.as_ref() {
        Some(broker) => broker
            .clear_request_history_scoped(Some(repo.as_str()))
            .map_err(|error| ApiError::internal(error.to_string()))?,
        None => 0,
    };
    Ok(Json(json!({
        "cleared": cleared,
        "repo": repo,
        "requests": [],
        "scope": "memory",
        "memory_only": true,
        "persisted_cleared": false,
        "persisted_note": "persisted broker_requests audit rows remain for Overview and Usage",
    })))
}

/// History is repo-scoped. A single registered repository is selected
/// automatically; otherwise the caller must pass one so the route can never
/// return a global, cross-repository view.
fn resolve_history_scope(state: &AppState, raw: Option<&str>) -> Result<String, ApiError> {
    if let Some(raw) = raw.map(str::trim).filter(|repo| !repo.is_empty()) {
        return resolve_repo_scope(state, Some(raw))?
            .ok_or_else(|| ApiError::bad_request("repo is required"));
    }
    let known = known_repos(state)?;
    match known.len() {
        1 => Ok(known.into_iter().next().expect("one known repo")),
        0 => Err(ApiError::bad_request(
            "repo is required; no repositories are registered",
        )),
        _ => Err(ApiError::bad_request(
            "repo is required when multiple repositories are registered",
        )),
    }
}

fn parse_history_limit(raw: Option<&str>) -> Result<usize, ApiError> {
    let Some(raw) = raw.map(str::trim).filter(|raw| !raw.is_empty()) else {
        return Ok(DEFAULT_HISTORY_LIMIT);
    };
    let limit = raw
        .parse::<usize>()
        .map_err(|_| ApiError::bad_request("limit must be a positive integer"))?;
    if limit == 0 {
        return Err(ApiError::bad_request("limit must be a positive integer"));
    }
    Ok(limit.min(MAX_REQUEST_HISTORY))
}

/// Resolve an optional repo scope against repositories the daemon knows about
/// (registered repos plus repos referenced by runs). An unknown value is a
/// 404 rather than a silent global fallback.
fn resolve_repo_scope(state: &AppState, raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw.map(str::trim).filter(|repo| !repo.is_empty()) else {
        return Ok(None);
    };
    let known = known_repos(state)?;
    if known.iter().any(|repo| repo.as_str() == raw) {
        return Ok(Some(raw.to_owned()));
    }
    if let Ok(canonical) = std::fs::canonicalize(raw) {
        let canonical = canonical.to_string_lossy();
        if let Some(found) = known.iter().find(|repo| repo.as_str() == &*canonical) {
            return Ok(Some(found.to_string()));
        }
    }
    Err(ApiError::not_found(format!("repo {raw} not found")))
}

fn known_repos(state: &AppState) -> Result<Vec<String>, ApiError> {
    let mut known: Vec<String> = state
        .store
        .list_repos()?
        .into_iter()
        .map(|repo| repo.path)
        .collect();
    for run in state.store.list_runs()? {
        if !known.iter().any(|repo| repo.as_str() == run.repo.as_str()) {
            known.push(run.repo);
        }
    }
    Ok(known)
}

fn repo_profile(
    state: &AppState,
    repo: Option<&str>,
) -> Result<(Option<String>, Option<String>), ApiError> {
    let root = match repo {
        Some(repo) => Some(repo.to_owned()),
        None => {
            let known = known_repos(state)?;
            if known.len() == 1 {
                known.into_iter().next()
            } else {
                None
            }
        }
    };
    let Some(root) = root else {
        return Ok((None, None));
    };
    let path = Paths::repo_config(Path::new(&root));
    let (config, _) = RepoConfig::load_or_default(&path)
        .map_err(|error| ApiError::internal(error.to_string()))?;
    Ok((Some(root), Some(config.base_branch)))
}

fn info_counts(state: &AppState, repo: Option<&str>) -> Result<Value, ApiError> {
    let Some(repo) = repo else {
        return Ok(json!({
            "runs": state.store.count_runs()?,
            "active_tasks": state.store.count_active_tasks()?,
            "active_agents": state.store.count_active_agents()?,
        }));
    };
    let runs: Vec<_> = state
        .store
        .list_runs()?
        .into_iter()
        .filter(|run| run.repo == repo)
        .collect();
    let mut active_tasks = 0u32;
    let mut active_agents = 0u32;
    for run in &runs {
        for task in state.store.list_tasks(&run.id)? {
            if ACTIVE_TASK_STATES.contains(&task.state.as_str()) {
                active_tasks += 1;
            }
            active_agents += state
                .store
                .list_agents(&task.id)?
                .into_iter()
                .filter(|agent| matches!(agent.state.as_str(), "starting" | "running"))
                .count() as u32;
        }
    }
    Ok(json!({
        "runs": runs.len(),
        "active_tasks": active_tasks,
        "active_agents": active_agents,
    }))
}

fn check(name: &str, status: &str, detail: impl Into<String>, hint: Option<&str>) -> Value {
    let detail: String = detail.into();
    let mut value = json!({
        "name": name,
        "status": status,
        "detail": detail,
    });
    if let Some(hint) = hint {
        value["hint"] = json!(hint);
    }
    value
}

fn store_check(state: &AppState) -> Value {
    match state.store.count_runs() {
        Ok(count) => check("store", "ok", format!("{count} runs readable"), None),
        Err(error) => check(
            "store",
            "fail",
            error.to_string(),
            Some("check the SQLite database path and permissions"),
        ),
    }
}

fn provider_check(state: &AppState) -> Value {
    let broker_count = state
        .broker
        .as_ref()
        .map(|broker| broker.provider_count())
        .unwrap_or(0);
    let file_present = state
        .config
        .load()
        .broker
        .providers_file
        .as_ref()
        .is_some_and(|path| path.exists());
    let present = broker_count > 0 || file_present;
    check(
        "providers",
        if present { "ok" } else { "warn" },
        if present {
            "provider credentials configured".to_owned()
        } else {
            "no provider credentials configured".to_owned()
        },
        (!present).then_some("add a provider through `kongchi host` or the console"),
    )
}

fn disk_check(paths: &Paths) -> Value {
    let dir = &paths.data_dir;
    if let Err(error) = std::fs::create_dir_all(dir) {
        return check(
            "disk",
            "fail",
            format!("cannot create {}: {error}", dir.display()),
            Some("make the data directory writable"),
        );
    }
    let probe = dir.join(format!(".diagnostics-probe-{}", uuid::Uuid::new_v4()));
    match std::fs::write(&probe, b"ok") {
        Ok(()) => {
            let _ = std::fs::remove_file(&probe);
            check("disk", "ok", format!("{} is writable", dir.display()), None)
        }
        Err(error) => check(
            "disk",
            "fail",
            format!("cannot write {}: {error}", dir.display()),
            Some("make the data directory writable"),
        ),
    }
}

async fn git_check() -> Value {
    let run = run_bounded("git", "git", &["--version"], None, PROBE_TIMEOUT).await;
    if run.ok {
        check("git", "ok", run.output, None)
    } else {
        check(
            "git",
            "fail",
            run.reason.unwrap_or_else(|| "git probe failed".to_owned()),
            Some("install git"),
        )
    }
}

/// Result of a bounded external command. `output` is stdout only; stderr is
/// deliberately discarded so an environment dump cannot leak through.
struct ProbeRun {
    ok: bool,
    output: String,
    reason: Option<String>,
    duration_ms: u64,
}

async fn run_bounded(
    _name: &str,
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    limit: Duration,
) -> ProbeRun {
    let started = Instant::now();
    let mut command = TokioCommand::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(dir) = cwd {
        command.current_dir(dir);
    }
    match tokio::time::timeout(limit, command.output()).await {
        Ok(Ok(output)) => {
            let duration_ms = started.elapsed().as_millis() as u64;
            if output.status.success() {
                ProbeRun {
                    ok: true,
                    output: String::from_utf8_lossy(&output.stdout).trim().to_owned(),
                    reason: None,
                    duration_ms,
                }
            } else {
                ProbeRun {
                    ok: false,
                    output: String::new(),
                    reason: Some(format!("{program} exited with {}", output.status)),
                    duration_ms,
                }
            }
        }
        Ok(Err(error)) => ProbeRun {
            ok: false,
            output: String::new(),
            reason: Some(format!("could not start {program}: {error}")),
            duration_ms: started.elapsed().as_millis() as u64,
        },
        Err(_) => ProbeRun {
            ok: false,
            output: String::new(),
            reason: Some(format!(
                "probe timed out after {} ms",
                limit.as_millis() as u64
            )),
            duration_ms: started.elapsed().as_millis() as u64,
        },
    }
}

fn probe_check(name: &str, run: &ProbeRun) -> Value {
    let mut value = json!({
        "name": name,
        "status": if run.ok { "ok" } else { "failed" },
        "duration_ms": run.duration_ms,
    });
    if let Some(reason) = &run.reason {
        value["reason"] = json!(reason);
    }
    value
}

fn sandbox_checks(probe: &kongchi_sandbox::Probe, sandbox: &SandboxConfig) -> Vec<Value> {
    let mut checks = Vec::new();

    checks.push(check(
        "kernel",
        "ok",
        format!("{} ({})", probe.kernel, probe.target_os),
        None,
    ));

    let nix_status = capability_status(probe.nix_store, true, sandbox.allow_degraded);
    checks.push(check(
        "nix store",
        nix_status,
        if probe.nix_store {
            "/nix/store is available for the read-only system view"
        } else {
            "/nix/store is missing"
        },
        (!probe.nix_store).then_some(if nix_status == "fail" {
            "the sandbox launcher needs a NixOS-style /nix/store system view"
        } else {
            "/nix/store is missing; the sandbox will run degraded because allow_degraded is set"
        }),
    ));

    let landlock_ok = probe.landlock_lsm
        && probe
            .landlock_abi
            .is_some_and(|abi| abi >= MIN_LANDLOCK_ABI);
    let landlock_status = capability_status(
        landlock_ok,
        sandbox.require_landlock,
        sandbox.allow_degraded,
    );
    checks.push(check(
        "landlock",
        landlock_status,
        match (probe.landlock_lsm, probe.landlock_abi) {
            (true, Some(abi)) => format!("ABI {abi} (minimum {MIN_LANDLOCK_ABI})"),
            (true, None) => "LSM present but ABI query failed".to_owned(),
            (false, _) => "not enabled in the kernel LSM list".to_owned(),
        },
        (!landlock_ok).then_some(if landlock_status == "fail" {
            "enable Landlock in the kernel; require_landlock is set and allow_degraded is false"
        } else {
            "Landlock is unavailable; the sandbox will run degraded because require_landlock is disabled or allow_degraded is set"
        }),
    ));

    let user_namespaces_status = capability_status(
        probe.user_namespaces,
        sandbox.require_user_namespaces,
        sandbox.allow_degraded,
    );
    checks.push(check(
        "user namespaces",
        user_namespaces_status,
        probe.user_namespaces_detail.clone(),
        (!probe.user_namespaces).then_some(if user_namespaces_status == "fail" {
            "enable unprivileged user namespaces; require_user_namespaces is set and allow_degraded is false"
        } else {
            "user namespaces are unavailable; the sandbox will run degraded because require_user_namespaces is disabled or allow_degraded is set"
        }),
    ));

    let cgroup_status = capability_status(
        probe.cgroup_limits,
        sandbox.require_cgroup_v2,
        sandbox.allow_degraded,
    );
    checks.push(check(
        "cgroup v2",
        cgroup_status,
        format!(
            "{}; per-jail limits: {}",
            probe.cgroup_detail, probe.cgroup_limits_detail
        ),
        (!probe.cgroup_limits).then_some(if cgroup_status == "fail" {
            "require_cgroup_v2 is set but memory/pids/cpu limits cannot be applied; delegate the controllers through systemd or disable the requirement"
        } else {
            "rlimits still apply; delegating cgroup controllers through systemd enables memory/pids/cpu limits without Kongchi running as root"
        }),
    ));

    checks
}

/// A missing capability fails the doctor only when the configured policy
/// requires it and degradation is not allowed; otherwise it is a warning.
fn capability_status(available: bool, required: bool, allow_degraded: bool) -> &'static str {
    if available {
        "ok"
    } else if required && !allow_degraded {
        "fail"
    } else {
        "warn"
    }
}

async fn opencode_check(state: &AppState) -> Value {
    let Some((url, password)) = super::host_settings(state) else {
        return check(
            "opencode",
            "warn",
            "no OpenCode host is configured or running",
            Some("start the managed host or configure opencode.server"),
        );
    };
    let Ok(url) = url::Url::parse(&url) else {
        return check(
            "opencode",
            "fail",
            "the configured OpenCode URL is invalid",
            Some("fix opencode.server"),
        );
    };
    let Ok(client) = OpencodeClient::new(&Endpoint::new(url, password)) else {
        return check(
            "opencode",
            "fail",
            "could not build the OpenCode client",
            None,
        );
    };
    match tokio::time::timeout(Duration::from_secs(2), client.info()).await {
        Ok(Ok(info)) => check(
            "opencode",
            "ok",
            format!("version {} (pid {})", info.version, info.pid.unwrap_or(0)),
            None,
        ),
        Ok(Err(_)) => check(
            "opencode",
            "fail",
            "the OpenCode API probe failed",
            Some("check the host URL and authentication"),
        ),
        Err(_) => check(
            "opencode",
            "warn",
            "OpenCode did not answer within 2 seconds",
            Some("check the host process"),
        ),
    }
}

fn redact_value(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, value) in map.iter_mut() {
                if is_secret_key(key) {
                    let empty =
                        value.is_null() || value.as_str().is_some_and(|text| text.is_empty());
                    *value = if empty {
                        Value::Null
                    } else {
                        Value::String("[redacted]".into())
                    };
                } else {
                    redact_value(value);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_value(item);
            }
        }
        Value::String(text) => redact_url_credentials(text),
        _ => {}
    }
}

fn is_secret_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    [
        "token",
        "secret",
        "password",
        "credential",
        "authorization",
        "key",
    ]
    .iter()
    .any(|needle| key.contains(needle))
}

/// Strip userinfo and redact secret-shaped URL query values. Non-secret query
/// parameters are preserved so the report stays useful.
fn redact_url_credentials(text: &mut String) {
    let Ok(mut url) = url::Url::parse(text) else {
        return;
    };
    let mut changed = false;
    if !url.username().is_empty() || url.password().is_some() {
        let _ = url.set_username("[redacted]");
        let _ = url.set_password(Some("[redacted]"));
        changed = true;
    }
    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    if pairs.iter().any(|(key, _)| is_secret_key(key)) {
        {
            let mut query = url.query_pairs_mut();
            query.clear();
            for (key, value) in pairs {
                if is_secret_key(&key) {
                    query.append_pair(&key, "redacted");
                } else {
                    query.append_pair(&key, &value);
                }
            }
        }
        changed = true;
    }
    if changed {
        *text = url.to_string();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kongchi_core::KongchiConfig;

    #[test]
    fn config_redaction_hides_secret_values_and_url_credentials() {
        let mut config = KongchiConfig::default();
        config.opencode.password = Some("inline-password".into());
        config.opencode.password_file = Some("/tmp/password-file".into());
        config.opencode.server =
            Some("https://user:secret@example.test/api?token=query-secret&region=us".into());
        config.broker.admin_token = Some("admin-token".into());
        config.broker.encryption_key_file = Some("/tmp/broker.key".into());
        config.broker.public_url =
            Some("https://broker.test/proxy?api_key=broker-query-secret&mode=fast".into());

        let mut value = serde_json::to_value(&config).unwrap();
        redact_value(&mut value);
        let text = value.to_string();

        for secret in [
            "inline-password",
            "admin-token",
            "query-secret",
            "broker-query-secret",
            "/tmp/password-file",
            "/tmp/broker.key",
        ] {
            assert!(!text.contains(secret), "leaked {secret}: {text}");
        }
        assert!(!text.contains("user:"), "url userinfo kept: {text}");
        assert_eq!(value["opencode"]["password"], "[redacted]");
        assert_eq!(value["broker"]["admin_token"], "[redacted]");
        assert_eq!(value["server"]["bind"], "127.0.0.1:8787");
        let server = value["opencode"]["server"].as_str().expect("server url");
        assert!(
            server.contains("region=us"),
            "non-secret query dropped: {server}"
        );
        assert!(
            server.contains("redacted"),
            "query secret not marked: {server}"
        );
        let public = value["broker"]["public_url"].as_str().expect("public url");
        assert!(
            public.contains("mode=fast"),
            "non-secret query dropped: {public}"
        );
        assert!(
            public.contains("redacted"),
            "query secret not marked: {public}"
        );
    }

    #[test]
    fn empty_secret_values_stay_null() {
        let mut value = json!({ "token": "", "nested": [{"password": null}] });
        redact_value(&mut value);
        assert_eq!(value["token"], Value::Null);
        assert_eq!(value["nested"][0]["password"], Value::Null);
    }

    #[tokio::test]
    async fn bounded_probe_reports_timeout_as_a_failed_check() {
        let run = run_bounded(
            "sleep",
            "/bin/sh",
            &["-c", "sleep 5"],
            None,
            Duration::from_millis(50),
        )
        .await;
        assert!(!run.ok, "timeout must fail the probe");
        assert!(
            run.reason
                .as_deref()
                .is_some_and(|reason| reason.contains("timed out")),
            "unexpected reason: {:?}",
            run.reason
        );
        assert!(run.duration_ms >= 40);
    }

    #[tokio::test]
    async fn bounded_probe_succeeds_for_a_short_command() {
        let run = run_bounded(
            "echo",
            "/bin/sh",
            &["-c", "printf kongchi-probe"],
            None,
            Duration::from_secs(2),
        )
        .await;
        assert!(run.ok, "echo probe failed: {:?}", run.reason);
        assert_eq!(run.output, "kongchi-probe");
    }

    #[test]
    fn sandbox_checks_honor_configured_degradation() {
        let probe = kongchi_sandbox::Probe {
            target_os: "linux",
            kernel: "test-kernel".into(),
            landlock_lsm: false,
            landlock_abi: None,
            user_namespaces: false,
            user_namespaces_detail: "disabled".into(),
            cgroup_v2: false,
            cgroup_detail: "disabled".into(),
            cgroup_limits: false,
            cgroup_limits_detail: "disabled".into(),
            nix_store: true,
            issues: Vec::new(),
            required_ok: false,
        };
        let status = |checks: &[Value], name: &str| {
            checks
                .iter()
                .find(|check| check["name"] == name)
                .and_then(|check| check["status"].as_str())
                .expect("check")
                .to_owned()
        };

        let mut strict = KongchiConfig::default().sandbox;
        let checks = sandbox_checks(&probe, &strict);
        assert_eq!(status(&checks, "landlock"), "fail");
        assert_eq!(status(&checks, "user namespaces"), "fail");

        strict.require_landlock = false;
        strict.require_user_namespaces = false;
        let checks = sandbox_checks(&probe, &strict);
        assert_eq!(status(&checks, "landlock"), "warn");
        assert_eq!(status(&checks, "user namespaces"), "warn");

        strict.require_landlock = true;
        strict.require_user_namespaces = true;
        strict.allow_degraded = true;
        let checks = sandbox_checks(&probe, &strict);
        assert_eq!(status(&checks, "landlock"), "warn");
        assert_eq!(status(&checks, "user namespaces"), "warn");
    }

    #[test]
    fn history_limit_rejects_zero_and_clamps_to_the_cap() {
        assert_eq!(parse_history_limit(None).unwrap(), DEFAULT_HISTORY_LIMIT);
        assert!(parse_history_limit(Some("0")).is_err());
        assert_eq!(
            parse_history_limit(Some("9999")).unwrap(),
            MAX_REQUEST_HISTORY
        );
    }
}
