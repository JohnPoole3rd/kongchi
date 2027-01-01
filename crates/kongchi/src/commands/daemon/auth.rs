//! Password-protected console users, sessions, and repository authorization.
//!
//! The console serves on any bind address and is guarded here. Authentication
//! is a session cookie; local CLI clients use the `0600` control token written
//! at daemon startup.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration as StdDuration, Instant};

use argon2::password_hash::{PasswordHash, SaltString};
use argon2::{Argon2, PasswordHasher, PasswordVerifier};
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post, put};
use axum::{Extension, Json, Router};
use chrono::{SecondsFormat, Utc};
use kongchi_core::Paths;
use kongchi_git::Repo;
use kongchi_store::{
    ConsoleAuthEvent, ConsoleUser, ConsoleUserUpdate, NewConsoleAudit, NewConsoleUser,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::form_urlencoded;
use uuid::Uuid;

use super::transport_hardening;
use super::{ApiError, AppState};

pub(super) const SESSION_COOKIE: &str = "kongchi_session";
const SESSION_TTL_SECONDS: i64 = 12 * 60 * 60;
/// WEB-004: session idle window. A session whose persisted `last_seen` is
/// older than this is rejected (and pruned) even when the absolute
/// `SESSION_TTL_SECONDS` has not elapsed; `last_seen` refreshes on every
/// successful use, and the refresh never extends the absolute expiry.
const SESSION_IDLE_TIMEOUT_SECONDS: i64 = 2 * 60 * 60;
const LOGIN_WINDOW: StdDuration = StdDuration::from_secs(10 * 60);
const LOGIN_LOCK: StdDuration = StdDuration::from_secs(5 * 60);
const MAX_LOGIN_FAILURES: u32 = 5;
/// Global failure budget across all usernames (red-team L1). The per-name
/// counter resets when an attacker rotates usernames; this budget caps the
/// aggregate so credential stuffing cannot run indefinitely.
const MAX_GLOBAL_LOGIN_FAILURES: u32 = 25;
/// Upper bound on tracked per-name failure entries (red-team L6): a spray of
/// unique usernames must not grow the throttle map without limit. Expired
/// entries are pruned first; arbitrary overflow entries are evicted after.
const MAX_TRACKED_LOGIN_NAMES: usize = 4096;
/// WEB-001: per-source failure budget — every username attempted from one
/// source (peer address, or the first `X-Forwarded-For` hop behind a trusted
/// proxy). Kept strictly below the global budget so a single noisy source is
/// contained before it can exhaust the aggregate and lock everyone out.
const MAX_SOURCE_LOGIN_FAILURES: u32 = 10;
/// WEB-001: upper bound on tracked source entries, mirroring
/// `MAX_TRACKED_LOGIN_NAMES`: a spray of spoofed source keys (only possible
/// when forwarding headers are trusted) must not grow the map without limit.
const MAX_TRACKED_LOGIN_SOURCES: usize = 1024;
/// WEB-001: header carrying the original client address when a trusted proxy
/// sits in front of the daemon.
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
/// A real Argon2 hash so a missing user takes the same verification path as a
/// wrong password. This avoids a trivial user-enumeration timing signal.
static DUMMY_PASSWORD_HASH: OnceLock<String> = OnceLock::new();

#[derive(Debug, Default)]
struct LoginFailure {
    failures: u32,
    first: Option<Instant>,
    locked_until: Option<Instant>,
}

pub(super) struct AuthState {
    pub required: bool,
    pub control_token: String,
    failures: Mutex<HashMap<String, LoginFailure>>,
    /// WEB-001: per-source failure budget, keyed by the attributed login
    /// source (peer IP, or the first `X-Forwarded-For` hop in proxy mode).
    source_failures: Mutex<HashMap<String, LoginFailure>>,
    global_failures: Mutex<LoginFailure>,
}

impl AuthState {
    pub fn new(control_token: String) -> Self {
        Self {
            required: true,
            control_token,
            failures: Mutex::new(HashMap::new()),
            source_failures: Mutex::new(HashMap::new()),
            global_failures: Mutex::new(LoginFailure::default()),
        }
    }

    #[cfg(test)]
    pub fn disabled() -> Self {
        Self {
            required: false,
            control_token: "test-control-token".into(),
            failures: Mutex::new(HashMap::new()),
            source_failures: Mutex::new(HashMap::new()),
            global_failures: Mutex::new(LoginFailure::default()),
        }
    }

    fn login_allowed(&self, name: &str, source: &str) -> bool {
        let now = Instant::now();
        // Global budget (red-team L1): too many failures across any usernames
        // locks out every name until the lock window passes.
        if let Ok(global) = self.global_failures.lock() {
            if global.locked_until.is_some_and(|until| until > now) {
                return false;
            }
        }
        // WEB-001: per-source budget — one noisy source is contained on its
        // own without cascading to other sources or resetting the global
        // budget.
        if let Ok(sources) = self.source_failures.lock() {
            if entry_locked(&sources, source, now) {
                return false;
            }
        }
        let Ok(mut failures) = self.failures.lock() else {
            return false;
        };
        let key = name.to_ascii_lowercase();
        let Some(entry) = failures.get_mut(&key) else {
            return true;
        };
        if entry.locked_until.is_some_and(|until| until > now) {
            return false;
        }
        if entry
            .first
            .is_some_and(|first| now.duration_since(first) > LOGIN_WINDOW)
        {
            failures.remove(&key);
        }
        true
    }

    fn record_login_failure(&self, name: &str, source: &str) {
        let now = Instant::now();
        // Global budget across all names (red-team L1).
        if let Ok(mut global) = self.global_failures.lock() {
            if global
                .first
                .is_none_or(|first| now.duration_since(first) > LOGIN_WINDOW)
            {
                global.failures = 0;
                global.first = Some(now);
                global.locked_until = None;
            }
            global.failures = global.failures.saturating_add(1);
            if global.failures >= MAX_GLOBAL_LOGIN_FAILURES {
                global.locked_until = Some(now + LOGIN_LOCK);
            }
        }
        // WEB-001: per-source budget across all usernames from this source,
        // bounded like the per-name map (red-team L6).
        if let Ok(mut sources) = self.source_failures.lock() {
            bound_throttle_map(&mut sources, MAX_TRACKED_LOGIN_SOURCES, now);
            record_failure_entry(&mut sources, source, MAX_SOURCE_LOGIN_FAILURES, now);
        }
        // Per-name budget, bounded the same way: drop entries whose window
        // has passed or that are no longer locked, then arbitrary overflow
        // entries if still at capacity. The global budget above still caps
        // aggregate spray damage even when per-name history is evicted.
        let Ok(mut failures) = self.failures.lock() else {
            return;
        };
        bound_throttle_map(&mut failures, MAX_TRACKED_LOGIN_NAMES, now);
        record_failure_entry(&mut failures, name, MAX_LOGIN_FAILURES, now);
    }

    fn clear_login_failures(&self, name: &str, source: &str) {
        if let Ok(mut failures) = self.failures.lock() {
            failures.remove(&name.to_ascii_lowercase());
        }
        // WEB-001: a successful sign-in also clears the source's failure
        // history, so one good login refreshes the source's budget.
        if let Ok(mut sources) = self.source_failures.lock() {
            sources.remove(&source.to_ascii_lowercase());
        }
    }
}

/// WEB-001: true when the entry for `key` in `map` is currently locked.
fn entry_locked(map: &HashMap<String, LoginFailure>, key: &str, now: Instant) -> bool {
    map.get(&key.to_ascii_lowercase())
        .is_some_and(|entry| entry.locked_until.is_some_and(|until| until > now))
}

/// WEB-001: record one failure against `key`, resetting the window when it
/// has passed and locking the entry at `threshold` failures.
fn record_failure_entry(
    map: &mut HashMap<String, LoginFailure>,
    key: &str,
    threshold: u32,
    now: Instant,
) {
    let entry = map.entry(key.to_ascii_lowercase()).or_default();
    if entry
        .first
        .is_none_or(|first| now.duration_since(first) > LOGIN_WINDOW)
    {
        entry.failures = 0;
        entry.first = Some(now);
        entry.locked_until = None;
    }
    entry.failures = entry.failures.saturating_add(1);
    if entry.failures >= threshold {
        entry.locked_until = Some(now + LOGIN_LOCK);
    }
}

/// WEB-001 (red-team L6): bound a throttle map — drop entries whose window
/// has passed or that are no longer locked, then evict arbitrary overflow
/// entries if still at capacity.
fn bound_throttle_map(map: &mut HashMap<String, LoginFailure>, capacity: usize, now: Instant) {
    if map.len() >= capacity {
        map.retain(|_, entry| {
            entry.locked_until.is_some_and(|until| until > now)
                || entry
                    .first
                    .is_none_or(|first| now.duration_since(first) <= LOGIN_WINDOW)
        });
        while map.len() >= capacity {
            let Some(overflow) = map.keys().next().cloned() else {
                break;
            };
            map.remove(&overflow);
        }
    }
}

/// WEB-001: attribute a login attempt to a source for the per-source budget.
///
/// Reuses the `transport_hardening` proxy trust model: the first
/// `X-Forwarded-For` hop is consulted only when the deployment runs in
/// plain-HTTP/proxy mode (the `allow_plain_http` opt-in) or the listener
/// itself is configured with TLS — otherwise the TCP peer address is
/// authoritative and client-supplied forwarding headers are ignored. Without
/// connect info the source degrades to a shared `unknown` key.
fn login_failure_source(
    peer: Option<SocketAddr>,
    headers: &HeaderMap,
    proxy_trusted: bool,
) -> String {
    if proxy_trusted {
        if let Some(value) = headers
            .get(X_FORWARDED_FOR)
            .and_then(|value| value.to_str().ok())
        {
            if let Some(first) = value.split(',').next() {
                let candidate = first.trim();
                if !candidate.is_empty() {
                    return clip(candidate, 64);
                }
            }
        }
    }
    peer.map(|peer| peer.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

#[derive(Clone, Debug)]
pub(super) struct AuthUser {
    pub id: String,
    pub name: String,
    pub color: String,
    pub is_admin: bool,
    repos: Option<Arc<HashSet<String>>>,
}

impl AuthUser {
    pub fn local_admin() -> Self {
        Self {
            id: "local".into(),
            name: "local".into(),
            color: "#8b8b8b".into(),
            is_admin: true,
            repos: None,
        }
    }

    fn from_user(store: &kongchi_store::Store, user: ConsoleUser) -> anyhow::Result<Self> {
        let repos = if user.is_admin {
            None
        } else {
            Some(Arc::new(
                store.console_user_repos(&user.id)?.into_iter().collect(),
            ))
        };
        Ok(Self {
            id: user.id,
            name: user.name,
            color: user.color,
            is_admin: user.is_admin,
            repos,
        })
    }

    pub fn can_access_repo(&self, repo: &str) -> bool {
        self.is_admin
            || self
                .repos
                .as_ref()
                .is_some_and(|repos| repos.contains(repo))
    }

    pub fn require_repo(&self, repo: &str) -> Result<(), ApiError> {
        if self.can_access_repo(repo) {
            Ok(())
        } else {
            Err(ApiError::with_code(
                StatusCode::FORBIDDEN,
                "repo_forbidden",
                "you do not have access to this repository",
            ))
        }
    }
}

#[cfg(test)]
impl AuthUser {
    /// Test constructor: a non-admin console user scoped to the given repos.
    pub(super) fn for_tests(id: &str, name: &str, repos: &[&str]) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            color: "#8b8b8b".into(),
            is_admin: false,
            repos: Some(Arc::new(
                repos
                    .iter()
                    .map(|repo| (*repo).to_owned())
                    .collect::<HashSet<String>>(),
            )),
        }
    }
}

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/auth/me", get(me))
        .route("/api/v1/auth/setup", post(setup))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/ui/users", get(list_users).post(create_user))
        .route(
            "/api/v1/ui/users/{id}",
            patch(update_user).delete(delete_user),
        )
        .route("/api/v1/ui/users/{id}/repos", put(set_user_repos))
        // WEB-004: "log out everywhere" admin action alongside the existing
        // per-user delete on password change.
        .route(
            "/api/v1/ui/users/{id}/invalidate-sessions",
            post(invalidate_user_sessions),
        )
        .route("/api/v1/ui/users/audit", get(list_audit))
}

pub(super) async fn require_console_auth(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    if !state.auth.required {
        request.extensions_mut().insert(AuthUser::local_admin());
        return next.run(request).await;
    }

    let path = request.uri().path().to_owned();
    let public = is_public_path(&path);
    let authenticated = match authenticate(&state, &request) {
        Ok(user) => user,
        Err(error) => {
            tracing::error!(error = %error, "console authentication lookup failed");
            return internal_auth_error();
        }
    };

    if public {
        if let Some(user) = authenticated {
            request.extensions_mut().insert(user);
        }
        return next.run(request).await;
    }

    let Some(user) = authenticated else {
        return unauthorized();
    };

    if !user.is_admin && is_admin_only(request.method(), &path) {
        return forbidden("administrator permission is required");
    }
    if !user.is_admin {
        if let Err(error) = authorize_repo_request(&state, &user, &request) {
            return error.into_response();
        }
    }

    request.extensions_mut().insert(user);
    next.run(request).await
}

pub(super) async fn audit_console_action(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let user = request.extensions().get::<AuthUser>().cloned();
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let query = request.uri().query().unwrap_or_default().to_owned();
    let Some(user) = user else {
        return next.run(request).await;
    };
    if matches!(method, Method::GET | Method::HEAD | Method::OPTIONS)
        || path.starts_with("/api/v1/auth/")
    {
        return next.run(request).await;
    }
    let repo = query_value(&query, "repo")
        .or_else(|| query_value(&query, "path"))
        .map(|repo| clip(&repo, 500));
    let action = clip(&format!("{} {}", method.as_str(), path), 300);
    let target = Some(clip(&path, 300));
    let detail = (!query.is_empty()).then(|| clip(&query, 300));
    let response = next.run(request).await;
    let status = response.status().as_u16() as i64;
    let _ = state.store.record_console_audit(NewConsoleAudit {
        user_id: Some(user.id),
        user_name: user.name,
        user_color: user.color,
        action,
        repo,
        target,
        detail,
        status,
    });
    response
}

/// WEB-003 (audit pass #2): record a console auth lifecycle event in the
/// audit trail through the store's auth-event wrapper. `user_id` is `None`
/// when the attempted identity could not be resolved (e.g. an unknown login
/// name); `detail` must stay non-secret — it is stored plaintext and shown
/// in the console audit list. 429 responses are deliberately not audited so
/// lockout spam cannot flood the trail.
fn audit_auth_event(
    state: &AppState,
    event: ConsoleAuthEvent,
    user_id: Option<&str>,
    user_name: &str,
    detail: Option<&str>,
    status: i64,
) {
    let _ = state
        .store
        .record_console_auth_event(event, user_id, user_name, detail, status);
}

fn is_public_path(path: &str) -> bool {
    path == "/"
        || path == "/health"
        || path.starts_with("/assets/")
        // PWA statics must load pre-login (v1 A4): the manifest, the
        // service worker, and icons are referenced by the unauthenticated
        // console shell.
        || path == "/sw.js"
        || path == "/manifest.webmanifest"
        || path.starts_with("/icons/")
        || path.starts_with("/api/v1/auth/")
        || path == "/mcp"
        || path.starts_with("/mcp/")
        || path == "/api/v1/mcp/sessions"
        || path.starts_with("/api/v1/mcp/sessions/")
}

fn is_admin_only(method: &Method, path: &str) -> bool {
    if path == "/api/v1/info"
        || path.starts_with("/api/v1/diagnostics")
        || path == "/api/v1/scheduler"
        || path == "/api/v1/nix"
        || path.starts_with("/api/v1/devshells")
        || path == "/api/v1/host-config"
        || path.starts_with("/api/v1/ui/users")
        || path.starts_with("/api/v1/ui/settings")
        || path.starts_with("/api/v1/ui/providers")
        || path.starts_with("/api/v1/ui/hosts")
        || path.starts_with("/api/v1/ui/usage")
        || path.starts_with("/api/v1/ui/archive")
        || path == "/api/v1/ui/opencode/restart"
        || path == "/api/v1/ui/restart"
        || path.starts_with("/api/v1/ui/repos/branches/cleanup")
        || path.starts_with("/api/v1/ui/repos/playbook/decide")
        || path.starts_with("/api/v1/ui/repos/playbook/revert")
    {
        return true;
    }
    if path.starts_with("/api/v1/ui/repos/settings")
        && !matches!(*method, Method::GET | Method::HEAD)
    {
        return true;
    }
    if path == "/api/v1/ui/repos" && !matches!(*method, Method::GET | Method::HEAD) {
        return true;
    }
    false
}

fn authenticate(state: &AppState, request: &Request) -> anyhow::Result<Option<AuthUser>> {
    if let Some(token) = bearer_token(request) {
        if constant_time_eq(token.as_bytes(), state.auth.control_token.as_bytes()) {
            return Ok(Some(AuthUser::local_admin()));
        }
    }
    let Some(token) = session_cookie(request) else {
        return Ok(None);
    };
    let Some(user) = state
        .store
        .console_session_user(&token_hash(&token), SESSION_IDLE_TIMEOUT_SECONDS)?
    else {
        return Ok(None);
    };
    Ok(Some(AuthUser::from_user(&state.store, user)?))
}

fn authorize_repo_request(
    state: &AppState,
    user: &AuthUser,
    request: &Request,
) -> Result<(), ApiError> {
    let path = request.uri().path();
    if let Some(query) = request.uri().query() {
        for (key, value) in form_urlencoded::parse(query.as_bytes()) {
            if key == "repo" || key == "path" {
                let repo = value.trim();
                if !repo.is_empty() {
                    user.require_repo(repo)?;
                }
            }
        }
    }

    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if segments.first() != Some(&"api") || segments.get(1) != Some(&"v1") {
        return Ok(());
    }
    if segments.get(2) == Some(&"runs") {
        if let Some(id) = segments.get(3) {
            if let Some(run) = state.store.get_run(id)? {
                user.require_repo(&run.repo)?;
            }
        }
    } else if segments.get(2) == Some(&"tasks") {
        if let Some(id) = segments.get(3) {
            if let Some(task) = state.store.get_task(id)? {
                if let Some(run) = state.store.get_run(&task.run_id)? {
                    user.require_repo(&run.repo)?;
                }
            }
        }
    } else if segments.get(2) == Some(&"agent-sessions") {
        if let Some(id) = segments.get(3) {
            let session = state.store.find_agent_session(id)?.or_else(|| {
                state
                    .store
                    .list_recent_agent_sessions(1000)
                    .ok()?
                    .into_iter()
                    .find(|session| session.id == *id || session.session_id == *id)
            });
            if let Some(session) = session {
                if let Some(task) = state.store.get_task(&session.task_id)? {
                    if let Some(run) = state.store.get_run(&task.run_id)? {
                        user.require_repo(&run.repo)?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": {
                "code": "login_required",
                "message": "sign in to use the Kongchi console",
            }
        })),
    )
        .into_response()
}

fn forbidden(message: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": { "code": "forbidden", "message": message }
        })),
    )
        .into_response()
}

fn internal_auth_error() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({
            "error": { "code": "auth_error", "message": "console authentication is unavailable" }
        })),
    )
        .into_response()
}

fn bearer_token(request: &Request) -> Option<&str> {
    request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
}

fn session_cookie(request: &Request) -> Option<String> {
    let cookies = request
        .headers()
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())?;
    cookies.split(';').find_map(|part| {
        let (name, value) = part.trim().split_once('=')?;
        (name == SESSION_COOKIE
            && value.len() == 64
            && value.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| value.to_owned())
    })
}

fn query_value(query: &str, key: &str) -> Option<String> {
    form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
        .filter(|value| !value.trim().is_empty())
}

pub(super) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}

fn token_hash(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex(&hasher.finalize())
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

pub(super) fn random_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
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

pub(super) fn write_control_token(paths: &Paths, token: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::create_dir_all(&paths.runtime_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ =
            std::fs::set_permissions(&paths.runtime_dir, std::fs::Permissions::from_mode(0o700));
    }
    let path = paths.runtime_dir.join("control.token");
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(token.as_bytes())?;
    file.write_all(b"\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn hash_password(password: &str) -> Result<String, ApiError> {
    let salt = SaltString::encode_b64(Uuid::new_v4().as_bytes())
        .map_err(|error| internal_error("password_salt", error))?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|error| internal_error("password_hash", error))
}

fn verify_password(hash: &str, password: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

fn validate_password(password: &str) -> Result<(), ApiError> {
    let length = password.chars().count();
    if !(12..=200).contains(&length) || password.contains('\0') {
        return Err(ApiError::bad_request(
            "password must be 12 to 200 characters and contain no NUL",
        ));
    }
    Ok(())
}

fn validate_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if !(2..=40).contains(&name.chars().count()) {
        return Err(ApiError::bad_request("name must be 2 to 40 characters"));
    }
    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, ' ' | '_' | '-' | '.'))
    {
        return Err(ApiError::bad_request(
            "name may contain letters, numbers, spaces, dots, dashes, and underscores",
        ));
    }
    Ok(name.to_owned())
}

fn validate_color(color: &str) -> Result<String, ApiError> {
    let color = color.trim().to_ascii_lowercase();
    if color.is_empty() {
        return Ok("#e8792f".into());
    }
    let Some(hex) = color.strip_prefix('#') else {
        return Err(ApiError::bad_request("color must be a #rrggbb value"));
    };
    if hex.len() != 6 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ApiError::bad_request("color must be a #rrggbb value"));
    }
    Ok(color)
}

fn session_expiry() -> String {
    (Utc::now() + chrono::Duration::seconds(SESSION_TTL_SECONDS))
        .to_rfc3339_opts(SecondsFormat::Millis, true)
}

/* The `Secure` flag follows the transport actually used (V2-01, see
`transport_hardening::session_cookie_secure`): the listener's own TLS, or a
terminating proxy reporting `https` via `X-Forwarded-Proto`. A plaintext
deployment keeps the cookie without `Secure`, because browsers would reject
it and the login would silently fail. HttpOnly and SameSite=Strict always
guard the token against XSS and cross-site use. */
fn session_cookie_header(token: &str, secure: bool) -> String {
    let secure_flag = if secure { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL_SECONDS}{secure_flag}"
    )
}

fn clear_cookie_header(secure: bool) -> String {
    let secure_flag = if secure { "; Secure" } else { "" };
    format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure_flag}")
}

/// True when the request arrived over TLS terminated in front of the daemon,
/// detected via the standard `X-Forwarded-Proto` header.
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");

fn request_is_https(headers: &HeaderMap) -> bool {
    headers
        .get(X_FORWARDED_PROTO)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .next()
                .is_some_and(|proto| proto.trim().eq_ignore_ascii_case("https"))
        })
}

/// Map an internal error to a generic client-facing message while recording the
/// detail server-side (red-team L3: keep implementation/store details out of
/// the HTTP response).
fn internal_error(context: &str, error: impl std::fmt::Display) -> ApiError {
    tracing::warn!(context, error = %error, "console request failed");
    ApiError::internal("internal error; see the daemon log for details")
}

fn with_cookie<T: IntoResponse>(body: T, cookie: Option<String>) -> Response {
    let mut response = body.into_response();
    if let Some(cookie) = cookie {
        if let Ok(value) = HeaderValue::from_str(&cookie) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response
}

fn create_session(
    state: &AppState,
    user: &ConsoleUser,
    secure: bool,
) -> Result<(String, String), ApiError> {
    let token = random_token();
    state
        .store
        .create_console_session(&user.id, &token_hash(&token), &session_expiry())?;
    Ok((token.clone(), session_cookie_header(&token, secure)))
}

fn user_json(state: &AppState, user: &ConsoleUser) -> Result<Value, ApiError> {
    let mut value =
        serde_json::to_value(user).map_err(|error| internal_error("serialize_user", error))?;
    if let Some(object) = value.as_object_mut() {
        object.insert(
            "repos".into(),
            json!(state.store.console_user_repos(&user.id)?),
        );
    }
    Ok(value)
}

#[derive(Debug, Deserialize)]
struct Credentials {
    name: String,
    password: String,
    #[serde(default)]
    color: String,
    #[serde(default)]
    is_admin: bool,
    #[serde(default)]
    setup_code: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LoginInput {
    name: String,
    password: String,
}

async fn me(State(state): State<AppState>, request: Request) -> Response {
    let user = request.extensions().get::<AuthUser>().cloned();
    let count = match state.store.console_user_count() {
        Ok(count) => count,
        Err(error) => {
            return internal_error("console_user_count", error).into_response();
        }
    };
    let body = if let Some(user) = user {
        json!({
            "setup_required": false,
            "user": {
                "id": user.id,
                "name": user.name,
                "color": user.color,
                "is_admin": user.is_admin,
            }
        })
    } else {
        json!({
            "setup_required": count == 0,
            "user": Value::Null,
        })
    };
    Json(body).into_response()
}

/// Key for setup-attempt throttling that cannot collide with a validated
/// console username (red-team L5).
const SETUP_ATTEMPT_KEY: &str = "setup:first-admin";

async fn setup(
    State(state): State<AppState>,
    connect_info: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(input): Json<Credentials>,
) -> Response {
    // V2-01: `Secure` follows the transport — the listener's TLS or a proxy
    // reporting https. A plaintext LAN bind must not set it, or browsers drop
    // the cookie and the login silently fails.
    let (tls_enabled, allow_plain_http) = {
        let config = state.config.load();
        (
            config.server.tls_cert_file.is_some(),
            config.server.allow_plain_http,
        )
    };
    let secure = transport_hardening::session_cookie_secure(tls_enabled, &headers);
    // WEB-001: attribute the attempt to a source so one noisy peer cannot
    // spend the setup budget on everyone's behalf.
    let source = login_failure_source(
        Some(connect_info.0),
        &headers,
        allow_plain_http || tls_enabled,
    );
    // Throttle setup attempts so the control-token setup code cannot be
    // brute-forced (red-team L5).
    if !state.auth.login_allowed(SETUP_ATTEMPT_KEY, &source) {
        return ApiError::with_code(
            StatusCode::TOO_MANY_REQUESTS,
            "setup_locked",
            "too many failed setup attempts; try again later",
        )
        .into_response();
    }
    let setup_code = input.setup_code.as_deref().unwrap_or_default();
    if !constant_time_eq(setup_code.as_bytes(), state.auth.control_token.as_bytes()) {
        state.auth.record_login_failure(SETUP_ATTEMPT_KEY, &source);
        audit_auth_event(
            &state,
            ConsoleAuthEvent::Setup,
            None,
            SETUP_ATTEMPT_KEY,
            Some("invalid setup code"),
            StatusCode::FORBIDDEN.as_u16() as i64,
        );
        return forbidden(
            "setup code is required; copy it from the daemon runtime control.token file",
        );
    }
    let name = match validate_name(&input.name) {
        Ok(name) => name,
        Err(error) => return error.into_response(),
    };
    if let Err(error) = validate_password(&input.password) {
        return error.into_response();
    }
    let color = match validate_color(&input.color) {
        Ok(color) => color,
        Err(error) => return error.into_response(),
    };
    let password_hash = match hash_password(&input.password) {
        Ok(hash) => hash,
        Err(error) => return error.into_response(),
    };
    let user = match state.store.create_first_console_admin(NewConsoleUser {
        name: &name,
        color: &color,
        password_hash: &password_hash,
        is_admin: true,
    }) {
        Ok(user) => user,
        Err(error) => return ApiError::from(error).into_response(),
    };
    state.auth.clear_login_failures(SETUP_ATTEMPT_KEY, &source);
    let (_, cookie) = match create_session(&state, &user, secure) {
        Ok(session) => session,
        Err(error) => return error.into_response(),
    };
    audit_auth_event(
        &state,
        ConsoleAuthEvent::Setup,
        Some(&user.id),
        &user.name,
        None,
        StatusCode::OK.as_u16() as i64,
    );
    with_cookie(Json(json!({ "user": user })), Some(cookie))
}

async fn login(
    State(state): State<AppState>,
    connect_info: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(input): Json<LoginInput>,
) -> Response {
    // V2-01: `Secure` follows the transport — the listener's TLS or a proxy
    // reporting https. A plaintext LAN bind must not set it, or browsers drop
    // the cookie and the login silently fails.
    let (tls_enabled, allow_plain_http) = {
        let config = state.config.load();
        (
            config.server.tls_cert_file.is_some(),
            config.server.allow_plain_http,
        )
    };
    let secure = transport_hardening::session_cookie_secure(tls_enabled, &headers);
    // WEB-001: attribute the attempt to a source so per-source lockout can
    // contain one noisy peer without locking out everybody.
    let source = login_failure_source(
        Some(connect_info.0),
        &headers,
        allow_plain_http || tls_enabled,
    );
    let count = match state.store.console_user_count() {
        Ok(count) => count,
        Err(error) => return internal_error("console_user_count", error).into_response(),
    };
    if count == 0 {
        return ApiError::with_code(
            StatusCode::CONFLICT,
            "setup_required",
            "create the first administrator before signing in",
        )
        .into_response();
    }
    let name = input.name.trim().to_owned();
    if name.is_empty() || input.password.is_empty() {
        return ApiError::bad_request("name and password are required").into_response();
    }
    if !state.auth.login_allowed(&name, &source) {
        return ApiError::with_code(
            StatusCode::TOO_MANY_REQUESTS,
            "login_locked",
            "too many failed sign-in attempts; try again later",
        )
        .into_response();
    }
    let Some(secret) = (match state.store.console_user_by_name(&name) {
        Ok(user) => user,
        Err(error) => return internal_error("console_user_by_name", error).into_response(),
    }) else {
        let dummy = DUMMY_PASSWORD_HASH
            .get_or_init(|| hash_password("kongchi-dummy-password").unwrap_or_default());
        let _ = verify_password(dummy, &input.password);
        state.auth.record_login_failure(&name, &source);
        audit_auth_event(
            &state,
            ConsoleAuthEvent::LoginFailure,
            None,
            &clip(&name, 100),
            None,
            StatusCode::UNAUTHORIZED.as_u16() as i64,
        );
        return ApiError::with_code(
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            "name or password is incorrect",
        )
        .into_response();
    };
    // WEB-002: always run the password verification so a disabled account
    // does not short-circuit into a timing-enumeration signal (the dummy
    // hash above already covers the unknown-name branch).
    let verified = verify_password(&secret.password_hash, &input.password);
    if secret.user.disabled || !verified {
        state.auth.record_login_failure(&name, &source);
        audit_auth_event(
            &state,
            ConsoleAuthEvent::LoginFailure,
            Some(&secret.user.id),
            &secret.user.name,
            Some(if secret.user.disabled {
                "account disabled"
            } else {
                "wrong password"
            }),
            StatusCode::UNAUTHORIZED.as_u16() as i64,
        );
        return ApiError::with_code(
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            "name or password is incorrect",
        )
        .into_response();
    }
    state.auth.clear_login_failures(&name, &source);
    let (_, cookie) = match create_session(&state, &secret.user, secure) {
        Ok(session) => session,
        Err(error) => return error.into_response(),
    };
    audit_auth_event(
        &state,
        ConsoleAuthEvent::LoginSuccess,
        Some(&secret.user.id),
        &secret.user.name,
        None,
        StatusCode::OK.as_u16() as i64,
    );
    with_cookie(
        Json(json!({
            "user": {
                "id": secret.user.id,
                "name": secret.user.name,
                "color": secret.user.color,
                "is_admin": secret.user.is_admin,
            }
        })),
        Some(cookie),
    )
}

async fn logout(State(state): State<AppState>, request: Request) -> Response {
    if let Some(token) = session_cookie(&request) {
        // WEB-003: attribute the logout before deleting the session; a token
        // that no longer resolves to a user is audited as "anonymous".
        let identity = state
            .store
            .console_session_user(&token_hash(&token), SESSION_IDLE_TIMEOUT_SECONDS)
            .ok()
            .flatten();
        let _ = state.store.delete_console_session(&token_hash(&token));
        match identity {
            Some(user) => audit_auth_event(
                &state,
                ConsoleAuthEvent::Logout,
                Some(&user.id),
                &user.name,
                None,
                StatusCode::OK.as_u16() as i64,
            ),
            None => audit_auth_event(
                &state,
                ConsoleAuthEvent::Logout,
                None,
                "anonymous",
                None,
                StatusCode::OK.as_u16() as i64,
            ),
        }
    }
    with_cookie(
        Json(json!({ "ok": true })),
        Some(clear_cookie_header(request_is_https(request.headers()))),
    )
}

async fn list_users(
    State(state): State<AppState>,
    Extension(_user): Extension<AuthUser>,
) -> Result<Json<Value>, ApiError> {
    let mut users = Vec::new();
    for user in state.store.list_console_users()? {
        users.push(user_json(&state, &user)?);
    }
    let repos = state
        .store
        .list_repos()?
        .into_iter()
        .map(|repo| repo.path)
        .collect::<Vec<_>>();
    Ok(Json(json!({ "users": users, "repos": repos })))
}

async fn create_user(
    State(state): State<AppState>,
    Extension(_user): Extension<AuthUser>,
    Json(input): Json<Credentials>,
) -> Result<Json<Value>, ApiError> {
    let name = validate_name(&input.name)?;
    validate_password(&input.password)?;
    let color = validate_color(&input.color)?;
    let password_hash = hash_password(&input.password)?;
    let user = state.store.create_console_user(NewConsoleUser {
        name: &name,
        color: &color,
        password_hash: &password_hash,
        is_admin: input.is_admin,
    })?;
    Ok(Json(json!({ "user": user })))
}

#[derive(Debug, Deserialize)]
struct UserPatch {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    color: Option<String>,
    #[serde(default)]
    is_admin: Option<bool>,
    #[serde(default)]
    disabled: Option<bool>,
}

async fn update_user(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Extension(_user): Extension<AuthUser>,
    Json(input): Json<UserPatch>,
) -> Result<Json<Value>, ApiError> {
    let name = input.name.map(|name| validate_name(&name)).transpose()?;
    let color = input
        .color
        .map(|color| validate_color(&color))
        .transpose()?;
    let password_hash = match input.password {
        Some(password) => {
            validate_password(&password)?;
            Some(hash_password(&password)?)
        }
        None => None,
    };
    let user = state.store.update_console_user(
        &id,
        ConsoleUserUpdate {
            name,
            color,
            is_admin: input.is_admin,
            disabled: input.disabled,
            password_hash,
        },
    )?;
    Ok(Json(json!({ "user": user })))
}

async fn delete_user(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Extension(user): Extension<AuthUser>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    state.store.delete_console_user(&id)?;
    let cookie = (user.id == id).then(|| clear_cookie_header(request_is_https(&headers)));
    Ok(with_cookie(
        Json(json!({ "deleted": true, "id": id })),
        cookie,
    ))
}

/// WEB-004: "log out everywhere" admin action — invalidates every console
/// session for the user without touching the user row, repo grants, or audit
/// trail. Complements the implicit per-user session delete that already runs
/// on password change or disable.
async fn invalidate_user_sessions(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Extension(_user): Extension<AuthUser>,
) -> Result<Json<Value>, ApiError> {
    let invalidated = state.store.invalidate_all_sessions(&id)?;
    Ok(Json(json!({ "invalidated": invalidated, "id": id })))
}

#[derive(Debug, Deserialize)]
struct ReposInput {
    #[serde(default)]
    repos: Vec<String>,
}

async fn set_user_repos(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Extension(_user): Extension<AuthUser>,
    Json(input): Json<ReposInput>,
) -> Result<Json<Value>, ApiError> {
    let mut repos = Vec::new();
    for repo in input.repos {
        let repo = repo.trim();
        if repo.is_empty() {
            continue;
        }
        let canonical = Repo::discover(repo)
            .map_err(|error| {
                ApiError::bad_request(format!("repo {repo} is not a git repository: {error}"))
            })?
            .root()
            .to_string_lossy()
            .into_owned();
        if !repos.contains(&canonical) {
            repos.push(canonical);
        }
    }
    state.store.set_console_user_repos(&id, &repos)?;
    Ok(Json(json!({ "ok": true, "repos": repos })))
}

#[derive(Debug, Deserialize)]
struct AuditQuery {
    #[serde(default)]
    limit: Option<usize>,
}

async fn list_audit(
    State(state): State<AppState>,
    Extension(_user): Extension<AuthUser>,
    Query(query): Query<AuditQuery>,
) -> Result<Json<Value>, ApiError> {
    let entries = state.store.list_console_audit(query.limit.unwrap_or(100))?;
    Ok(Json(json!({ "entries": entries })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_hash_and_verify() {
        let hash = hash_password("correct horse battery staple").unwrap();
        assert!(verify_password(&hash, "correct horse battery staple"));
        assert!(!verify_password(&hash, "wrong password"));
        assert!(!verify_password(
            "not-a-hash",
            "correct horse battery staple"
        ));
    }

    #[test]
    fn tokens_are_long_and_hashes_are_stable() {
        let first = random_token();
        let second = random_token();
        assert_eq!(first.len(), 64);
        assert_ne!(first, second);
        assert_eq!(token_hash(&first), token_hash(&first));
        assert_ne!(token_hash(&first), token_hash(&second));
    }

    #[test]
    fn names_colors_and_passwords_are_validated() {
        assert!(validate_name("Alice").is_ok());
        assert!(validate_name("alice").is_ok());
        assert!(validate_name("a").is_err());
        assert!(validate_name("bad/name").is_err());
        assert!(validate_color("#aabbcc").is_ok());
        assert!(validate_color("#abc").is_err());
        assert!(validate_password("short").is_err());
        assert!(validate_password("long enough password").is_ok());
    }

    #[test]
    fn secure_cookie_flag_follows_the_tls_signal() {
        let plain = session_cookie_header("token123", false);
        assert!(!plain.contains("Secure"));
        assert!(plain.contains("HttpOnly"));
        assert!(plain.contains("SameSite=Strict"));
        let secure = session_cookie_header("token123", true);
        assert!(secure.contains("; Secure"));
        assert!(secure.contains("HttpOnly"));
        assert!(clear_cookie_header(true).contains("; Secure"));
        assert!(!clear_cookie_header(false).contains("Secure"));

        let mut headers = HeaderMap::new();
        assert!(!request_is_https(&headers));
        headers.insert(X_FORWARDED_PROTO, "https".parse().unwrap());
        assert!(request_is_https(&headers));
        headers.insert(X_FORWARDED_PROTO, "HTTP".parse().unwrap());
        assert!(!request_is_https(&headers));
        headers.insert(X_FORWARDED_PROTO, "https, http".parse().unwrap());
        assert!(request_is_https(&headers));
    }

    #[test]
    fn constant_time_comparison_matches_only_identical_tokens() {
        assert!(constant_time_eq(b"token-a", b"token-a"));
        assert!(!constant_time_eq(b"token-a", b"token-b"));
        assert!(!constant_time_eq(b"token-a", b"token-ab"));
        assert!(!constant_time_eq(b"", b"x"));
    }

    #[test]
    fn login_failure_map_stays_bounded_under_username_spray() {
        let state = AuthState::new("control-token".into());
        for index in 0..(MAX_TRACKED_LOGIN_NAMES + 500) {
            state.record_login_failure(&format!("user-{index}"), "127.0.0.1");
        }
        let tracked = state.failures.lock().unwrap().len();
        assert!(
            tracked <= MAX_TRACKED_LOGIN_NAMES,
            "throttle map grew to {tracked} entries"
        );
        // The global budget still engages even after per-name eviction.
        assert!(state.global_failures.lock().unwrap().locked_until.is_some());
    }

    #[test]
    fn audit_auth_event_records_store_conventions() {
        // WEB-003: auth lifecycle events land in the console audit trail via
        // the store wrapper: unresolved identities keep user_id NULL, the
        // action strings are stable, and rows carry the default auth swatch
        // with no repo scope.
        use arc_swap::ArcSwap;
        use kongchi_core::KongchiConfig;
        use kongchi_store::Store;

        let state = AppState {
            config: Arc::new(ArcSwap::from_pointee(KongchiConfig::default())),
            paths: Paths {
                config_dir: "/tmp/kongchi-auth-audit/config".into(),
                data_dir: "/tmp/kongchi-auth-audit/data".into(),
                cache_dir: "/tmp/kongchi-auth-audit/cache".into(),
                runtime_dir: "/tmp/kongchi-auth-audit/runtime".into(),
            },
            store: Arc::new(Store::open_in_memory().unwrap()),
            bind: "127.0.0.1:0".into(),
            mcp_workspaces: None,
            mcp_token: None,
            auth: Arc::new(AuthState::new("control-token".into())),
            verifying: Arc::new(std::sync::Mutex::new(HashSet::new())),
            injected_notes: Arc::new(std::sync::Mutex::new(HashMap::new())),
            nudged_runs: Arc::new(std::sync::Mutex::new(HashMap::new())),
            build_queue: Arc::new(ArcSwap::from_pointee(crate::build_queue::BuildQueue::new(
                1,
            ))),
            chat_locks: Arc::new(transport_hardening::RepoChatLocks::new()),
            broker: None,
            managed_host: Arc::new(std::sync::RwLock::new(None)),
            max_concurrent: Arc::new(std::sync::atomic::AtomicU32::new(1)),
            scheduler_paused: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        audit_auth_event(
            &state,
            ConsoleAuthEvent::LoginFailure,
            None,
            "mallory",
            Some("wrong password"),
            401,
        );
        audit_auth_event(
            &state,
            ConsoleAuthEvent::LoginSuccess,
            Some("user-1"),
            "alice",
            None,
            200,
        );
        audit_auth_event(
            &state,
            ConsoleAuthEvent::Logout,
            None,
            "anonymous",
            None,
            200,
        );

        // Order within one millisecond falls back to random UUID ids, so
        // assert membership rather than sequence.
        let rows = state.store.list_console_audit(10).unwrap();
        assert_eq!(rows.len(), 3);
        let failure = rows
            .iter()
            .find(|row| row.action == ConsoleAuthEvent::LoginFailure.as_str())
            .expect("login failure row");
        assert_eq!(failure.user_id, None);
        assert_eq!(failure.user_name, "mallory");
        assert_eq!(failure.status, 401);
        let success = rows
            .iter()
            .find(|row| row.action == ConsoleAuthEvent::LoginSuccess.as_str())
            .expect("login success row");
        assert_eq!(success.user_id.as_deref(), Some("user-1"));
        assert_eq!(success.user_name, "alice");
        let logout = rows
            .iter()
            .find(|row| row.action == ConsoleAuthEvent::Logout.as_str())
            .expect("logout row");
        assert_eq!(logout.user_id, None);
        assert_eq!(logout.user_name, "anonymous");
        assert!(
            rows.iter().all(|row| row.repo.is_none()
                && row.user_color == kongchi_store::CONSOLE_AUTH_EVENT_COLOR),
            "auth rows must carry no repo scope and the default auth swatch"
        );
    }

    #[test]
    fn per_source_lockout_isolates_sources() {
        let state = AuthState::new("control-token".into());
        // Source A exhausts its own budget under rotating usernames, so only
        // the per-source budget (not the per-name one) can engage.
        for index in 0..MAX_SOURCE_LOGIN_FAILURES {
            state.record_login_failure(&format!("rotated-{index}"), "10.0.0.1");
        }
        // Source A is locked for every username…
        assert!(!state.login_allowed("any-name", "10.0.0.1"));
        assert!(!state.login_allowed("another-name", "10.0.0.1"));
        // …while a quieter source keeps working. Total failures so far (18)
        // stay below the global budget, so the aggregate lock has not fired.
        for index in 0..8 {
            state.record_login_failure(&format!("rotated-{index}"), "10.0.0.2");
        }
        assert!(state.login_allowed("brand-new-name", "10.0.0.2"));
        // A source that has not failed at all is unaffected.
        assert!(state.login_allowed("brand-new-name", "10.0.0.3"));
    }

    #[test]
    fn successful_login_clears_source_and_name_failures() {
        let state = AuthState::new("control-token".into());
        for _ in 0..MAX_SOURCE_LOGIN_FAILURES {
            state.record_login_failure("alice", "10.0.0.9");
        }
        // Both the per-name and the per-source budget are engaged.
        assert!(!state.login_allowed("alice", "10.0.0.9"));
        state.clear_login_failures("alice", "10.0.0.9");
        // A successful sign-in refreshes both the name and the source.
        assert!(state.login_allowed("alice", "10.0.0.9"));
        assert!(state.login_allowed("alice", "10.0.0.8"));
    }

    #[test]
    fn login_source_ignores_xff_without_proxy_mode() {
        let mut headers = HeaderMap::new();
        headers.insert(X_FORWARDED_FOR, "203.0.113.7".parse().unwrap());
        // Default deployment (no proxy configured): the TCP peer address is
        // authoritative and client-supplied forwarding headers are ignored.
        let source =
            login_failure_source(Some("192.0.2.55:51234".parse().unwrap()), &headers, false);
        assert_eq!(source, "192.0.2.55");
        // Without connect info the attribution degrades to a shared key.
        let source = login_failure_source(None, &headers, false);
        assert_eq!(source, "unknown");
    }

    #[test]
    fn login_source_trusts_xff_behind_a_proxy() {
        let mut headers = HeaderMap::new();
        // Proxy mode (allow_plain_http or listener TLS): the first
        // X-Forwarded-For hop is the real client, not the proxy peer.
        headers.insert(
            X_FORWARDED_FOR,
            "203.0.113.7, 198.51.100.9".parse().unwrap(),
        );
        let source = login_failure_source(Some("10.0.0.2:443".parse().unwrap()), &headers, true);
        assert_eq!(source, "203.0.113.7");
        // A proxy-mode request without XFF falls back to the peer address.
        let source = login_failure_source(
            Some("10.0.0.2:443".parse().unwrap()),
            &HeaderMap::new(),
            true,
        );
        assert_eq!(source, "10.0.0.2");
    }

    #[test]
    fn source_map_stays_bounded_under_source_spray() {
        let state = AuthState::new("control-token".into());
        // One failure per unique source, well past the source-map cap:
        // in-window entries are pruned first, arbitrary overflow evicted.
        for index in 0..(MAX_TRACKED_LOGIN_SOURCES + 500) {
            state.record_login_failure(&format!("user-{index}"), &format!("peer-{index}"));
        }
        let tracked = state.source_failures.lock().unwrap().len();
        assert!(
            tracked <= MAX_TRACKED_LOGIN_SOURCES,
            "source map grew to {tracked} entries"
        );
        // Per-name entries stay bounded the same way, and the global budget
        // still engages even after both maps evict.
        assert!(state.failures.lock().unwrap().len() <= MAX_TRACKED_LOGIN_NAMES);
        assert!(state.global_failures.lock().unwrap().locked_until.is_some());
    }
}
