//! Operator console: static assets and JSON endpoints. The console serves on
//! any bind address; console authentication guards it (see auth.rs).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::extract::{Extension, Path as AxumPath, Query, Request, State};
use axum::http::header::{self, HeaderName};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use kongchi_core::{KongchiConfig, Paths};
use kongchi_git::Repo;
use kongchi_opencode::{Endpoint, OpencodeClient};
use kongchi_store::{
    NewOperatorMessage, RepoDepApproval, RepoDevshell, RepoNote, RepoNoteMove, RepoNoteWrite,
    RepoPlaybookProposal, Run, Store, Task,
};
use kongchi_tools::Workspace;
use serde::Deserialize;
use serde_json::{json, Value};
use url::Url;

use super::auth::AuthUser;
use super::{
    declared_repo_checks, host_settings, last_assistant_text, parse_model, repo_config_for,
    ApiError, AppState,
};
use super::{prompt_hardening, sandbox_hardening, transport_hardening};

mod git;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(index))
        .route("/assets/app.css", get(css))
        .route("/assets/app.js", get(js))
        .route("/assets/logo.svg", get(logo))
        .route("/manifest.webmanifest", get(manifest))
        .route("/sw.js", get(sw))
        .route("/icons/{file}", get(icon))
        .route("/api/push/status", get(push_status))
        .route(
            "/api/push/subscribe",
            post(push_subscribe).delete(push_unsubscribe),
        )
        .route("/api/push/test", post(push_test))
        .route("/api/v1/ui/overview", get(overview))
        .route("/api/v1/ui/runs", get(runs))
        .route("/api/v1/ui/search", get(search))
        .route("/api/v1/ui/files", get(file_history))
        .route("/api/v1/ui/repos/preflight", get(repo_preflight))
        .route(
            "/api/v1/ui/repos/branches/cleanup",
            post(cleanup_orphan_branches),
        )
        .route(
            "/api/v1/ui/repos/notes",
            get(list_notes).put(put_note).delete(delete_note),
        )
        .route("/api/v1/ui/repos/notes/move", post(move_note))
        .route("/api/v1/ui/repos/notes/pin", post(pin_note))
        .route(
            "/api/v1/ui/repos/playbook",
            get(get_playbook).put(put_playbook),
        )
        .route(
            "/api/v1/ui/repos/playbook/decide",
            post(decide_playbook_proposal),
        )
        .route("/api/v1/ui/repos/playbook/revert", post(revert_playbook))
        .route(
            "/api/v1/ui/repos",
            get(list_repos).post(add_repo).delete(remove_repo),
        )
        .route("/api/v1/ui/repos/setup", post(setup_repo))
        .route("/api/v1/ui/repos/suggest", get(suggest_repo_dirs))
        .route(
            "/api/v1/ui/repos/settings",
            get(repo_settings).put(save_repo),
        )
        .route("/api/v1/ui/tasks", get(list_tasks))
        .route("/api/v1/ui/inbox", get(inbox))
        .route(
            "/api/v1/ui/user-messages/{id}/read",
            post(read_user_message),
        )
        .route(
            "/api/v1/ui/user-messages/{id}/answer",
            post(answer_user_message),
        )
        .route("/api/v1/ui/agents", get(agents))
        .route("/api/v1/ui/usage", get(usage))
        .route("/api/v1/ui/archive", get(archive).post(restore_archive))
        .route("/api/v1/ui/settings", get(get_settings).put(put_settings))
        .route("/api/v1/ui/settings/git/key", post(generate_git_key))
        .route("/api/v1/ui/providers", get(list_providers))
        .route(
            "/api/v1/ui/providers/{name}",
            put(put_provider).delete(delete_provider),
        )
        .route("/api/v1/ui/hosts", get(list_hosts_ui).post(add_host_ui))
        .route(
            "/api/v1/ui/hosts/{name}/providers",
            put(set_host_providers_ui),
        )
        .route("/api/v1/ui/hosts/{name}/{action}", post(host_action_ui))
        .route(
            "/api/v1/ui/chat",
            get(chat_state).post(chat).delete(reset_chat),
        )
        .route("/api/v1/ui/chat/activity", get(chat_activity))
        .route("/api/v1/ui/opencode/restart", post(restart_opencode))
        .route("/api/v1/ui/restart", post(restart_daemon))
        .merge(super::auth::routes())
        .merge(git::routes())
}

const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");
const PERMISSIONS_POLICY: HeaderName = HeaderName::from_static("permissions-policy");

pub(super) async fn guard_console(request: Request, next: Next) -> Response {
    if let Err(message) = check_console_request(&request) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": { "message": message } })),
        )
            .into_response();
    }
    let api_request = request.uri().path().starts_with("/api/");
    // V2-18: HSTS is only meaningful when the response is served over TLS
    // (or by a TLS-terminating proxy); without configured certs the console
    // detects termination via X-Forwarded-Proto.
    let tls_terminated = transport_hardening::forwarded_proto_is_https(request.headers());
    let mut response = next.run(request).await;
    if api_request {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        );
    }
    response.headers_mut().insert(
        header::X_FRAME_OPTIONS,
        axum::http::HeaderValue::from_static("DENY"),
    );
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        axum::http::HeaderValue::from_static("nosniff"),
    );
    // V2-18: CSP + COOP/CORP (+ HSTS when TLS-terminated) come from the
    // transport-hardening module; the console currently keeps inline
    // styles (StylePolicy::InlineUnsafe).
    for (name, value) in transport_hardening::hardening_headers(
        tls_terminated,
        &transport_hardening::StylePolicy::InlineUnsafe,
    ) {
        if let Ok(value) = axum::http::HeaderValue::from_str(&value) {
            response.headers_mut().insert(name, value);
        }
    }
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        axum::http::HeaderValue::from_static("same-origin"),
    );
    response.headers_mut().insert(
        PERMISSIONS_POLICY,
        axum::http::HeaderValue::from_static(
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        ),
    );
    response
}

fn check_console_request(request: &Request) -> Result<(), String> {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| "missing Host header".to_owned())?;
    let (host_name, host_port) = parse_authority(host)
        .ok_or_else(|| "console requests must carry a valid Host header".to_owned())?;

    // Track whether a positive CSRF signal was present: browsers always send
    // Origin (or Sec-Fetch-Site) on fetch/XHR mutations, so requiring one of
    // them blocks request forgery from clients that send neither (red-team L2).
    let mut saw_csrf_signal = false;

    if let Some(origin) = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    {
        saw_csrf_signal = true;
        let url = Url::parse(origin).map_err(|_| "invalid Origin header".to_owned())?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err("console Origin scheme must be http or https".into());
        }
        let origin_name = url
            .host_str()
            .ok_or_else(|| "Origin has no host".to_owned())?;
        let origin_port = url.port();
        let port_ok = match host_port {
            Some(port) => origin_port == Some(port),
            None => {
                origin_port.is_none()
                    || origin_port == Some(if url.scheme() == "https" { 443 } else { 80 })
            }
        };
        if !port_ok {
            return Err("console Origin port does not match Host".into());
        }
        if !origin_name.eq_ignore_ascii_case(&host_name) {
            return Err("console Origin host does not match Host".into());
        }
    }

    if let Some(site) = request
        .headers()
        .get(SEC_FETCH_SITE)
        .and_then(|value| value.to_str().ok())
    {
        saw_csrf_signal = true;
        if !matches!(site, "same-origin" | "none") {
            return Err("cross-site console requests are not allowed".into());
        }
    }

    // Machine clients — the OpenCode host's MCP driver, for example — carry
    // the bearer token that guards /mcp and send no browser headers, so the
    // CSRF signal and JSON content-type requirements apply to console
    // origins only; the token is the boundary on those endpoints.
    let path = request.uri().path();
    let machine_endpoint =
        path == "/mcp" || path.starts_with("/mcp/") || path.starts_with("/api/v1/mcp/");

    if matches!(
        *request.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) && !machine_endpoint
    {
        if !saw_csrf_signal {
            return Err("console mutations require an Origin or Sec-Fetch-Site header".to_owned());
        }
        let content_type = request
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        if !content_type
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("application/json")
        {
            return Err("console mutations require application/json".into());
        }
    }
    Ok(())
}

fn parse_authority(value: &str) -> Option<(String, Option<u16>)> {
    let authority: axum::http::uri::Authority = value.parse().ok()?;
    Some((normalize_host(authority.host()), authority.port_u16()))
}

fn normalize_host(host: &str) -> String {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

async fn index() -> Response {
    asset("text/html; charset=utf-8", include_str!("web/index.html"))
}

async fn css() -> Response {
    asset("text/css; charset=utf-8", include_str!("web/app.css"))
}

async fn js() -> Response {
    asset(
        "application/javascript; charset=utf-8",
        include_str!("web/app.js"),
    )
}

async fn logo() -> Response {
    asset("image/svg+xml", include_str!("web/logo.svg"))
}

/* ------------------------------------------------------------- PWA statics */

async fn manifest() -> Response {
    asset(
        "application/manifest+json; charset=utf-8",
        include_str!("web/manifest.webmanifest"),
    )
}

async fn sw() -> Response {
    asset(
        "application/javascript; charset=utf-8",
        include_str!("web/sw.js"),
    )
}

/// PWA icons served from `/icons/{file}`; the list is fixed so the path
/// parameter can never escape the icons directory.
async fn icon(AxumPath(file): AxumPath<String>) -> Response {
    let body: &'static [u8] = match file.as_str() {
        "apple-touch-icon.png" => include_bytes!("web/icons/apple-touch-icon.png"),
        "icon-192.png" => include_bytes!("web/icons/icon-192.png"),
        "icon-512.png" => include_bytes!("web/icons/icon-512.png"),
        "icon-512-maskable.png" => include_bytes!("web/icons/icon-512-maskable.png"),
        _ => return (StatusCode::NOT_FOUND, "icon not found").into_response(),
    };
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

/* -------------------------------------------------------------- web push */

/// Cap on subscriptions listed or fanned out to per request.
const PUSH_SUBSCRIPTION_LIST_LIMIT: i64 = 100;

#[derive(Deserialize)]
struct PushKeysInput {
    p256dh: String,
    auth: String,
}

#[derive(Deserialize)]
struct PushSubscribeInput {
    endpoint: String,
    keys: PushKeysInput,
}

#[derive(Deserialize, Default)]
struct PushEndpointQuery {
    #[serde(default)]
    endpoint: Option<String>,
    /// v1 A1: `scope=all` explicitly removes every stored subscription;
    /// without it an `endpoint` is required.
    #[serde(default)]
    scope: Option<String>,
}

/// Load the VAPID key pair, reporting push as disabled when it is unavailable
/// so the console degrades gracefully instead of failing the whole status.
fn vapid_keys_or_disabled(state: &AppState) -> Option<super::push::VapidKeyPair> {
    match super::push::load_or_create_keypair(&state.paths.config_dir) {
        Ok(keys) => Some(keys),
        Err(error) => {
            tracing::warn!(
                error = %error,
                "web push VAPID key pair unavailable; reporting push disabled"
            );
            None
        }
    }
}

async fn push_status(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let subscribed = !state
        .store
        .list_push_subscriptions(PUSH_SUBSCRIPTION_LIST_LIMIT)?
        .is_empty();
    let vapid_public_key = vapid_keys_or_disabled(&state)
        .map(|keys| keys.public_key_b64url())
        .unwrap_or_default();
    Ok(Json(json!({
        "enabled": !vapid_public_key.is_empty(),
        "vapidPublicKey": vapid_public_key,
        "subscribed": subscribed,
    })))
}

async fn push_subscribe(
    State(state): State<AppState>,
    Json(input): Json<PushSubscribeInput>,
) -> Result<Json<Value>, ApiError> {
    // v1 C-01/B-02: the push endpoint URL is validated at the write
    // boundary (scheme/host/credential rules).
    transport_hardening::validate_push_endpoint(&input.endpoint).map_err(ApiError::bad_request)?;
    let subscription =
        state
            .store
            .upsert_push_subscription(kongchi_store::NewPushSubscription {
                endpoint: input.endpoint,
                p256dh: input.keys.p256dh,
                auth: input.keys.auth,
            })?;
    Ok(Json(
        json!({ "ok": true, "endpoint": subscription.endpoint }),
    ))
}

/// Remove the calling device's subscription. The console client may send a
/// `?endpoint=` (or a JSON body with `endpoint`) to remove just one device;
/// without one, every subscription stored for this console is removed.
async fn push_unsubscribe(
    State(state): State<AppState>,
    Query(query): Query<PushEndpointQuery>,
    body: Option<Json<PushEndpointBody>>,
) -> Result<Json<Value>, ApiError> {
    let endpoint = body
        .and_then(|Json(body)| body.endpoint)
        .or(query.endpoint)
        .map(|endpoint| endpoint.trim().to_owned())
        .filter(|endpoint| !endpoint.is_empty());
    // v1 A1: an endpoint selects a single device; removing every stored
    // subscription now requires the explicit `scope=all` signal.
    let scope = transport_hardening::parse_push_scope(endpoint, query.scope.as_deref())
        .map_err(ApiError::bad_request)?;
    let removed = match scope {
        transport_hardening::PushScope::Device(endpoint) => {
            if state.store.delete_push_subscription(&endpoint)? {
                1
            } else {
                0
            }
        }
        transport_hardening::PushScope::AllDevices => {
            state.store.delete_all_push_subscriptions()?
        }
    };
    Ok(Json(json!({ "ok": true, "removed": removed })))
}

#[derive(Deserialize)]
struct PushEndpointBody {
    #[serde(default)]
    endpoint: Option<String>,
}

async fn push_test(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let keys = vapid_keys_or_disabled(&state)
        .ok_or_else(|| ApiError::internal("web push is disabled: no VAPID key pair"))?;
    let subscriptions = state
        .store
        .list_push_subscriptions(PUSH_SUBSCRIPTION_LIST_LIMIT)?;
    if subscriptions.is_empty() {
        return Err(ApiError::bad_request(
            "no push subscriptions stored; enable notifications on a device first",
        ));
    }
    let title = "Kongchi console";
    let body = "Test notification from the Kongchi console.";
    let payload = json!({ "title": title, "body": body, "url": "/" });
    // v1 C-02: the push HTTP client carries timeouts and a bounded redirect
    // policy instead of reqwest defaults.
    let client = transport_hardening::push_http_client()
        .map_err(|error| transport_hardening::internal_error("push test client", error))?;
    let mut sent = 0usize;
    let mut failed = 0usize;
    for subscription in &subscriptions {
        match super::push::send_push(&client, &keys, subscription, &payload).await {
            Ok(status) => {
                tracing::debug!(
                    endpoint = %subscription.endpoint,
                    status,
                    "test push delivered"
                );
                sent += 1;
            }
            Err(error) => {
                tracing::warn!(
                    endpoint = %subscription.endpoint,
                    error = %error,
                    "test push failed"
                );
                failed += 1;
            }
        }
    }
    if sent == 0 {
        return Err(ApiError::internal(
            "no push service accepted the test notification",
        ));
    }
    Ok(Json(json!({
        "ok": true,
        "title": title,
        "body": body,
        "sent": sent,
        "failed": failed,
    })))
}

/* ------------------------------------------------------------------ overview */

#[derive(Debug, Deserialize, Default)]
struct RepoQuery {
    #[serde(default)]
    repo: Option<String>,
}

#[derive(Deserialize)]
struct SearchQuery {
    #[serde(default)]
    repo: Option<String>,
    q: String,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct FileHistoryQuery {
    repo: String,
    path: String,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct UsageQuery {
    #[serde(default)]
    repo: Option<String>,
    /// Inclusive lower bound (RFC 3339). Compared against `usage_events.at`.
    #[serde(default)]
    since: Option<String>,
}

#[derive(Deserialize)]
struct ArchiveQuery {
    #[serde(default)]
    repo: Option<String>,
}

#[derive(Deserialize)]
struct AgentQuery {
    #[serde(default)]
    repo: Option<String>,
    /// `1`/`true` includes recent inactive sessions; the default is active-only.
    #[serde(default)]
    all: Option<String>,
}

/// Upper bound on tasks read for console summaries. It is deliberately far
/// above the expected task count so a summary stays one query per poll.
const TASK_SCAN_LIMIT: usize = 20_000;

/// One scan of the task table, grouped by run id.
///
/// The console renders every run at once, so per-run `list_tasks` calls were an
/// N+1 per poll. Fetching the task table once keeps the per-poll query count
/// flat and lets the handlers share the same snapshot.
fn tasks_by_run(state: &AppState, runs: &[Run]) -> Result<HashMap<String, Vec<Task>>, ApiError> {
    let allowed: HashSet<&str> = runs.iter().map(|run| run.id.as_str()).collect();
    let mut grouped: HashMap<String, Vec<Task>> = HashMap::new();
    for task in state.store.list_all_tasks(TASK_SCAN_LIMIT)? {
        if allowed.contains(task.run_id.as_str()) {
            grouped.entry(task.run_id.clone()).or_default().push(task);
        }
    }
    for tasks in grouped.values_mut() {
        // Match Store::list_tasks ordering: priority DESC, created_at ASC, id
        // ASC. Run cards and integrator selection depend on this determinism.
        tasks.sort_by(|left, right| {
            right
                .priority
                .cmp(&left.priority)
                .then_with(|| left.created_at.cmp(&right.created_at))
                .then_with(|| left.id.cmp(&right.id))
        });
    }
    Ok(grouped)
}

fn filtered_runs(state: &AppState, repo: Option<&str>) -> Result<Vec<Run>, ApiError> {
    Ok(state
        .store
        .list_runs()?
        .into_iter()
        .filter(|run| repo.is_none_or(|repo| run.repo == repo))
        .collect())
}

fn user_runs(user: &AuthUser, runs: Vec<Run>) -> Vec<Run> {
    runs.into_iter()
        .filter(|run| user.can_access_repo(&run.repo))
        .collect()
}

fn user_repo_values(user: &AuthUser, values: Vec<Value>) -> Vec<Value> {
    values
        .into_iter()
        .filter(|value| {
            value["path"]
                .as_str()
                .is_some_and(|repo| user.can_access_repo(repo))
        })
        .collect()
}

fn user_task_items(user: &AuthUser, items: Vec<Value>) -> Vec<Value> {
    items
        .into_iter()
        .filter(|item| {
            item["repo"]
                .as_str()
                .is_some_and(|repo| user.can_access_repo(repo))
        })
        .collect()
}

fn task_state_counts(tasks: &[Task]) -> BTreeMap<String, usize> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for task in tasks {
        *counts.entry(task.state.clone()).or_default() += 1;
    }
    counts
}

/// Small, stable task digest: the UI only needs state totals for run cards and
/// the landing page.
fn task_summary(tasks: &[Task]) -> Value {
    let by_state = task_state_counts(tasks);
    let count = |name: &str| by_state.get(name).copied().unwrap_or(0);
    let open = tasks
        .iter()
        .filter(|task| !matches!(task.state.as_str(), "merged" | "cancelled"))
        .count();
    json!({
        "tasks": tasks.len(),
        "open": open,
        "merged": count("merged"),
        "cancelled": count("cancelled"),
        "running": count("running"),
        "ready": count("ready"),
        "blocked": count("blocked"),
        "by_state": by_state,
    })
}

/// Validate and canonicalize the optional telemetry window start.
fn normalize_since(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    chrono::DateTime::parse_from_rfc3339(raw)
        .map(|value| {
            Some(
                value
                    .with_timezone(&chrono::Utc)
                    // Millisecond precision matches store timestamps and keeps
                    // lexicographic `at >= since` correct within a second.
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            )
        })
        .map_err(|_| ApiError::bad_request("since must be an RFC 3339 timestamp"))
}

async fn runs(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Query(query): Query<RepoQuery>,
) -> Result<Json<Value>, ApiError> {
    seed_repos(&state)?;
    let all_runs = user_runs(&user, state.store.list_runs()?);
    // Named runs branch under their name (`kongchi/<name>/…`), so both the
    // generated id and the operator-chosen name identify a live run.
    let known: HashSet<String> = all_runs
        .iter()
        .flat_map(|run| {
            let mut ids = vec![run.id.clone()];
            if let Some(name) = run
                .name
                .as_deref()
                .map(str::trim)
                .filter(|name| !name.is_empty())
            {
                ids.push(name.to_owned());
            }
            ids
        })
        .collect();
    let runs: Vec<_> = all_runs
        .into_iter()
        .filter(|run| query.repo.as_deref().is_none_or(|repo| run.repo == repo))
        .collect();
    let grouped = tasks_by_run(&state, &runs)?;
    let mut branch_counts: HashMap<String, usize> = HashMap::new();
    let mut repo_branches = json!({ "total": 0, "orphans": Vec::<String>::new() });
    if let Some(repo_path) = query.repo.as_deref() {
        if let Ok(repo) = Repo::discover(repo_path) {
            let all = repo.branches_with_prefix("kongchi/").unwrap_or_default();
            for branch in &all {
                if let Some(run_id) = super::branch_run_id(branch) {
                    *branch_counts.entry(run_id.to_owned()).or_default() += 1;
                }
            }
            let orphans: Vec<String> = all
                .iter()
                .filter(|branch| super::branch_run_id(branch).is_some_and(|id| !known.contains(id)))
                .cloned()
                .collect();
            repo_branches = json!({ "total": all.len(), "orphans": orphans });
        }
    }
    let pending_devshell_repos: HashSet<String> = state
        .store
        .list_pending_devshells(None, 100)?
        .into_iter()
        .map(|devshell| devshell.repo)
        .collect();
    // Repo handle per path, so runs sharing a repo pay for discovery once.
    let mut repo_cache: HashMap<String, Repo> = HashMap::new();
    let mut values = Vec::new();
    for run in runs {
        // Batched once outside the loop; see `tasks_by_run`.
        let tasks = grouped.get(&run.id).cloned().unwrap_or_default();
        let unfinished: Vec<_> = tasks
            .iter()
            .filter(|task| !matches!(task.state.as_str(), "merged" | "cancelled"))
            .collect();
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for task in &tasks {
            *counts.entry(task.state.as_str()).or_default() += 1;
        }
        let landed = run.state == "done";
        let ready = !landed && !tasks.is_empty() && unfinished.is_empty();
        let branches_remaining = branch_counts
            .get(super::run_slug(&run))
            .copied()
            .unwrap_or(0);
        let blockers: Vec<Value> = unfinished
            .iter()
            .map(|task| {
                // Only a ready task can wait on an overlapping scope; running
                // tasks already own their files. Skipping the rest avoids an
                // O(tasks) blocker scan per run on every poll.
                let scope_wait = if task.state == "ready" {
                    state.store.scope_blocker(&task.id).ok().flatten()
                } else {
                    None
                };
                json!({
                    "id": task.id,
                    "title": task.title,
                    "role": task.role,
                    "state": task.state,
                    "scope_wait_on": scope_wait.map(|blocker| json!({
                        "id": blocker.id,
                        "title": blocker.title,
                    })),
                })
            })
            .collect();
        let integrator = tasks.iter().find(|task| task.role == "integrator");
        let integration_closed = run.state == "done"
            || run.state == "deleting"
            || integrator.is_some_and(|task| task.state != "cancelled");
        let mut value = json!(run);
        value["pending_devshell"] = json!(pending_devshell_repos.contains(run.repo.as_str()));
        let landing_mode = super::repo_landing_mode(&state, &run);
        // The repo handle backs the integration-branch resolution and the
        // push-sync check below; discovery is cached per repo path.
        if !repo_cache.contains_key(&run.repo) {
            if let Ok(repo) = Repo::discover(std::path::Path::new(&run.repo)) {
                repo_cache.insert(run.repo.clone(), repo);
            }
        }
        let run_branch = match repo_cache.get(&run.repo) {
            Some(repo) => super::resolve_run_integration_branch(repo, super::run_slug(&run)),
            None => super::run_branch_name(super::run_slug(&run)),
        };
        value["landing"] = json!({
            "target_branch": run.base_branch,
            "run_branch": run_branch,
            "landing_mode": landing_mode,
            "ready": ready,
            "landed": landed,
            "blockers": blockers,
            "counts": counts,
            "task_count": tasks.len(),
            "branches_remaining": branches_remaining,
            "integration": {
                "closed": integration_closed,
                "task_id": integrator.map(|task| task.id.clone()),
                "state": integrator.map(|task| task.state.clone()),
            },
        });
        // Push-sync state, compared against remote-tracking refs so the
        // check stays local: the console colors the Push button from this.
        value["push"] = match repo_cache.get(&run.repo) {
            Some(repo) => super::run_push_state(repo, &run, &landing_mode),
            None => json!({ "state": "unknown", "branches": 0, "stale": 0 }),
        };
        values.push(value);
    }
    Ok(Json(
        json!({ "repo": query.repo, "runs": values, "branches": repo_branches }),
    ))
}

async fn search(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Query(query): Query<SearchQuery>,
) -> Result<Json<Value>, ApiError> {
    let text = query.q.trim();
    if text.is_empty() {
        return Err(ApiError::bad_request("q must not be empty"));
    }
    if text.chars().count() > 200 {
        return Err(ApiError::bad_request("q must be 200 characters or fewer"));
    }
    let repo = match query.repo.as_deref().filter(|path| !path.trim().is_empty()) {
        Some(path) => Some(validate_repo(path)?.to_string_lossy().into_owned()),
        None => None,
    };
    let mut results = state
        .store
        .search(repo.as_deref(), text, query.limit.unwrap_or(10))?;
    if !user.is_admin {
        let allowed_runs: HashSet<String> = state
            .store
            .list_runs_including_archived()?
            .into_iter()
            .filter(|run| user.can_access_repo(&run.repo))
            .map(|run| run.id)
            .collect();
        results.runs.retain(|run| user.can_access_repo(&run.repo));
        results
            .tasks
            .retain(|task| user.can_access_repo(&task.repo));
        results
            .notes
            .retain(|note| user.can_access_repo(&note.repo));
        results
            .reviews
            .retain(|review| user.can_access_repo(&review.repo));
        results
            .files
            .retain(|file| user.can_access_repo(&file.repo));
        results
            .messages
            .retain(|message| allowed_runs.contains(&message.run_id));
    }
    Ok(Json(json!(results)))
}

async fn file_history(
    State(state): State<AppState>,
    Query(query): Query<FileHistoryQuery>,
) -> Result<Json<Value>, ApiError> {
    let repo = validate_repo(&query.repo)?.to_string_lossy().into_owned();
    let path = query.path.trim();
    if path.is_empty() {
        return Err(ApiError::bad_request("path must not be empty"));
    }
    // v1 D-02: reject `..` traversal escapes at the boundary. The query
    // keeps the caller's relative shape; normalization is validation only.
    sandbox_hardening::normalize_under(Path::new("."), Path::new(path))
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    let hits = state
        .store
        .file_history(&repo, path, query.limit.unwrap_or(50))?;
    Ok(Json(json!({ "repo": repo, "path": path, "hits": hits })))
}

async fn repo_preflight(
    State(state): State<AppState>,
    Query(query): Query<RepoQuery>,
) -> Result<Json<Value>, ApiError> {
    let raw = query
        .repo
        .as_deref()
        .ok_or_else(|| ApiError::bad_request("repo is required"))?;
    let path = Path::new(raw)
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from(raw));
    let mut checks = Vec::new();
    let mut push = |name: &str, status: &str, detail: String| {
        checks.push(json!({"name": name, "status": status, "detail": detail}));
    };

    let repo = Repo::discover(&path);
    let mut discovered = None;
    match &repo {
        Ok(found) => {
            discovered = Some(found.root().to_path_buf());
            push(
                "git repository",
                "ok",
                found.root().to_string_lossy().into_owned(),
            );
        }
        Err(error) => push("git repository", "failed", error.to_string()),
    }

    // Repo settings live in the daemon DB (with a one-time migration from the
    // legacy `.kongchi/repo.toml`); `repo_config_for` is the single read path.
    // `config_path` still points at the legacy file location for reference.
    let config_path = Paths::repo_config(&path);
    let config = repo_config_for(&state.store, &path.to_string_lossy());
    push(
        "repo config",
        "ok",
        "stored in the daemon database".to_owned(),
    );

    if let Ok(repo) = &repo {
        match repo.branch_exists(&config.base_branch) {
            Ok(true) => push(
                "base branch",
                "ok",
                format!("{} exists", config.base_branch),
            ),
            Ok(false) => push(
                "base branch",
                "failed",
                format!("{} does not exist", config.base_branch),
            ),
            Err(error) => push("base branch", "failed", error.to_string()),
        }
        // Repo-level checks come from the tracked `kongchi_checks.toml`, not
        // from repo settings.
        match declared_repo_checks(&path.to_string_lossy()) {
            Ok(checks) if checks.is_empty() => push(
                "checks",
                "warn",
                "no checks declared in kongchi_checks.toml; changes will be unverified".to_owned(),
            ),
            Ok(checks) => push(
                "checks",
                "ok",
                format!("{} declared in kongchi_checks.toml", checks.len()),
            ),
            Err(error) => push(
                "checks",
                "failed",
                format!("kongchi_checks.toml could not be parsed: {error}"),
            ),
        }
    }

    if host_settings(&state).is_some() {
        push("OpenCode host", "ok", "ready".to_owned());
    } else {
        push(
            "OpenCode host",
            "failed",
            "not configured or not ready".to_owned(),
        );
    }

    let probe = kongchi_sandbox::probe_with_cgroup_limits(&crate::commands::sandbox_limits(
        &state.config.load(),
    ));
    push(
        "sandbox",
        if probe.required_ok { "ok" } else { "failed" },
        if probe.issues.is_empty() {
            format!(
                "{} · landlock abi {}",
                probe.kernel,
                probe.landlock_abi.unwrap_or(0)
            )
        } else {
            probe.issues.join("; ")
        },
    );
    match kongchi_nix::check_runtime(&state.config.load().nix) {
        Ok(runtime) => push(
            "Nix",
            "ok",
            format!("{} · {}", runtime.binary, runtime.nixpkgs.display()),
        ),
        Err(error) => push("Nix", "failed", format!("{error:#}")),
    }

    let ok = checks
        .iter()
        .all(|check| check.get("status").and_then(Value::as_str) != Some("failed"));
    Ok(Json(json!({
        "repo": discovered.unwrap_or(path),
        "ok": ok,
        "config_path": config_path,
        "checks": checks,
        "config": config,
    })))
}

async fn cleanup_orphan_branches(
    State(state): State<AppState>,
    Query(query): Query<RepoQuery>,
) -> Result<Json<super::CleanupReport>, ApiError> {
    let repo = query
        .repo
        .ok_or_else(|| ApiError::bad_request("repo is required"))?;
    // Normalize like the other repo endpoints so cleanup targets the same
    // canonical path the rest of the console uses.
    let repo = validate_repo(&repo)?.to_string_lossy().to_string();
    Ok(Json(super::cleanup_orphan_branches(&state, &repo)?))
}

async fn overview(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Query(query): Query<RepoQuery>,
) -> Result<Json<Value>, ApiError> {
    seed_repos(&state)?;
    let all_runs = user_runs(&user, state.store.list_runs()?);
    // One task scan feeds repo stats, run digests, and active agents; the
    // overview never calls list_tasks per run.
    let all_grouped = tasks_by_run(&state, &all_runs)?;
    let repos = user_repo_values(&user, repo_stats(&state, &all_runs, &all_grouped)?);
    let runs: Vec<_> = all_runs
        .iter()
        .filter(|run| query.repo.as_deref().is_none_or(|repo| run.repo == repo))
        .cloned()
        .collect();
    let mut tasks: Vec<Task> = runs
        .iter()
        .filter_map(|run| all_grouped.get(&run.id))
        .flatten()
        .cloned()
        .collect();
    tasks.sort_by(|left, right| {
        right
            .created_at
            .cmp(&left.created_at)
            .then_with(|| right.id.cmp(&left.id))
    });
    // Index the batched snapshot instead of one `get_task` per active session.
    let task_index: HashMap<&str, &Task> =
        tasks.iter().map(|task| (task.id.as_str(), task)).collect();
    let active_sessions = state.store.list_active_agents()?;
    let mut active_agents = Vec::new();
    for session in &active_sessions {
        if let Some(task) = task_index.get(session.task_id.as_str()) {
            active_agents.push(json!({
                "session": session,
                "task": {
                    "id": task.id,
                    "run_id": task.run_id,
                    "title": task.title,
                    "role": task.role,
                    "state": task.state,
                }
            }));
            if active_agents.len() >= 20 {
                break;
            }
        }
    }
    let mut pending_proposals = match query.repo.as_deref() {
        Some(repo) => state
            .store
            .list_repo_playbook_proposals(repo, Some("pending"), 20)?,
        None => state.store.list_pending_playbook_proposals(20)?,
    };
    if !user.is_admin {
        pending_proposals.retain(|proposal| user.can_access_repo(&proposal.repo));
    }
    let mut pending_devshells = state
        .store
        .list_pending_devshells(query.repo.as_deref(), 20)?;
    if !user.is_admin {
        pending_devshells.retain(|devshell| user.can_access_repo(&devshell.repo));
    }
    let mut pending_dep_approvals = state
        .store
        .list_pending_dep_approvals(query.repo.as_deref(), 20)?;
    if !user.is_admin {
        pending_dep_approvals.retain(|approval| user.can_access_repo(&approval.repo));
    }
    // The badge must match what the operator can act on: every inbox source
    // is scoped to the selected repo, and items whose repo was removed drop
    // out — a removed repo keeps its runs and tasks but leaves no inbox noise.
    let registered_repos: HashSet<String> = state
        .store
        .list_repos()?
        .into_iter()
        .map(|repo| repo.path)
        .collect();
    pending_proposals.retain(|proposal| registered_repos.contains(proposal.repo.as_str()));
    pending_devshells.retain(|devshell| registered_repos.contains(devshell.repo.as_str()));
    pending_dep_approvals.retain(|approval| registered_repos.contains(approval.repo.as_str()));
    let unread_user_messages = state
        .store
        .list_user_messages(query.repo.as_deref(), true, 200)?
        .into_iter()
        .filter(|message| user.is_admin || user.can_access_repo(&message.repo))
        .filter(|message| registered_repos.contains(message.repo.as_str()))
        .count();
    let registered_run_ids: HashSet<&str> = runs
        .iter()
        .filter(|run| registered_repos.contains(run.repo.as_str()))
        .map(|run| run.id.as_str())
        .collect();
    let inbox = tasks
        .iter()
        .filter(|task| {
            needs_human(&task.state) && registered_run_ids.contains(task.run_id.as_str())
        })
        .count()
        + runs
            .iter()
            .filter(|run| {
                run.state == "plan_review" && registered_repos.contains(run.repo.as_str())
            })
            .count()
        + pending_proposals.len()
        + pending_devshells.len()
        + pending_dep_approvals.len()
        + unread_user_messages;
    let spend: f64 = tasks.iter().map(|task| task.spent_usd).sum();
    let broker: Vec<_> = if user.is_admin {
        state.store.list_broker_requests(200)?
    } else {
        Vec::new()
    };
    let mut landable: HashMap<&str, (bool, usize)> = HashMap::new();
    for task in &tasks {
        let entry = landable.entry(task.run_id.as_str()).or_insert((true, 0));
        entry.1 += 1;
        if !matches!(task.state.as_str(), "merged" | "cancelled") {
            entry.0 = false;
        }
    }
    let task_counts = task_summary(&tasks);
    let run_summaries: Vec<Value> = runs
        .iter()
        .take(8)
        .map(|run| {
            let empty = Vec::new();
            let summary = task_summary(all_grouped.get(&run.id).unwrap_or(&empty));
            json!({
                "id": run.id,
                "name": run.name,
                "goal": run.goal,
                "state": run.state,
                "spent_usd": run.spent_usd,
                "landing_mode": super::repo_landing_mode(&state, run),
                "summary": summary,
            })
        })
        .collect();
    let recent_runs: Vec<Value> = runs
        .iter()
        .take(8)
        .map(|run| {
            let mut value = json!(run);
            let can_land = landable
                .get(run.id.as_str())
                .is_some_and(|(ready, count)| *ready && *count > 0);
            value["can_land"] = json!(can_land);
            value["landing_mode"] = json!(super::repo_landing_mode(&state, run));
            value
        })
        .collect();
    Ok(Json(json!({
        "scheduler": {
            "enabled": state.config.load().scheduler.enabled,
            "paused": state.scheduler_paused.load(std::sync::atomic::Ordering::Relaxed),
            "max_concurrent": state.max_concurrent.load(std::sync::atomic::Ordering::Relaxed),
            "auto_review": state.config.load().scheduler.auto_review,
            "auto_merge": state.config.load().scheduler.auto_merge,
            "require_redteam_for_landing": state.config.load().scheduler.require_redteam_for_landing,
            "require_integration_for_landing": state.config.load().scheduler.require_integration_for_landing,
        },
        "host": super::host_settings(&state).map(|(server, _)| server),
        "opencode": opencode_status(&state),
        "repo": query.repo,
        "counts": {
            "runs": runs.len(),
            "tasks": tasks.len(),
            "active_agents": active_agents.len(),
            "active_verifiers": state
                .verifying
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .len(),
            "inbox": inbox,
        },
        "task_counts": task_counts,
        "run_summaries": run_summaries,
        "active_agents": active_agents,
        "spend_usd": spend,
        "repos": repos,
        "recent_runs": recent_runs,
        "broker": {
            "running": state.broker.is_some(),
            "requests": broker.len(),
            "errors": broker.iter().filter(|request| request.status >= 400).count(),
        },
        "mcp": {
            "enabled": state.mcp_workspaces.is_some(),
        },
    })))
}

/* -------------------------------------------------------------------- repos */

#[derive(Deserialize)]
struct RepoPathArgs {
    path: String,
}

#[derive(Deserialize)]
struct AddRepoArgs {
    path: String,
}

async fn list_repos(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
) -> Result<Json<Value>, ApiError> {
    seed_repos(&state)?;
    let runs = user_runs(&user, state.store.list_runs()?);
    let grouped = tasks_by_run(&state, &runs)?;
    let repos = user_repo_values(&user, repo_stats(&state, &runs, &grouped)?);
    Ok(Json(json!({ "repos": repos })))
}

async fn add_repo(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Json(args): Json<AddRepoArgs>,
) -> Result<Json<Value>, ApiError> {
    let repo = validate_repo(&args.path)?;
    user.require_repo(&repo.to_string_lossy())?;
    let name = repo
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("repo")
        .to_owned();
    let entry = state
        .store
        .add_repo(&repo.to_string_lossy(), &name)
        .map_err(|error| transport_hardening::internal_error("adding repo", error))?;
    Ok(Json(json!({ "repo": entry })))
}

async fn remove_repo(
    State(state): State<AppState>,
    Query(args): Query<RepoPathArgs>,
) -> Result<Json<Value>, ApiError> {
    let removed = state
        .store
        .remove_repo(&args.path)
        .map_err(|error| transport_hardening::internal_error("removing repo", error))?;
    Ok(Json(json!({ "removed": removed, "path": args.path })))
}

#[derive(Deserialize)]
struct SetupRepoArgs {
    path: String,
    /// Optional origin remote address; when present the daemon wires it up
    /// as `origin` right after initializing git.
    #[serde(default)]
    origin_url: Option<String>,
}

/// Set up a new git repository in `path`: create the folder when missing,
/// run `git init` with the `main` default branch, and optionally attach an
/// origin remote. The repository is registered in the store so the console
/// can select it immediately.
async fn setup_repo(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Json(args): Json<SetupRepoArgs>,
) -> Result<Json<Value>, ApiError> {
    let raw = args.path.trim();
    if raw.is_empty() {
        return Err(ApiError::bad_request("path must not be empty"));
    }
    // Expand a leading `~` so the console can offer home-relative paths.
    let expanded = match raw.strip_prefix('~') {
        Some(rest) => {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .ok_or_else(|| ApiError::bad_request("cannot expand ~ without HOME"))?;
            home.join(rest.trim_start_matches('/'))
        }
        None => PathBuf::from(raw),
    };
    if !expanded.is_absolute() {
        return Err(ApiError::bad_request(
            "repo path must be absolute (or start with ~)",
        ));
    }
    let repo = Repo::init(&expanded, "main").map_err(|error| {
        ApiError::bad_request(format!("setting up {}: {error}", expanded.display()))
    })?;
    // Honor the configured per-file size limit from the very first commit.
    let repo = super::apply_git_file_limit(repo, &state);
    let root = repo.root().to_path_buf();
    if let Some(url) = args
        .origin_url
        .as_deref()
        .map(str::trim)
        .filter(|url| !url.is_empty())
    {
        repo.set_remote("origin", url)
            .map_err(|error| ApiError::bad_request(format!("origin remote: {error}")))?;
    }
    user.require_repo(&root.to_string_lossy())?;
    let name = root
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("repo")
        .to_owned();
    // A brand-new repo has no commits, and run creation requires the base
    // branch to exist; seed an initial commit so the repo is immediately
    // usable for runs. Re-setting-up an existing repo skips this.
    if repo.branches().unwrap_or_default().is_empty() {
        std::fs::write(root.join("README.md"), format!("# {name}\n"))
            .map_err(|error| ApiError::internal(format!("writing README: {error}")))?;
        repo.commit_all(&root, "Initialize repository", "")
            .map_err(|error| ApiError::internal(format!("initial commit: {error}")))?;
    }
    let entry = state
        .store
        .add_repo(&root.to_string_lossy(), &name)
        .map_err(|error| transport_hardening::internal_error("setting up repo", error))?;
    Ok(Json(json!({ "repo": entry })))
}

#[derive(Deserialize)]
struct SuggestArgs {
    #[serde(default)]
    path: String,
}

/// Folder candidates for the repo-path autocomplete: the subdirectories of
/// the typed path's directory whose names start with the typed fragment.
async fn suggest_repo_dirs(Query(args): Query<SuggestArgs>) -> Result<Json<Value>, ApiError> {
    let base = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"));
    let dirs = suggest_dirs(&base, &args.path, 25);
    Ok(Json(json!({ "dirs": dirs })))
}

/// Folder candidates for the repo-path autocomplete. Relative input resolves
/// against `base`; a trailing slash means "list the children of what I
/// typed"; a fragment naming a not-yet-created folder falls back to its
/// nearest existing ancestor so suggestions still appear.
fn suggest_dirs(base: &Path, raw: &str, limit: usize) -> Vec<String> {
    let raw = raw.trim();
    let full = if raw.is_empty() {
        base.to_path_buf()
    } else if raw.starts_with('/') {
        PathBuf::from(raw)
    } else {
        base.join(raw)
    };
    let (mut dir, mut prefix) = if raw.is_empty() || raw.ends_with('/') {
        (full, String::new())
    } else {
        match full.to_string_lossy().rsplit_once('/') {
            Some((dir, name)) => (PathBuf::from(dir), name.to_owned()),
            None => (PathBuf::from("/"), full.to_string_lossy().into_owned()),
        }
    };
    while !dir.is_dir() {
        let text = dir.to_string_lossy().trim_end_matches('/').to_owned();
        match text.rsplit_once('/') {
            Some((parent, segment)) if !segment.is_empty() => {
                prefix = if prefix.is_empty() {
                    segment.to_owned()
                } else {
                    format!("{segment}/{prefix}")
                };
                dir = if parent.is_empty() {
                    PathBuf::from("/")
                } else {
                    PathBuf::from(parent)
                };
            }
            _ => return Vec::new(),
        }
    }
    let lowered = prefix.to_lowercase();
    let mut candidates: Vec<String> = match std::fs::read_dir(&dir) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .filter(|entry| {
                std::fs::metadata(entry.path())
                    .map(|metadata| metadata.is_dir())
                    .unwrap_or(false)
            })
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .map(|name| name.to_string_lossy().to_lowercase().starts_with(&lowered))
                    .unwrap_or(false)
            })
            .map(|path| path.to_string_lossy().into_owned())
            .collect(),
        Err(_) => Vec::new(),
    };
    candidates.sort();
    candidates.truncate(limit);
    candidates
}

#[derive(Deserialize)]
struct NotesQuery {
    repo: String,
    #[serde(default)]
    prefix: Option<String>,
}

#[derive(Deserialize)]
struct NoteInput {
    repo: String,
    path: String,
    body: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    expected_revision: Option<i64>,
    #[serde(default)]
    pinned: Option<bool>,
}

#[derive(Deserialize)]
struct NoteDeleteQuery {
    repo: String,
    path: String,
    #[serde(default)]
    revision: Option<i64>,
}

#[derive(Deserialize)]
struct NoteMoveInput {
    repo: String,
    from: String,
    to: String,
    expected_revision: i64,
}

#[derive(Deserialize)]
struct NotePinInput {
    repo: String,
    path: String,
    pinned: bool,
    #[serde(default)]
    expected_revision: Option<i64>,
}

#[derive(Deserialize)]
struct PlaybookInput {
    repo: String,
    body: String,
    expected_revision: i64,
}

#[derive(Deserialize)]
struct PlaybookDecision {
    id: String,
    approve: bool,
    #[serde(default)]
    note: Option<String>,
}

#[derive(Deserialize)]
struct PlaybookRevert {
    repo: String,
    revision: i64,
}

fn note_folders(notes: &[RepoNote], prefix: &str) -> Vec<Value> {
    let prefix = prefix.trim_matches('/');
    let prefix_with_slash = format!("{prefix}/");
    let mut folders: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for note in notes {
        let relative = if prefix.is_empty() {
            note.path.as_str()
        } else if note.path == prefix {
            ""
        } else {
            note.path
                .strip_prefix(&prefix_with_slash)
                .unwrap_or(&note.path)
        };
        if relative.is_empty() {
            continue;
        }
        let mut segments = relative.split('/');
        let first = segments.next().unwrap_or_default();
        if segments.next().is_some() {
            let folder = if prefix.is_empty() {
                first.to_owned()
            } else {
                format!("{prefix}/{first}")
            };
            let entry = folders.entry(folder).or_insert((0, 0));
            entry.0 += 1;
            if note.pinned {
                entry.1 += 1;
            }
        }
    }
    folders
        .into_iter()
        .map(|(path, (note_count, pinned_count))| {
            json!({ "path": path, "note_count": note_count, "pinned_count": pinned_count })
        })
        .collect()
}

async fn list_notes(
    State(state): State<AppState>,
    Query(query): Query<NotesQuery>,
) -> Result<Json<Value>, ApiError> {
    // Normalize like the write handlers so note storage keys stay canonical.
    let repo = validate_repo(&query.repo)?.to_string_lossy().to_string();
    let notes = state
        .store
        .list_repo_notes(&repo, query.prefix.as_deref(), 500)?;
    let prefix = query.prefix.as_deref().unwrap_or("");
    Ok(Json(json!({
        "repo": repo,
        "prefix": prefix,
        "folders": note_folders(&notes, prefix),
        "notes": notes,
    })))
}

async fn put_note(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Json(input): Json<NoteInput>,
) -> Result<Json<Value>, ApiError> {
    let repo = validate_repo(&input.repo)?.to_string_lossy().to_string();
    user.require_repo(&repo)?;
    // Note boundaries come from the prompts-hardening module: title length
    // and body size are capped before the write.
    if let Some(title) = input.title.as_deref() {
        if title.chars().count() > prompt_hardening::MAX_NOTE_TITLE_CHARS {
            return Err(ApiError::bad_request(format!(
                "note title must be {} characters or fewer",
                prompt_hardening::MAX_NOTE_TITLE_CHARS
            )));
        }
    }
    if input.body.len() > prompt_hardening::MAX_NOTE_BODY_BYTES {
        return Err(ApiError::bad_request(format!(
            "note body must be {} bytes or fewer",
            prompt_hardening::MAX_NOTE_BODY_BYTES
        )));
    }
    let tags = input.tags.unwrap_or_default();
    let note = state.store.write_repo_note(RepoNoteWrite {
        repo: &repo,
        path: &input.path,
        title: input.title.as_deref(),
        body: &input.body,
        tags: &tags,
        author_kind: "human",
        author_task_id: None,
        author_role: Some("human"),
        expected_revision: input.expected_revision,
        pinned: input.pinned,
    })?;
    Ok(Json(json!({ "note": note })))
}

async fn delete_note(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Query(query): Query<NoteDeleteQuery>,
) -> Result<Json<Value>, ApiError> {
    let repo = validate_repo(&query.repo)?.to_string_lossy().to_string();
    user.require_repo(&repo)?;
    let deleted = state
        .store
        .delete_repo_note(&repo, &query.path, query.revision)?;
    Ok(Json(json!({ "deleted": deleted, "path": query.path })))
}

async fn move_note(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Json(input): Json<NoteMoveInput>,
) -> Result<Json<Value>, ApiError> {
    let repo = validate_repo(&input.repo)?.to_string_lossy().to_string();
    user.require_repo(&repo)?;
    let note = state.store.move_repo_note(RepoNoteMove {
        repo: &repo,
        from: &input.from,
        to: &input.to,
        expected_revision: input.expected_revision,
        author_kind: "human",
        author_task_id: None,
        author_role: Some("human"),
    })?;
    Ok(Json(json!({ "note": note })))
}

async fn pin_note(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Json(input): Json<NotePinInput>,
) -> Result<Json<Value>, ApiError> {
    let repo = validate_repo(&input.repo)?.to_string_lossy().to_string();
    user.require_repo(&repo)?;
    let note = state.store.set_repo_note_pinned(
        &repo,
        &input.path,
        input.pinned,
        input.expected_revision,
    )?;
    Ok(Json(json!({ "note": note })))
}

/// Attach the playbook the proposal was written against so the console can
/// render the proposal as a diff instead of a wall of Markdown.
fn proposal_with_current(store: &Store, proposal: RepoPlaybookProposal) -> Value {
    let current = store.get_repo_playbook(&proposal.repo).ok().flatten();
    let current_body = current
        .as_ref()
        .map(|playbook| playbook.body.clone())
        .unwrap_or_default();
    let current_revision = current
        .as_ref()
        .map(|playbook| playbook.revision)
        .unwrap_or(0);
    json!({
        "id": proposal.id,
        "repo": proposal.repo,
        "body": proposal.body,
        "base_revision": proposal.base_revision,
        "status": proposal.status,
        "proposed_by_kind": proposal.proposed_by_kind,
        "proposed_by_id": proposal.proposed_by_id,
        "created_at": proposal.created_at,
        "decided_at": proposal.decided_at,
        "decided_by": proposal.decided_by,
        "decision_note": proposal.decision_note,
        "current_body": current_body,
        "current_revision": current_revision,
    })
}

fn devshell_files(devshell: &RepoDevshell) -> BTreeMap<String, String> {
    devshell
        .files
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_default()
}

/// A pending devshell revision plus a per-file diff against the most recent
/// approved revision of the same repository, so the console can show the
/// change request the same way it shows playbook proposals.
fn devshell_with_diff(store: &Store, devshell: RepoDevshell) -> Value {
    let files = devshell_files(&devshell);
    let previous = store
        .last_approved_devshell(&devshell.repo, &devshell.source_hash)
        .ok()
        .flatten()
        .map(|row| devshell_files(&row))
        .unwrap_or_default();
    let mut paths = files
        .keys()
        .chain(previous.keys())
        .cloned()
        .collect::<Vec<_>>();
    paths.sort();
    paths.dedup();
    let diff_files = paths
        .iter()
        .filter_map(|path| {
            let before = previous.get(path).cloned().unwrap_or_default();
            let after = files.get(path).cloned().unwrap_or_default();
            (before != after).then(|| {
                json!({
                    "path": path,
                    "before": before,
                    "after": after,
                })
            })
        })
        .collect::<Vec<_>>();
    let mut value = serde_json::to_value(&devshell).unwrap_or_else(|_| json!({}));
    if let Some(object) = value.as_object_mut() {
        object.insert("diff_files".to_owned(), Value::Array(diff_files));
    }
    value
}

/// Serialize a pending dependency approval for the inbox. The stored `diff`
/// is a JSON *string* snapshot of the changeset's dependency delta, so parse
/// it into structured data (manifest -> added/changed/removed) the console
/// can render directly instead of shipping the raw string.
fn dep_approval_with_diff(approval: RepoDepApproval) -> Value {
    let mut value = serde_json::to_value(&approval).unwrap_or_else(|_| json!({}));
    if let Some(object) = value.as_object_mut() {
        let parsed = approval
            .diff
            .as_deref()
            .and_then(|raw| serde_json::from_str::<Value>(raw).ok());
        object.insert("diff".to_owned(), parsed.unwrap_or(Value::Null));
    }
    value
}

async fn get_playbook(
    State(state): State<AppState>,
    Query(query): Query<NotesQuery>,
) -> Result<Json<Value>, ApiError> {
    // Normalize like the write handlers so playbook keys stay canonical.
    let repo = validate_repo(&query.repo)?.to_string_lossy().to_string();
    let playbook = state.store.get_repo_playbook(&repo)?;
    let proposals = state
        .store
        .list_repo_playbook_proposals(&repo, None, 20)?
        .into_iter()
        .map(|proposal| proposal_with_current(&state.store, proposal))
        .collect::<Vec<_>>();
    let versions = state.store.list_repo_playbook_versions(&repo, 20)?;
    Ok(Json(json!({
        "repo": repo,
        "playbook": playbook,
        "proposals": proposals,
        "versions": versions,
    })))
}

async fn put_playbook(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Json(input): Json<PlaybookInput>,
) -> Result<Json<Value>, ApiError> {
    let repo = validate_repo(&input.repo)?.to_string_lossy().to_string();
    user.require_repo(&repo)?;
    let playbook = state.store.write_repo_playbook(
        &repo,
        &input.body,
        input.expected_revision,
        "human",
        Some("human"),
    )?;
    Ok(Json(json!({ "playbook": playbook })))
}

async fn decide_playbook_proposal(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Json(input): Json<PlaybookDecision>,
) -> Result<Json<Value>, ApiError> {
    // The proposal id arrives in the JSON body, so the query-parameter repo
    // scoping in the auth middleware cannot see it; resolve the proposal's
    // repo and check user scope before mutating.
    let proposal = state
        .store
        .get_repo_playbook_proposal(&input.id)?
        .ok_or_else(|| ApiError::not_found(format!("playbook proposal {}", input.id)))?;
    user.require_repo(&proposal.repo)?;
    let proposal = state.store.decide_repo_playbook_proposal(
        &input.id,
        input.approve,
        Some("human"),
        input.note.as_deref(),
    )?;
    let playbook = state.store.get_repo_playbook(&proposal.repo)?;
    Ok(Json(json!({ "proposal": proposal, "playbook": playbook })))
}

async fn revert_playbook(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Json(input): Json<PlaybookRevert>,
) -> Result<Json<Value>, ApiError> {
    let repo = validate_repo(&input.repo)?.to_string_lossy().to_string();
    user.require_repo(&repo)?;
    let playbook = state
        .store
        .revert_repo_playbook(&repo, input.revision, Some("human"))?;
    Ok(Json(json!({ "playbook": playbook })))
}

async fn repo_settings(
    State(state): State<AppState>,
    Query(args): Query<RepoPathArgs>,
) -> Result<Json<Value>, ApiError> {
    let repo = validate_repo(&args.path)?;
    // Settings live in the daemon DB (with a one-time migration from the
    // legacy `.kongchi/repo.toml`); `repo_config_for` is the single read path.
    // Repo-level checks are deliberately not here: they live in the tracked
    // `kongchi_checks.toml` at the repo root.
    let config = repo_config_for(&state.store, &repo.to_string_lossy());
    let settings_path = kongchi_core::Paths::repo_config(&repo);
    Ok(Json(json!({
        "path": repo,
        "settings_path": settings_path,
        "exists": settings_path.exists(),
        "settings": config,
    })))
}

#[derive(Deserialize)]
struct RepoSettingsInput {
    path: String,
    base_branch: String,
    /// How a ready run lands: `land` (local merge) or `pr` (open a pull
    /// request on the forge). Optional; defaults to `land`.
    #[serde(default)]
    landing_mode: Option<String>,
    // Repo-level checks are deliberately not a setting: they live in the
    // tracked `kongchi_checks.toml` at the repo root so they travel with the
    // branch they guard.
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    deny_paths: Vec<String>,
    /// Whether the daemon nudges the operator when an agent session runs
    /// long. Optional; defaults to enabled.
    #[serde(default)]
    agent_timeout_enabled: Option<bool>,
    /// How often (in minutes) to re-nudge while a session keeps running.
    /// Optional; defaults to 30.
    #[serde(default)]
    agent_timeout_minutes: Option<u64>,
    /// Whether the scheduler automatically retries implementer work failures
    /// before handing the task to a human. Optional; defaults to enabled.
    #[serde(default)]
    implementer_retry_enabled: Option<bool>,
    /// How many implementer attempts per retry window (the initial
    /// attempt included). Optional; defaults to 2. `0` disables
    /// automatic retries.
    #[serde(default)]
    implementer_retry_budget: Option<u32>,
}

async fn save_repo(
    State(state): State<AppState>,
    Json(args): Json<RepoSettingsInput>,
) -> Result<Json<Value>, ApiError> {
    let repo = validate_repo(&args.path)?;
    // v1 B-04: bounded, control-char-free branch name and traversal-free
    // relative path lists at the write boundary.
    let landing_mode = args.landing_mode.as_deref().unwrap_or("land");
    transport_hardening::validate_repo_settings(
        &args.base_branch,
        landing_mode,
        &args.paths,
        &args.deny_paths,
    )
    .map_err(ApiError::bad_request)?;
    // Settings are stored in the daemon DB (the source of truth); a legacy
    // `.kongchi/repo.toml` is migrated on first read by `repo_config_for`.
    // Repo-level checks are not a setting — they live in the tracked
    // `kongchi_checks.toml`.
    let settings = kongchi_store::RepoSettings {
        base_branch: args.base_branch,
        landing_mode: landing_mode.to_owned(),
        paths: args.paths,
        deny_paths: args.deny_paths,
        agent_timeout_enabled: args.agent_timeout_enabled.unwrap_or(true),
        agent_timeout_minutes: args.agent_timeout_minutes.unwrap_or(30),
        // Clamping keeps typos sane: the circuit breaker still bounds a
        // runaway loop, but 0..=10 keeps the console budget honest.
        implementer_retry_enabled: args.implementer_retry_enabled.unwrap_or(true),
        implementer_retry_budget: args.implementer_retry_budget.unwrap_or(2).min(10),
    };
    state
        .store
        .upsert_repo_settings(&repo.to_string_lossy(), &settings)
        .map_err(|error| transport_hardening::internal_error("saving repo settings", error))?;
    let _ = state.store.add_repo(
        &repo.to_string_lossy(),
        repo.file_name().and_then(|n| n.to_str()).unwrap_or("repo"),
    );
    // Echo the repo the settings were applied to alongside the legacy config
    // file path, so clients can confirm the target of the save.
    let path = kongchi_core::Paths::repo_config(&repo);
    Ok(Json(json!({
        "saved": true,
        "repo": repo.to_string_lossy(),
        "path": path,
    })))
}

pub(super) fn validate_repo(raw: &str) -> Result<PathBuf, ApiError> {
    let repo = Path::new(raw)
        .canonicalize()
        .map_err(|error| ApiError::bad_request(format!("repo {raw}: {error}")))?;
    if !repo.is_dir() {
        return Err(ApiError::bad_request("repo must be a directory"));
    }
    if !repo.join(".git").exists() {
        return Err(ApiError::bad_request("repo must be a git repository root"));
    }
    Ok(repo)
}

fn seed_repos(state: &AppState) -> Result<(), ApiError> {
    let removed: HashSet<String> = state.store.removed_repos()?.into_iter().collect();
    let mut registered: HashSet<String> = state
        .store
        .list_repos()?
        .into_iter()
        .map(|repo| repo.path)
        .collect();
    for run in state.store.list_runs()? {
        if removed.contains(&run.repo) {
            continue;
        }
        if registered.insert(run.repo.clone()) {
            let name = Path::new(&run.repo)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("repo")
                .to_owned();
            let _ = state.store.add_repo(&run.repo, &name);
        }
    }
    Ok(())
}

fn repo_stats(
    state: &AppState,
    runs: &[Run],
    grouped: &HashMap<String, Vec<Task>>,
) -> Result<Vec<Value>, ApiError> {
    let removed: HashSet<String> = state.store.removed_repos()?.into_iter().collect();
    let mut repos: Vec<_> = state
        .store
        .list_repos()?
        .into_iter()
        .filter(|repo| !removed.contains(&repo.path))
        .collect();
    let mut known: HashSet<String> = repos.iter().map(|repo| repo.path.clone()).collect();
    for run in runs {
        if removed.contains(&run.repo) {
            continue;
        }
        if known.insert(run.repo.clone()) {
            repos.push(kongchi_store::RepoEntry {
                path: run.repo.clone(),
                name: Path::new(&run.repo)
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("repo")
                    .to_owned(),
                added_at: String::new(),
            });
        }
    }
    let mut values = Vec::new();
    for repo in repos {
        let repo_runs: Vec<_> = runs.iter().filter(|run| run.repo == repo.path).collect();
        let tasks: Vec<&Task> = repo_runs
            .iter()
            .filter_map(|run| grouped.get(&run.id))
            .flatten()
            .collect();
        // Settings are read from the daemon DB (with a one-time migration from
        // the legacy `.kongchi/repo.toml`); `settings_exists` still points at
        // the legacy file location for backward compatibility.
        let config_path = kongchi_core::Paths::repo_config(Path::new(&repo.path));
        let settings_exists = config_path.exists();
        let config = repo_config_for(&state.store, &repo.path);
        let (base_branch, settings_error) = (config.base_branch, Option::<String>::None);
        values.push(json!({
            "path": repo.path,
            "name": repo.name,
            "base_branch": base_branch,
            "settings_exists": settings_exists,
            "settings_error": settings_error,
            "runs": repo_runs.len(),
            "tasks": tasks.len(),
            "active": tasks.iter().filter(|task| matches!(task.state.as_str(), "running" | "assigned" | "reviewing")).count(),
            "inbox": tasks.iter().filter(|task| needs_human(&task.state)).count(),
            "spend_usd": tasks.iter().map(|task| task.spent_usd).sum::<f64>(),
        }));
    }
    values.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Ok(values)
}

/* -------------------------------------------------------------------- tasks */

#[derive(Deserialize)]
struct TaskQuery {
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn list_tasks(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Query(query): Query<TaskQuery>,
) -> Result<Json<Value>, ApiError> {
    let items = task_items(
        &state,
        query.repo.as_deref(),
        query.state.as_deref(),
        query.limit.unwrap_or(200),
    )?;
    let items = user_task_items(&user, items);
    Ok(Json(json!({ "count": items.len(), "tasks": items })))
}

async fn inbox(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Query(query): Query<TaskQuery>,
) -> Result<Json<Value>, ApiError> {
    // The inbox lists what the operator can act on: items whose repo was
    // removed drop out, matching the overview badge.
    seed_repos(&state)?;
    let registered_repos: HashSet<String> = state
        .store
        .list_repos()?
        .into_iter()
        .map(|repo| repo.path)
        .collect();
    let items = task_items(
        &state,
        query.repo.as_deref(),
        None,
        query.limit.unwrap_or(200),
    )?;
    let items = user_task_items(&user, items)
        .into_iter()
        .filter(|item| item["task"]["state"].as_str().is_some_and(needs_human))
        .filter(|item| {
            item["repo"]
                .as_str()
                .is_some_and(|repo| registered_repos.contains(repo))
        })
        .collect::<Vec<_>>();
    let runs = user_runs(&user, state.store.list_runs()?)
        .into_iter()
        .filter(|run| query.repo.as_deref().is_none_or(|repo| run.repo == repo))
        .filter(|run| registered_repos.contains(run.repo.as_str()))
        .filter(|run| run.state == "plan_review")
        .collect::<Vec<_>>();
    let mut proposals = match query.repo.as_deref() {
        Some(repo) => state
            .store
            .list_repo_playbook_proposals(repo, Some("pending"), 20)?,
        None => state.store.list_pending_playbook_proposals(20)?,
    };
    if !user.is_admin {
        proposals.retain(|proposal| user.can_access_repo(&proposal.repo));
    }
    proposals.retain(|proposal| registered_repos.contains(proposal.repo.as_str()));
    let proposals = proposals
        .into_iter()
        .map(|proposal| proposal_with_current(&state.store, proposal))
        .collect::<Vec<_>>();
    let mut devshells = state
        .store
        .list_pending_devshells(query.repo.as_deref(), 20)?;
    if !user.is_admin {
        devshells.retain(|devshell| user.can_access_repo(&devshell.repo));
    }
    devshells.retain(|devshell| registered_repos.contains(devshell.repo.as_str()));
    let devshells = devshells
        .into_iter()
        .map(|devshell| devshell_with_diff(&state.store, devshell))
        .collect::<Vec<_>>();
    let mut dep_approvals = state
        .store
        .list_pending_dep_approvals(query.repo.as_deref(), 20)?;
    if !user.is_admin {
        dep_approvals.retain(|approval| user.can_access_repo(&approval.repo));
    }
    dep_approvals.retain(|approval| registered_repos.contains(approval.repo.as_str()));
    let dep_approvals = dep_approvals
        .into_iter()
        .map(dep_approval_with_diff)
        .collect::<Vec<_>>();
    let mut user_messages = state
        .store
        .list_user_messages(query.repo.as_deref(), false, 50)?
        .into_iter()
        .filter(|message| user.is_admin || user.can_access_repo(&message.repo))
        .filter(|message| registered_repos.contains(message.repo.as_str()))
        .collect::<Vec<_>>();
    // An acknowledged note leaves the inbox so it stops asking for attention;
    // the console still renders a bounded tail of read notes for reference.
    let read_user_messages = user_messages
        .iter()
        .filter(|message| message.read_at.is_some())
        .take(20)
        .cloned()
        .collect::<Vec<_>>();
    user_messages.retain(|message| message.read_at.is_none());
    let unread_user_messages = user_messages.len();
    Ok(Json(json!({
        "count": items.len() + runs.len() + proposals.len() + devshells.len()
            + dep_approvals.len() + unread_user_messages,
        "tasks": items,
        "runs": runs,
        "playbook_proposals": proposals,
        "devshells": devshells,
        "dep_approvals": dep_approvals,
        "user_messages": user_messages,
        "read_user_messages": read_user_messages,
    })))
}

async fn read_user_message(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let Some(message) = state.store.get_user_message(&id)? else {
        return Err(ApiError::not_found("user message not found"));
    };
    if !user.is_admin && !user.can_access_repo(&message.repo) {
        return Err(ApiError::not_found("user message not found"));
    }
    if !state.store.mark_user_message_read(&id)? {
        return Err(ApiError::not_found(
            "user message not found or already read",
        ));
    }
    Ok(Json(json!({ "read": id })))
}

#[derive(Debug, Deserialize)]
struct AnswerUserMessageRequest {
    /// Map of question id -> the user's answer (a preset option or custom
    /// text). Keys match the message's question ids.
    answers: std::collections::HashMap<String, String>,
}

/// Mirror of the store's operator-message caps (`MAX_MESSAGE_BODY_BYTES` /
/// `MAX_MESSAGE_DATA_BYTES` in kongchi-store): the inbox-answer wake must
/// fit inside them no matter how long the answers are.
const WAKE_BODY_CAP: usize = 16 * 1024;
const WAKE_DATA_CAP: usize = 16 * 1024;

/// Truncate `text` to at most `max_bytes` UTF-8 bytes, cutting on a
/// character boundary and appending an ellipsis when it had to be cut.
fn truncate_to_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    // Leave room for the ellipsis (3 UTF-8 bytes).
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut cut = text[..end].to_owned();
    cut.push('…');
    cut
}

/// Record the user's answers to an inbox message's questions, mark the
/// message read, and wake the operator so it can act on what the user said.
/// Questions are optional; a message without them still records whatever the
/// user submitted.
async fn answer_user_message(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    AxumPath(id): AxumPath<String>,
    Json(request): Json<AnswerUserMessageRequest>,
) -> Result<Json<Value>, ApiError> {
    let Some(message) = state.store.get_user_message(&id)? else {
        return Err(ApiError::not_found("user message not found"));
    };
    if !user.is_admin && !user.can_access_repo(&message.repo) {
        return Err(ApiError::not_found("user message not found"));
    }
    if request.answers.is_empty() {
        return Err(ApiError::bad_request("at least one answer is required"));
    }
    if request.answers.len() > 20 {
        return Err(ApiError::bad_request(
            "at most 20 answers may be submitted at once",
        ));
    }
    for (question_id, answer) in &request.answers {
        let answer = answer.trim();
        if question_id.trim().is_empty() {
            return Err(ApiError::bad_request(
                "answer keys must not be empty".to_owned(),
            ));
        }
        if question_id.chars().count() > 100 {
            return Err(ApiError::bad_request(format!(
                "answer keys must be 100 characters or fewer (got {})",
                question_id.chars().count()
            )));
        }
        if answer.is_empty() {
            return Err(ApiError::bad_request(format!(
                "the answer for {question_id} must not be empty"
            )));
        }
        // Sanity cap per answer; the wake payload is shrunk to the store's
        // 16 KiB caps below, so long (or heavily escaped) answers still get
        // a wake-up instead of failing it.
        if answer.chars().count() > 1000 {
            return Err(ApiError::bad_request(format!(
                "the answer for {question_id} must be 1000 characters or fewer"
            )));
        }
    }
    let answers_value = serde_json::to_value(&request.answers)
        .map_err(|error| ApiError::internal(format!("serializing answers: {error}")))?;
    let updated = state
        .store
        .answer_user_message(&id, answers_value)?
        .ok_or_else(|| ApiError::not_found("user message not found"))?;
    // Wake the operator so it can act on the answers. Best-effort: the answer
    // is already recorded, so a wake failure must not fail the request — the
    // operator still sees the answers the next time it reads the inbox.
    let mut body = format!(
        "The user answered your inbox message \"{}\" ({}):\n",
        updated.title, updated.id
    );
    if updated.questions.is_empty() {
        // Plain notification: no question ids to key by, so list the answers
        // as submitted.
        for (key, answer) in &request.answers {
            body.push_str(&format!("- {key}: {}\n", answer.trim()));
        }
    } else {
        for question in &updated.questions {
            match request.answers.get(&question.id) {
                Some(answer) => {
                    body.push_str(&format!("- {} -> {}\n", question.question, answer.trim()))
                }
                None => body.push_str(&format!("- {} -> (no answer given)\n", question.question)),
            }
        }
    }
    let data = {
        // The store caps the operator message data at 16 KiB. Long answers
        // (or JSON escaping, which can more than double a string's size)
        // could overflow that, so shrink each answer until the serialized
        // payload fits; the full answers live on the user message itself.
        let mut limit = WAKE_DATA_CAP / (request.answers.len().max(1) + 1);
        loop {
            let mut shrunk = serde_json::Map::new();
            for (key, answer) in &request.answers {
                shrunk.insert(key.clone(), json!(truncate_to_bytes(answer.trim(), limit)));
            }
            let candidate = json!({
                "user_message_id": updated.id.clone(),
                "answers": shrunk,
            });
            if serde_json::to_string(&candidate)
                .map(|s| s.len())
                .unwrap_or(usize::MAX)
                <= WAKE_DATA_CAP
            {
                break candidate;
            }
            limit /= 2;
            if limit == 0 {
                // Even heavily truncated answers do not fit: keep the
                // message link so the operator can read the full answers
                // from the inbox.
                break json!({ "user_message_id": updated.id.clone() });
            }
        }
    };
    if let Err(error) = state.store.create_operator_message(NewOperatorMessage {
        repo: updated.repo.clone(),
        run_id: updated.run_id.clone(),
        task_id: updated.task_id.clone(),
        session_id: "kongchi".into(),
        kind: "user_answer".into(),
        body: truncate_to_bytes(&body, WAKE_BODY_CAP),
        data: Some(data),
    }) {
        tracing::warn!(
            message = %updated.id,
            error = %error,
            "inbox answer recorded but the operator wake-up failed"
        );
    }
    Ok(Json(json!({ "message": updated })))
}

fn needs_human(state: &str) -> bool {
    matches!(
        state,
        "draft"
            | "changes_requested"
            | "blocked"
            | "submitted"
            | "reviewing"
            | "approved"
            | "review_error"
            | "awaiting_human_merge"
            | "needs_rework"
    )
}

fn task_items(
    state: &AppState,
    repo: Option<&str>,
    state_filter: Option<&str>,
    limit: usize,
) -> Result<Vec<Value>, ApiError> {
    let runs = state.store.list_runs()?;
    let run_by_id: HashMap<&str, &kongchi_store::Run> =
        runs.iter().map(|run| (run.id.as_str(), run)).collect();
    let pending_devshell_repos: HashSet<String> = state
        .store
        .list_pending_devshells(None, 100)?
        .into_iter()
        .map(|devshell| devshell.repo)
        .collect();
    let mut tasks: Vec<Task> = state
        .store
        .list_all_tasks(limit.saturating_mul(2).min(500))?;
    tasks.retain(|task| {
        let Some(run) = run_by_id.get(task.run_id.as_str()) else {
            return false;
        };
        if let Some(repo) = repo {
            if run.repo != repo {
                return false;
            }
        }
        if let Some(filter) = state_filter {
            if task.state != filter {
                return false;
            }
        }
        true
    });
    tasks.truncate(limit);
    let mut items = Vec::new();
    for task in tasks {
        let run = run_by_id.get(task.run_id.as_str());
        let changeset = state.store.get_changeset(&task.id)?;
        let latest_review = state.store.list_reviews(&task.id)?.into_iter().last();
        let reviewer_active = state.store.has_active_agent(&task.id, "kongchi-reviewer")?;
        let merge_conflict = state.store.active_merge_conflict_for_task(&task.id)?;
        let dispatch = state.store.task_dispatch_state(&task.id)?;
        let evidence = state.store.list_evidence(&task.id)?;
        let verification = verification_label(
            &evidence,
            changeset.as_ref().map(|changeset| changeset.id.as_str()),
        );
        let attachments: Vec<Value> = evidence
            .iter()
            .filter(|item| item.kind == "image")
            .filter_map(|item| {
                item.output_tail
                    .as_ref()
                    .map(|data| json!({ "name": item.name, "data": data }))
            })
            .collect();
        items.push(json!({
            "task": task,
            "files": state.store.task_files(&task.id)?,
            "checks": state.store.task_checks(&task.id)?,
            "repo": run.map(|run| run.repo.clone()),
            "pending_devshell": run
                .is_some_and(|run| pending_devshell_repos.contains(run.repo.as_str())),
            "run_goal": run.map(|run| run.goal.clone()),
            "changeset": changeset,
            "latest_review": latest_review,
            "reviewer_active": reviewer_active,
            "merge_conflict": merge_conflict,
            // The scheduler records why dispatch or auto-merge failed (e.g.
            // integration checks that failed on the merged tree). The inbox
            // card summarizes this instead of showing a generic hint.
            "dispatch_reason": dispatch.as_ref().and_then(|entry| entry.reason.clone()),
            "verification": verification,
            // Whether a verification worker has picked this task up. Pending
            // without a worker means it is queued for a verifier slot, not
            // running.
            "verification_started": super::is_verifying(state, &task.id),
            // 1-based place in the serialized build queue, when this task is
            // waiting for a slot. The console shows this instead of claiming
            // a queued verification is already running.
            "build_queue_position": state.build_queue.load().queue_position(&task.id),
            "attachments": attachments,
        }));
    }
    Ok(items)
}

fn verification_label(
    evidence: &[kongchi_store::Evidence],
    changeset_id: Option<&str>,
) -> &'static str {
    let Some(changeset_id) = changeset_id else {
        return "pending";
    };
    let relevant: Vec<_> = evidence
        .iter()
        .filter(|item| item.kind == "verify" && item.changeset_id.as_deref() == Some(changeset_id))
        .collect();
    if relevant.is_empty() {
        "pending"
    } else if relevant
        .iter()
        .any(|item| item.exit_code.is_some_and(|code| code != 0))
    {
        "failed"
    } else if relevant.iter().any(|item| item.exit_code == Some(0)) {
        "passed"
    } else {
        "unverified"
    }
}

/* ------------------------------------------------------------------- agents */

async fn session_activity(client: &OpencodeClient, session_id: &str) -> Option<Value> {
    let messages = client.messages(session_id).await.ok()?;
    let messages = messages
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| messages.as_array())?;
    for message in messages.iter().rev() {
        let parts = message
            .get("content")
            .or_else(|| message.get("parts"))
            .and_then(Value::as_array);
        let Some(parts) = parts else {
            continue;
        };
        for part in parts.iter().rev() {
            match part.get("type").and_then(Value::as_str) {
                Some("tool") => {
                    let name = part.get("name").and_then(Value::as_str).unwrap_or("tool");
                    let state = part.get("state");
                    let status = state
                        .and_then(|state| state.get("status"))
                        .and_then(Value::as_str)
                        .unwrap_or("unknown");
                    let input = state
                        .and_then(|state| state.get("input"))
                        .cloned()
                        .unwrap_or(Value::Null);
                    let detail = input
                        .get("command")
                        .and_then(Value::as_str)
                        .or_else(|| input.get("path").and_then(Value::as_str))
                        .map(str::to_owned)
                        .unwrap_or_else(|| {
                            serde_json::to_string(&input).unwrap_or_else(|_| String::new())
                        });
                    let detail: String = detail.chars().take(240).collect();
                    return Some(json!({
                        "kind": "tool",
                        "name": name,
                        "status": status,
                        "detail": detail,
                    }));
                }
                Some("text") => {
                    if let Some(text) = part.get("text").and_then(Value::as_str) {
                        let text: String = text.chars().take(240).collect();
                        if !text.trim().is_empty() {
                            return Some(json!({
                                "kind": "text",
                                "text": text,
                            }));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    None
}

async fn session_actions(client: &OpencodeClient, session_id: &str, limit: usize) -> Vec<Value> {
    let Ok(messages) = client.messages(session_id).await else {
        return Vec::new();
    };
    let Some(messages) = messages
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| messages.as_array())
    else {
        return Vec::new();
    };
    let mut actions = Vec::new();
    'outer: for message in messages.iter().rev() {
        let parts = message
            .get("content")
            .or_else(|| message.get("parts"))
            .and_then(Value::as_array);
        let Some(parts) = parts else {
            continue;
        };
        for part in parts.iter().rev() {
            if part.get("type").and_then(Value::as_str) != Some("tool") {
                continue;
            }
            let name = part.get("name").and_then(Value::as_str).unwrap_or("tool");
            let state = part.get("state");
            let status = state
                .and_then(|state| state.get("status"))
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let input = state
                .and_then(|state| state.get("input"))
                .cloned()
                .unwrap_or(Value::Null);
            actions.push(json!({
                "name": name,
                "status": status,
                "detail": action_detail(name, &input),
            }));
            if actions.len() >= limit {
                break 'outer;
            }
        }
    }
    actions.reverse();
    actions
}

fn action_detail(name: &str, input: &Value) -> String {
    if input.is_null() || input.as_object().is_some_and(|object| object.is_empty()) {
        return String::new();
    }
    let name = name.strip_prefix("kongchi_").unwrap_or(name);
    let text = match name {
        "operator_context" | "run_list" | "review_inbox" | "playbook_read" | "note_tree"
        | "note_list" => String::new(),
        "operator_inbox" => {
            let mut parts = vec!["inbox".to_owned()];
            if input
                .get("unread_only")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                parts.push("unread only".to_owned());
            }
            if let Some(limit) = input.get("limit").and_then(Value::as_u64) {
                parts.push(format!("limit {limit}"));
            }
            parts.join(", ")
        }
        "task_list" => input
            .get("state")
            .and_then(Value::as_str)
            .map(|state| format!("state: {state}"))
            .unwrap_or_default(),
        "task_update_state" => match (
            input.get("task_id").and_then(Value::as_str),
            input.get("state").and_then(Value::as_str),
        ) {
            (Some(task), Some(state)) => format!("{task} → {state}"),
            _ => String::new(),
        },
        "agent_message" => match (
            input.get("task_id").and_then(Value::as_str),
            input.get("body").and_then(Value::as_str),
        ) {
            (Some(task), Some(body)) => format!("{task}: {body}"),
            _ => String::new(),
        },
        "task_create" | "run_create" => input
            .get("title")
            .or_else(|| input.get("goal"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        _ => ["command", "path", "task_id", "body", "id"]
            .iter()
            .find_map(|key| input.get(*key).and_then(Value::as_str))
            .map(str::to_owned)
            .unwrap_or_else(|| serde_json::to_string(input).unwrap_or_default()),
    };
    text.chars().take(180).collect()
}

async fn chat_activity(
    State(state): State<AppState>,
    Query(query): Query<ChatRepoQuery>,
) -> Result<Json<Value>, ApiError> {
    let Some(raw) = query.repo.as_deref().filter(|repo| !repo.trim().is_empty()) else {
        return Ok(Json(json!({
            "active": false,
            "state": "idle",
            "activity": null,
            "actions": [],
        })));
    };
    let repo = validate_repo(raw)?;
    let repo_key = repo.to_string_lossy().to_string();
    let Some(session_id) = state.store.get_operator_session(&repo_key)? else {
        return Ok(Json(json!({
            "repo": repo_key,
            "active": false,
            "state": "idle",
            "activity": null,
            "actions": [],
        })));
    };
    let Some((server, password)) = host_settings(&state) else {
        return Ok(Json(json!({
            "repo": repo_key,
            "session_id": session_id,
            "active": false,
            "state": "idle",
            "activity": null,
            "actions": [],
        })));
    };
    let client = opencode_client(&server, password)?;
    if client.session(&session_id).await.is_err() {
        state.store.clear_operator_session(&repo_key)?;
        return Ok(Json(json!({
            "repo": repo_key,
            "active": false,
            "state": "idle",
            "activity": null,
            "actions": [],
        })));
    }
    let state_name = session_state(&client, &session_id).await;
    let activity = if state_name == "running" {
        session_activity(&client, &session_id).await
    } else {
        None
    };
    let actions = session_actions(&client, &session_id, 6).await;
    Ok(Json(json!({
        "repo": repo_key,
        "session_id": session_id,
        "active": state_name == "running",
        "state": state_name,
        "activity": activity,
        "actions": actions,
    })))
}

async fn session_state(client: &OpencodeClient, session_id: &str) -> String {
    let Ok(value) = client.session(session_id).await else {
        return "unknown".into();
    };
    let busy = value
        .pointer("/data/time/busy")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let idle = value
        .pointer("/data/time/idle")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    if busy > idle {
        "running".into()
    } else {
        "idle".into()
    }
}

/// Runs whose agent sessions still belong in the live agents view. Landed,
/// cancelled, and removed runs keep their rows for history, but their agents
/// must not linger in the graph or the session list.
fn run_has_live_agents(run: &kongchi_store::Run) -> bool {
    !matches!(run.state.as_str(), "done" | "cancelled" | "deleting")
}

async fn agents(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Query(query): Query<AgentQuery>,
) -> Result<Json<Value>, ApiError> {
    let runs: HashMap<String, kongchi_store::Run> = user_runs(
        &user,
        state
            .store
            .list_runs()?
            .into_iter()
            .filter(run_has_live_agents)
            .filter(|run| query.repo.as_deref().is_none_or(|repo| run.repo == repo))
            .collect(),
    )
    .into_iter()
    .map(|run| (run.id.clone(), run))
    .collect();
    let mut tasks: HashMap<String, Task> = state
        .store
        .list_all_tasks(1000)?
        .into_iter()
        .filter(|task| runs.contains_key(&task.run_id))
        .map(|task| (task.id.clone(), task))
        .collect();
    let activity_client = host_settings(&state)
        .and_then(|(server, password)| opencode_client(&server, password).ok());
    // Default to live work: idle sessions are kept for history but are noise
    // in the graph and inflate every 5s poll. The explicit history view opts
    // back in with ?all=1.
    let include_all = query
        .all
        .as_deref()
        .is_some_and(|value| matches!(value, "1" | "true" | "yes"));
    // Active-only must not be truncated by a recent-row limit: use the indexed
    // active query and join only those tasks. The 1000-row recency scan is
    // reserved for the explicit history view.
    let recent = if include_all {
        state.store.list_recent_agent_sessions(1000)?
    } else {
        state.store.list_active_agents()?
    };
    let missing_task_ids: Vec<String> = recent
        .iter()
        .filter(|session| !tasks.contains_key(&session.task_id))
        .map(|session| session.task_id.clone())
        .collect();
    for task in state.store.list_tasks_by_ids(&missing_task_ids)? {
        if runs.contains_key(&task.run_id) {
            tasks.insert(task.id.clone(), task);
        }
    }
    let mut items = Vec::new();
    for session in recent {
        if let Some(task) = tasks.get(&session.task_id) {
            let activity = if matches!(session.state.as_str(), "starting" | "running") {
                match activity_client.as_ref() {
                    Some(client) => session_activity(client, &session.session_id).await,
                    None => None,
                }
            } else {
                None
            };
            items.push(json!({
                "session": session,
                "task": task,
                "run": runs.get(&task.run_id),
                "activity": activity,
            }));
        }
    }
    let messages: Vec<Value> = state
        .store
        .list_recent_agent_messages(1000)?
        .into_iter()
        .filter(|message| runs.contains_key(&message.run_id))
        .take(100)
        .map(|message| {
            let from = tasks.get(&message.from_task_id);
            let to = tasks.get(&message.to_task_id);
            json!({
                "id": message.id,
                "run_id": message.run_id,
                "kind": message.kind,
                "body": message.body,
                "run_goal": runs.get(&message.run_id).map(|run| run.goal.clone()),
                "created_at": message.created_at,
                "read_at": message.read_at,
                "from_operator": message.from_operator,
                "from": {
                    "task_id": message.from_task_id,
                    "title": from.map(|task| task.title.clone()),
                    "role": from.map(|task| task.role.clone()),
                },
                "to": {
                    "task_id": message.to_task_id,
                    "title": to.map(|task| task.title.clone()),
                    "role": to.map(|task| task.role.clone()),
                }
            })
        })
        .collect();
    let states = [
        "draft",
        "assigned",
        "ready",
        "running",
        "submitted",
        "reviewing",
        "changes_requested",
        "blocked",
        "needs_rework",
        "approved",
        "merged",
        "cancelled",
    ];
    let pipeline: Vec<Value> = states
        .into_iter()
        .map(|state| {
            json!({
                "state": state,
                "count": tasks.values().filter(|task| task.state == state).count(),
            })
        })
        .collect();
    let mut operator = Value::Null;
    let mut operator_messages = Vec::new();
    if let Some(repo) = query.repo.as_deref() {
        let session_id = state.store.get_operator_session(repo)?;
        let unread = state.store.list_operator_messages(repo, true, 200)?.len();
        let mut state_name = "not started".to_owned();
        let mut activity = None;
        if let Some(session_id) = session_id.as_deref() {
            if let Some(client) = activity_client.as_ref() {
                state_name = session_state(client, session_id).await;
                activity = session_activity(client, session_id).await;
            }
        }
        operator = json!({
            "repo": repo,
            "session_id": session_id,
            "state": state_name,
            "activity": activity,
            "unread": unread,
        });
        operator_messages = state
            .store
            .list_operator_messages(repo, false, 100)?
            .into_iter()
            .filter(|message| {
                message
                    .run_id
                    .as_ref()
                    .is_some_and(|id| runs.contains_key(id))
            })
            .map(|message| {
                let task = message.task_id.as_deref().and_then(|id| tasks.get(id));
                json!({
                    "id": message.id,
                    "kind": message.kind,
                    "body": message.body,
                    "data": message.data,
                    "created_at": message.created_at,
                    "read_at": message.read_at,
                    "task": task,
                    "task_id": message.task_id,
                })
            })
            .collect();
    }
    let operator_active = operator["state"].as_str() == Some("running");
    let active_sessions = items
        .iter()
        .filter(|item| {
            item["session"]["state"]
                .as_str()
                .is_some_and(|state| matches!(state, "starting" | "running"))
        })
        .count();
    Ok(Json(json!({
        "active": active_sessions + usize::from(operator_active),
        "all": include_all,
        "sessions": items,
        "messages": messages,
        "operator": operator,
        "operator_messages": operator_messages,
        "pipeline": pipeline,
        "task_count": tasks.len(),
    })))
}

/* -------------------------------------------------------------------- usage */

async fn usage(
    State(state): State<AppState>,
    Query(query): Query<UsageQuery>,
) -> Result<Json<Value>, ApiError> {
    let repo = query.repo.as_deref();
    let since = normalize_since(query.since.as_deref())?;
    let runs = filtered_runs(&state, repo)?;
    let grouped = tasks_by_run(&state, &runs)?;
    let mut by_repo: HashMap<String, (f64, usize, usize)> = HashMap::new();
    for run in &runs {
        let tasks = grouped.get(&run.id).map(Vec::as_slice).unwrap_or(&[]);
        let entry = by_repo.entry(run.repo.clone()).or_insert((0.0, 0, 0));
        entry.0 += tasks.iter().map(|task| task.spent_usd).sum::<f64>();
        entry.1 += 1;
        entry.2 += tasks.len();
    }
    let mut repos: Vec<Value> = by_repo
        .into_iter()
        .map(|(repo, (spend, run_count, task_count))| {
            json!({
                "repo": repo,
                "spend_usd": spend,
                "runs": run_count,
                "tasks": task_count,
            })
        })
        .collect();
    repos.sort_by(|a, b| {
        b["spend_usd"]
            .as_f64()
            .partial_cmp(&a["spend_usd"].as_f64())
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let tasks_total: usize = grouped.values().map(Vec::len).sum();
    let broker = state.store.list_broker_requests(500)?;
    let broker_errors = broker
        .iter()
        .filter(|request| request.status >= 400)
        .count();
    let mut by_provider: HashMap<String, (usize, usize)> = HashMap::new();
    for request in &broker {
        let entry = by_provider
            .entry(request.provider.clone())
            .or_insert((0, 0));
        entry.0 += 1;
        if request.status >= 400 {
            entry.1 += 1;
        }
    }
    let mut provider_traffic: Vec<Value> = by_provider
        .into_iter()
        .map(|(provider, (requests, errors))| {
            json!({ "provider": provider, "requests": requests, "errors": errors })
        })
        .collect();
    provider_traffic.sort_by(|a, b| b["requests"].as_u64().cmp(&a["requests"].as_u64()));
    // Store-level telemetry aggregates: counts and byte totals only, never
    // prompt or note bodies. `since` is an inclusive RFC 3339 lower bound.
    let telemetry = state.store.usage_report(since.as_deref(), repo, 20)?;
    let review_churn = state.store.review_churn(repo)?;
    let abandoned_spend_usd = state.store.abandoned_spend_usd(repo)?;
    // Cross-run failure & churn analytics: which checks fail most, which
    // files conflict most, the circuit-breaker failure classes, and where
    // abandoned spend concentrates. Same repo/since window as the telemetry.
    let failed_checks = state
        .store
        .failed_check_counts(repo, since.as_deref(), 10)?;
    let conflict_files = state
        .store
        .conflict_file_counts(repo, since.as_deref(), 10)?;
    let failure_classes = state.store.failure_class_counts(repo)?;
    let abandoned_by_repo = state.store.abandoned_spend_by_repo()?;
    Ok(Json(json!({
        "total_spend_usd": runs.iter().map(|run| run.spent_usd).sum::<f64>(),
        "runs": runs.len(),
        "tasks": tasks_total,
        "repos": repos,
        "broker": {
            "requests": broker.len(),
            "errors": broker_errors,
            "providers": broker.iter().map(|request| request.provider.clone()).collect::<BTreeSet<_>>(),
            "by_provider": provider_traffic,
        },
        "since": since,
        "telemetry": telemetry,
        "review_churn": review_churn,
        "abandoned_spend_usd": abandoned_spend_usd,
        "analytics": {
            "failed_checks": failed_checks.iter().map(|(name, failures)| json!({ "name": name, "failures": failures })).collect::<Vec<_>>(),
            "conflict_files": conflict_files.iter().map(|(file, conflicts)| json!({ "file": file, "conflicts": conflicts })).collect::<Vec<_>>(),
            "failure_classes": failure_classes.iter().map(|(class, tasks, tripped)| json!({ "class": class, "tasks": tasks, "tripped": tripped })).collect::<Vec<_>>(),
            "abandoned_by_repo": abandoned_by_repo.iter().map(|(repo, usd)| json!({ "repo": repo, "spend_usd": usd })).collect::<Vec<_>>(),
        },
    })))
}

/* ------------------------------------------------------------------ archive */

async fn archive(
    State(state): State<AppState>,
    Query(query): Query<ArchiveQuery>,
) -> Result<Json<Value>, ApiError> {
    let repo = query.repo.as_deref();
    let run_repos: HashMap<String, String> = state
        .store
        .list_runs_including_archived()?
        .into_iter()
        .map(|run| (run.id, run.repo))
        .collect();
    let mut runs = state.store.list_archived_runs_limited(200)?;
    let mut tasks = state.store.list_archived_tasks_limited(500)?;
    let usage_events = match repo {
        Some(repo) => state.store.list_archived_usage_events_for_repo(repo, 200)?,
        None => state.store.list_archived_usage_events(200)?,
    };
    let usage_truncated = usage_events.len() >= 200;
    let run_repo = |run_id: &str| -> Result<Option<String>, ApiError> {
        if let Some(repo) = run_repos.get(run_id) {
            return Ok(Some(repo.clone()));
        }
        Ok(state
            .store
            .get_run_including_archived(run_id)?
            .map(|run| run.repo))
    };
    if let Some(repo) = repo {
        runs.retain(|entry| entry.run.repo == repo);
        let mut filtered_tasks = Vec::new();
        for entry in tasks {
            if run_repo(&entry.task.run_id)?.as_deref() == Some(repo) {
                filtered_tasks.push(entry);
            }
        }
        tasks = filtered_tasks;
    }
    let archived_run_ids: HashSet<String> = runs.iter().map(|entry| entry.run.id.clone()).collect();
    let runs = runs
        .into_iter()
        .map(|entry| {
            let restorable = entry.archived_by != "system:delete" && entry.run.state != "deleting";
            json!({
                "run": entry.run,
                "archived_at": entry.archived_at,
                "archived_by": entry.archived_by,
                "direct": true,
                "restorable": restorable,
            })
        })
        .collect::<Vec<_>>();
    let directly_archived = state.store.directly_archived_task_ids()?;
    let mut task_rows = Vec::with_capacity(tasks.len());
    for entry in tasks {
        let run_archived = archived_run_ids.contains(&entry.task.run_id);
        let direct = !run_archived && directly_archived.contains(&entry.task.id);
        task_rows.push(json!({
            "task": entry.task,
            "archived_at": entry.archived_at,
            "archived_by": entry.archived_by,
            "direct": direct,
        }));
    }
    let usage_events = usage_events
        .into_iter()
        .map(|event| {
            let run_archived = event
                .run_id
                .as_ref()
                .is_some_and(|run_id| archived_run_ids.contains(run_id));
            let direct = event.archived_at.is_some() && !run_archived;
            json!({ "event": event, "direct": direct })
        })
        .collect::<Vec<_>>();
    let counts = if repo.is_some() {
        json!({
            "runs": runs.len(),
            "tasks": task_rows.len(),
            "usage_events": usage_events.len(),
        })
    } else {
        json!(state.store.archive_counts()?)
    };
    Ok(Json(json!({
        "repo": repo,
        "counts": counts,
        "runs": runs,
        "tasks": task_rows,
        "usage_events": usage_events,
        "usage_truncated": usage_truncated,
    })))
}

#[derive(Deserialize)]
struct ArchiveRestore {
    kind: String,
    id: String,
}

async fn restore_archive(
    State(state): State<AppState>,
    Json(input): Json<ArchiveRestore>,
) -> Result<Json<Value>, ApiError> {
    let restored = match input.kind.as_str() {
        "run" => {
            let archived = state
                .store
                .list_archived_runs()?
                .into_iter()
                .find(|entry| entry.run.id == input.id);
            let entry = archived.ok_or_else(|| {
                ApiError::not_found(format!("archived run {} not found", input.id))
            })?;
            if entry.archived_by == "system:delete" || entry.run.state == "deleting" {
                return Err(ApiError::conflict(
                    "a run deleted through the delete action cannot be restored; its branches and worktrees were removed",
                ));
            }
            state.store.unarchive_run(&input.id)?
        }
        "task" => state.store.unarchive_task(&input.id)?,
        "usage" => {
            let id = input
                .id
                .parse::<i64>()
                .map_err(|_| ApiError::bad_request("usage archive id must be an integer"))?;
            state.store.unarchive_usage_event(id)?
        }
        _ => {
            return Err(ApiError::bad_request("kind must be run, task, or usage"));
        }
    };
    if !restored {
        return Err(ApiError::not_found(format!(
            "archived {} {} not found",
            input.kind, input.id
        )));
    }
    Ok(Json(json!({
        "restored": true,
        "kind": input.kind,
        "id": input.id,
    })))
}

/* ----------------------------------------------------------------- settings */

/// WEB-005: merge convention for secret fields on the settings write path,
/// so a client that echoes the masked GET response back does not clobber the
/// stored secret. Absent → keep stored; empty (or whitespace-only) → clear;
/// starts with the masked prefix `••••` → keep stored; otherwise → replace
/// with the trimmed value. Shared by ntfy_topic, ntfy_token, and the
/// OpenCode password.
fn merge_secret_field(current: Option<String>, incoming: Option<String>) -> Option<String> {
    match incoming {
        None => current,
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.starts_with("••••") {
                current
            } else {
                Some(trimmed.to_owned())
            }
        }
    }
}

/// WEB-005: mask a secret for the settings GET. Returns whether the secret
/// is set plus a masked tail (`••••` + the last 4 characters); secrets of 4
/// characters or fewer are masked entirely so no tail leaks. Follows the
/// S-04 redaction policy in `secrets_config.rs`. The write path is unchanged:
/// PUT still accepts raw values and treats an empty value as "clear".
fn masked_secret(secret: Option<&str>) -> (bool, Option<String>) {
    match secret.map(str::trim).filter(|value| !value.is_empty()) {
        None => (false, None),
        Some(value) => {
            let chars: Vec<char> = value.chars().collect();
            let tail = if chars.len() > 4 {
                chars[chars.len() - 4..].iter().collect::<String>()
            } else {
                String::new()
            };
            let masked = if tail.is_empty() {
                "••••".to_owned()
            } else {
                format!("••••{tail}")
            };
            (true, Some(masked))
        }
    }
}

async fn get_settings(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let config_path = state.paths.config_file();
    // Show the saved configuration. The console persists changes to disk and
    // applies them to the running daemon immediately.
    let (config, _) = KongchiConfig::load_or_default(&config_path)
        .unwrap_or_else(|_| (state.config.load_full().as_ref().clone(), true));
    let config = &config;
    let probe = kongchi_sandbox::probe_with_cgroup_limits(&crate::commands::sandbox_limits(config));
    let mut sandbox = serde_json::to_value(&config.sandbox).unwrap_or(Value::Null);
    sandbox["cgroup_status"] = json!({
        "enabled": config.sandbox.cgroup_enabled,
        "active": config.sandbox.cgroup_enabled && probe.cgroup_limits,
        "v2": probe.cgroup_v2,
        "detail": if !config.sandbox.cgroup_enabled {
            "cgroup limits disabled".to_owned()
        } else if probe.cgroup_limits {
            format!("active · {}", probe.cgroup_limits_detail)
        } else {
            format!("configured but unavailable · {}", probe.cgroup_limits_detail)
        },
    });
    // WEB-005: secrets are masked on read (the PUT write path is unchanged).
    let (topic_set, topic_masked) = masked_secret(config.notify.ntfy_topic.as_deref());
    let (token_set, token_masked) = masked_secret(config.notify.ntfy_token.as_deref());
    let (github_token_set, github_token_masked) = masked_secret(config.git.github_token.as_deref());
    let opencode_password = host_settings(&state)
        .and_then(|(_, password)| password)
        .or_else(|| config.opencode.password.clone());
    let (password_set, password_masked) = masked_secret(opencode_password.as_deref());
    let mut opencode_view = opencode_status(&state);
    opencode_view["password_set"] = json!(password_set);
    opencode_view["password_masked"] = json!(password_masked);
    Ok(Json(json!({
        "config_path": config_path,
        "restart_required": false,
        "settings": {
            "scheduler": config.scheduler,
            "models": config.models,
            "agents": config.agents,
            "sandbox": sandbox,
            "build": {
                // The live queue's effective cap (clamped), not the raw
                // config value: the console reads this back to confirm a
                // change was applied.
                "queue_concurrency": state.build_queue.load().concurrency(),
            },
            "nix": config.nix,
            "notify": json!({
                "ntfy_topic_set": topic_set,
                "ntfy_topic_masked": topic_masked,
                "ntfy_server": config.notify.ntfy_server,
                "ntfy_token_set": token_set,
                "ntfy_token_masked": token_masked,
                "ntfy_reminder_secs": config.notify.ntfy_reminder_secs,
            }),
            "git": {
                "ssh_key_path": config.git.ssh_key_path,
                "registered": config
                    .git
                    .ssh_key_path
                    .as_ref()
                    .is_some_and(|path| path.is_file()),
                "public_key": config.git.ssh_key_path.as_ref().and_then(|path| {
                    std::fs::read_to_string(format!("{}.pub", path.display()))
                        .ok()
                        .map(|text| text.trim().to_owned())
                }),
                // Forge settings for PR-mode landing: the token is masked
                // on read like the other secrets (WEB-005).
                "github_token_set": github_token_set,
                "github_token_masked": github_token_masked,
                "github_api_base": config.git.github_api_base,
            },
            "broker": {
                "always_on": true,
                "bind": config.broker.bind,
                "public_url": config.broker.public_url,
                "allow_remote": config.broker.allow_remote,
                "rate_limit_per_minute": config.broker.rate_limit_per_minute,
                "provider_rate_limits": config.broker.provider_rate_limits,
                "admin_token_set": config.broker.admin_token.as_deref().is_some_and(|token| !token.is_empty()),
            },
            "opencode": opencode_view,
            "paths": {
                "config_dir": state.paths.config_dir,
                "data_dir": state.paths.data_dir,
            }
        }
    })))
}

#[derive(Deserialize, Default)]
struct SettingsUpdate {
    #[serde(default)]
    scheduler: Option<SchedulerSettings>,
    #[serde(default)]
    models: Option<ModelSettings>,
    #[serde(default)]
    agents: Option<AgentSettings>,
    #[serde(default)]
    sandbox: Option<SandboxSettings>,
    #[serde(default)]
    build: Option<BuildSettings>,
    #[serde(default)]
    broker: Option<BrokerSettings>,
    #[serde(default)]
    opencode: Option<OpenCodeSettings>,
    #[serde(default)]
    notify: Option<NotifySettings>,
    #[serde(default)]
    git: Option<GitSettings>,
}

#[derive(Deserialize, Default)]
struct BuildSettings {
    /// Maximum number of builds running at once across the daemon. `1` is
    /// the intended setting (one build at a time); higher values only help
    /// when builds target different repos. Clamped to at least 1 on apply.
    queue_concurrency: Option<u32>,
}

#[derive(Deserialize, Default)]
struct AgentSettings {
    web_search: Option<bool>,
}

#[derive(Deserialize, Default)]
struct GitSettings {
    /// An empty value clears the registered key; a path must name an
    /// existing readable SSH private key.
    ssh_key_path: Option<String>,
    /// GitHub token for PR-mode landing. An empty value clears it; a
    /// masked `••••` echo keeps the stored token (WEB-005).
    github_token: Option<String>,
    /// GitHub API base URL for GitHub Enterprise; empty clears the default.
    github_api_base: Option<String>,
}

#[derive(Deserialize, Default)]
struct NotifySettings {
    /// An empty value clears the field; clearing the topic disables pushes.
    ntfy_topic: Option<String>,
    ntfy_server: Option<String>,
    ntfy_token: Option<String>,
    ntfy_reminder_secs: Option<u64>,
}

#[derive(Deserialize, Default)]
struct OpenCodeSettings {
    server: Option<String>,
    password: Option<String>,
}

#[derive(Deserialize, Default)]
struct SchedulerSettings {
    enabled: Option<bool>,
    interval_secs: Option<u64>,
    max_concurrent: Option<u32>,
    auto_review: Option<bool>,
    auto_merge: Option<bool>,
    require_redteam_for_landing: Option<bool>,
    require_integration_for_landing: Option<bool>,
    max_worktree_bytes: Option<u64>,
    worktree_check_secs: Option<u64>,
    implementer_timeout_secs: Option<u64>,
    /// Timeout for host-side Nix verification builds.
    nix_timeout_secs: Option<u64>,
    /// Review bounces before a task is considered churned; `0` disables
    /// churn escalation.
    churn_threshold: Option<u32>,
    /// Minimum approval confidence that counts as a full pass; `0.0`
    /// disables confidence gating.
    review_confidence_floor: Option<f64>,
}

#[derive(Deserialize, Default)]
struct ModelSettings {
    implementer: Option<String>,
    reviewer: Option<String>,
    architect: Option<String>,
    redteam: Option<String>,
    operator: Option<String>,
}

#[derive(Deserialize, Default)]
struct SandboxSettings {
    shell_timeout_secs: Option<u64>,
    cgroup_enabled: Option<bool>,
    cgroup_memory_max_bytes: Option<u64>,
    cgroup_pids_max: Option<u64>,
    cgroup_cpu_quota_us: Option<u64>,
    cgroup_cpu_period_us: Option<u64>,
    tmpfs_root_mb: Option<u64>,
    tmpfs_tmp_mb: Option<u64>,
    tmpfs_home_mb: Option<u64>,
    tmpfs_dev_mb: Option<u64>,
    tmpfs_shm_mb: Option<u64>,
}

#[derive(Deserialize, Default)]
struct BrokerSettings {
    bind: Option<String>,
    public_url: Option<String>,
    allow_remote: Option<bool>,
    rate_limit_per_minute: Option<u32>,
    provider_rate_limits: Option<HashMap<String, u32>>,
}

async fn put_settings(
    State(state): State<AppState>,
    Json(update): Json<SettingsUpdate>,
) -> Result<Json<Value>, ApiError> {
    let config_path = state.paths.config_file();
    // Broker networking values are snapshotted when the broker starts, so
    // changing them still needs a daemon restart; everything else applies
    // to the running daemon immediately.
    let broker_updated = update.broker.is_some();
    let mut config = KongchiConfig::load_or_default(&config_path)
        .map_err(|error| transport_hardening::internal_error("loading settings", error))?
        .0;
    let previous_operator = config.models.operator.clone();
    if let Some(scheduler) = update.scheduler {
        if let Some(value) = scheduler.enabled {
            config.scheduler.enabled = value;
        }
        if let Some(value) = scheduler.interval_secs {
            config.scheduler.interval_secs = value.max(1);
        }
        if let Some(value) = scheduler.max_concurrent {
            config.scheduler.max_concurrent = value.max(1);
            state
                .max_concurrent
                .store(value.max(1), std::sync::atomic::Ordering::Relaxed);
        }
        if let Some(value) = scheduler.auto_review {
            config.scheduler.auto_review = value;
        }
        if let Some(value) = scheduler.auto_merge {
            config.scheduler.auto_merge = value;
        }
        if let Some(value) = scheduler.require_redteam_for_landing {
            config.scheduler.require_redteam_for_landing = value;
        }
        if let Some(value) = scheduler.require_integration_for_landing {
            config.scheduler.require_integration_for_landing = value;
        }
        if let Some(value) = scheduler.max_worktree_bytes {
            config.scheduler.max_worktree_bytes = value;
        }
        if let Some(value) = scheduler.worktree_check_secs {
            config.scheduler.worktree_check_secs = value.max(1);
        }
        if let Some(value) = scheduler.implementer_timeout_secs {
            // The implementer monitor clamps to 60s at use; keep the stored
            // value sane so the UI never shows an unusable timeout.
            config.scheduler.implementer_timeout_secs = value.max(60);
        }
        if let Some(value) = scheduler.nix_timeout_secs {
            // Cold Nix builds routinely exceed a minute; clamp so a typo
            // cannot make every verification build time out instantly.
            config.scheduler.nix_timeout_secs = value.max(60);
        }
        if let Some(value) = scheduler.churn_threshold {
            // `0` is meaningful: it disables churn escalation entirely.
            config.scheduler.churn_threshold = value;
        }
        if let Some(value) = scheduler.review_confidence_floor {
            // A confidence floor outside 0.0–1.0 is meaningless; `0.0`
            // disables confidence gating.
            config.scheduler.review_confidence_floor = value.clamp(0.0, 1.0);
        }
    }
    if let Some(models) = update.models {
        if let Some(value) = models.implementer.filter(|v| !v.trim().is_empty()) {
            config.models.implementer = value;
        }
        if let Some(value) = models.reviewer.filter(|v| !v.trim().is_empty()) {
            config.models.reviewer = value;
        }
        if let Some(value) = models.architect.filter(|v| !v.trim().is_empty()) {
            config.models.architect = value;
        }
        if let Some(value) = models.redteam.filter(|v| !v.trim().is_empty()) {
            config.models.redteam = value;
        }
        if let Some(value) = models.operator.filter(|v| !v.trim().is_empty()) {
            config.models.operator = value;
        }
    }
    if let Some(agents) = update.agents {
        if let Some(value) = agents.web_search {
            // The toggle shapes the generated host config and persona files;
            // it takes effect the next time the OpenCode host starts.
            config.agents.web_search = value;
        }
    }
    if let Some(sandbox) = update.sandbox {
        if let Some(value) = sandbox.shell_timeout_secs {
            config.sandbox.shell_timeout_secs = value.clamp(1, 900);
        }
        if let Some(value) = sandbox.cgroup_enabled {
            config.sandbox.cgroup_enabled = value;
        }
        if let Some(value) = sandbox.cgroup_memory_max_bytes {
            config.sandbox.cgroup_memory_max_bytes = value;
        }
        if let Some(value) = sandbox.cgroup_pids_max {
            config.sandbox.cgroup_pids_max = value;
        }
        if let Some(value) = sandbox.cgroup_cpu_quota_us {
            config.sandbox.cgroup_cpu_quota_us = value;
        }
        if let Some(value) = sandbox.cgroup_cpu_period_us {
            config.sandbox.cgroup_cpu_period_us = value;
        }
        if let Some(value) = sandbox.tmpfs_root_mb {
            config.sandbox.tmpfs_root_mb = value;
        }
        if let Some(value) = sandbox.tmpfs_tmp_mb {
            config.sandbox.tmpfs_tmp_mb = value;
        }
        if let Some(value) = sandbox.tmpfs_home_mb {
            config.sandbox.tmpfs_home_mb = value;
        }
        if let Some(value) = sandbox.tmpfs_dev_mb {
            config.sandbox.tmpfs_dev_mb = value;
        }
        if let Some(value) = sandbox.tmpfs_shm_mb {
            config.sandbox.tmpfs_shm_mb = value;
        }
    }
    if let Some(build) = update.build {
        if let Some(value) = build.queue_concurrency {
            let value = value.max(1);
            config.build.queue_concurrency = value;
            // Apply immediately: swap in a queue with the new cap. Builds
            // already in flight keep their permits on the old queue (it
            // stays alive through their permits) and finish there.
            state
                .build_queue
                .store(std::sync::Arc::new(crate::build_queue::BuildQueue::new(
                    value,
                )));
        }
    }
    if let Some(broker) = update.broker {
        if let Some(value) = broker.bind.filter(|v| !v.trim().is_empty()) {
            config.broker.bind = value;
        }
        if let Some(value) = broker.public_url.filter(|v| !v.trim().is_empty()) {
            config.broker.public_url = Some(value);
        }
        if let Some(value) = broker.allow_remote {
            config.broker.allow_remote = value;
        }
        if let Some(value) = broker.rate_limit_per_minute {
            config.broker.rate_limit_per_minute = value;
        }
        if let Some(value) = broker.provider_rate_limits {
            config.broker.provider_rate_limits = value;
        }
    }
    if let Some(notify) = update.notify {
        if let Some(topic) = notify.ntfy_topic {
            // WEB-005: a masked `••••` echo keeps the stored topic.
            config.notify.ntfy_topic = merge_secret_field(config.notify.ntfy_topic, Some(topic));
        }
        if let Some(server) = notify.ntfy_server {
            let server = server.trim();
            // v1 B-05: the notify server URL is validated at write time
            // (bounded, https-or-loopback-http, no embedded credentials).
            if !server.is_empty() {
                transport_hardening::validate_notify_url(server).map_err(ApiError::bad_request)?;
            }
            config.notify.ntfy_server = if server.is_empty() {
                None
            } else {
                Some(server.to_owned())
            };
        }
        if let Some(token) = notify.ntfy_token {
            // WEB-005: a masked `••••` echo keeps the stored token.
            config.notify.ntfy_token = merge_secret_field(config.notify.ntfy_token, Some(token));
        }
        if let Some(reminder) = notify.ntfy_reminder_secs {
            config.notify.ntfy_reminder_secs = reminder;
        }
    }
    if let Some(git) = update.git {
        if let Some(path) = git.ssh_key_path {
            let path = path.trim();
            if path.is_empty() {
                // Clearing the field unregisters the key; pushes stay blocked.
                config.git.ssh_key_path = None;
            } else {
                let expanded = match path.strip_prefix('~') {
                    Some(rest) => {
                        let home = std::env::var_os("HOME")
                            .map(PathBuf::from)
                            .ok_or_else(|| ApiError::bad_request("cannot expand ~ without HOME"))?;
                        home.join(rest.trim_start_matches('/'))
                    }
                    None => PathBuf::from(path),
                };
                if !expanded.is_file() {
                    return Err(ApiError::bad_request(format!(
                        "ssh key {path} does not exist"
                    )));
                }
                config.git.ssh_key_path = Some(expanded);
            }
        }
        if let Some(token) = git.github_token {
            // WEB-005: a masked `••••` echo keeps the stored token; empty
            // clears it; anything else replaces it (trimmed).
            config.git.github_token = merge_secret_field(config.git.github_token, Some(token));
        }
        if let Some(api_base) = git.github_api_base {
            let api_base = api_base.trim();
            if api_base.is_empty() {
                config.git.github_api_base = None;
            } else if !(api_base.starts_with("https://") || api_base.starts_with("http://")) {
                return Err(ApiError::bad_request(
                    "github api base must start with https:// (or http:// for a local GHE)",
                ));
            } else {
                config.git.github_api_base = Some(api_base.trim_end_matches('/').to_owned());
            }
        }
    }
    if !config.broker.bind.starts_with("unix:") {
        let address = config
            .broker
            .bind
            .parse::<std::net::SocketAddr>()
            .map_err(|error| ApiError::bad_request(format!("broker bind: {error}")))?;
        if !address.ip().is_loopback() && !config.broker.allow_remote {
            return Err(ApiError::bad_request(
                "non-loopback broker bind requires allow_remote",
            ));
        }
    }
    if managed_host(&state).is_none() {
        if let Some(opencode) = update.opencode {
            if let Some(value) = opencode.server.filter(|v| !v.trim().is_empty()) {
                config.opencode.server = Some(value);
            }
            if let Some(password) = opencode.password {
                // WEB-005: empty clears; a masked `••••` echo keeps the
                // stored password; anything else replaces it (trimmed).
                config.opencode.password =
                    merge_secret_field(config.opencode.password, Some(password));
            }
        }
    }
    config
        .write(&config_path)
        .map_err(|error| transport_hardening::internal_error("writing settings", error))?;
    let operator_changed = config.models.operator != previous_operator;
    state.config.store(std::sync::Arc::new(config));
    if operator_changed {
        // Persisted operator sessions keep the model they were created with,
        // so drop them to start the next chat on the new model.
        state.store.clear_all_operator_sessions()?;
    }
    Ok(Json(json!({
        "saved": true,
        "restart_required": broker_updated,
        "config_path": config_path,
    })))
}

#[derive(Deserialize, Default)]
struct GitKeyInput {
    /// When true, replace an existing key pair instead of reusing it.
    #[serde(default)]
    regenerate: Option<bool>,
}

/// The git push key status as JSON: where the key lives, whether it is
/// registered, and the public half to paste into your git host.
fn git_key_json(key_path: &Path, generated: bool) -> Json<Value> {
    Json(json!({
        "ssh_key_path": key_path,
        "registered": key_path.is_file(),
        "public_key": std::fs::read_to_string(format!("{}.pub", key_path.display()))
            .ok()
            .map(|text| text.trim().to_owned()),
        "generated": generated,
    }))
}

/// Generate (or re-report) the SSH key pair Kongchi uses to push runs to
/// any git host. The pair lives in the Kongchi config directory; the private
/// half never leaves it, and the public half is returned for pasting into
/// the host's SSH keys.
async fn generate_git_key(
    State(state): State<AppState>,
    Json(input): Json<GitKeyInput>,
) -> Result<Json<Value>, ApiError> {
    let ssh_dir = state.paths.config_dir.join("ssh");
    std::fs::create_dir_all(&ssh_dir)
        .map_err(|error| transport_hardening::internal_error("creating ssh dir", error))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&ssh_dir, std::fs::Permissions::from_mode(0o700));
    }
    let key_path = ssh_dir.join("kongchi_git");
    if key_path.is_file() && !input.regenerate.unwrap_or(false) {
        // A key already exists: report it instead of replacing a key that may
        // be the one authorized on GitHub.
        return Ok(git_key_json(&key_path, false));
    }
    if key_path.is_file() {
        // ssh-keygen prompts before overwriting, so remove the old pair first.
        let _ = std::fs::remove_file(&key_path);
        let _ = std::fs::remove_file(format!("{}.pub", key_path.display()));
    }
    let output = std::process::Command::new("ssh-keygen")
        .args([
            "-t",
            "ed25519",
            "-C",
            "kongchi-console",
            "-N",
            "",
            "-f",
            &key_path.to_string_lossy(),
        ])
        .output()
        .map_err(|error| transport_hardening::internal_error("running ssh-keygen", error))?;
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr);
        return Err(ApiError::internal(format!(
            "ssh-keygen failed: {}",
            message.trim()
        )));
    }
    // Remember the key so run pushes pick it up.
    let config_path = state.paths.config_file();
    let mut config = KongchiConfig::load_or_default(&config_path)
        .map_err(|error| transport_hardening::internal_error("loading settings", error))?
        .0;
    config.git.ssh_key_path = Some(key_path.clone());
    config
        .write(&config_path)
        .map_err(|error| transport_hardening::internal_error("writing settings", error))?;
    state.config.store(std::sync::Arc::new(config));
    Ok(git_key_json(&key_path, true))
}

/* ---------------------------------------------------------------- providers */

#[derive(Debug, Deserialize, Default)]
struct OAuthInput {
    token_url: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    refresh_token: Option<String>,
    access_token: Option<String>,
    expires_at: Option<i64>,
    scope: Option<String>,
    auth_style: Option<String>,
    account_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProviderInput {
    upstream: String,
    #[serde(default)]
    auth: Option<String>,
    #[serde(default)]
    credential: Option<String>,
    /// `None` (field absent) keeps the existing list; `Some(None)` clears it.
    #[serde(default, deserialize_with = "deserialize_optional")]
    models: Option<Option<Vec<String>>>,
    #[serde(default)]
    originator: Option<String>,
    #[serde(default)]
    oauth: Option<OAuthInput>,
}

fn deserialize_optional<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Some(Option::<T>::deserialize(deserializer)?))
}

fn broker(state: &AppState) -> Result<&crate::broker::BrokerState, ApiError> {
    state
        .broker
        .as_ref()
        .ok_or_else(|| ApiError::conflict("the credential broker is not running"))
}

fn nonempty(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.trim().is_empty())
}

fn managed_host(
    state: &AppState,
) -> Option<std::sync::Arc<crate::commands::managed_host::ManagedHost>> {
    state.managed_host.read().ok().and_then(|slot| slot.clone())
}

fn opencode_status(state: &AppState) -> Value {
    let host = managed_host(state);
    json!({
        "managed": host.is_some(),
        "external": state.config.load().opencode.external,
        "url": host.as_ref().map(|host| host.url()).or_else(|| state.config.load().opencode.server.clone()),
        "stale": host.as_ref().is_some_and(|host| host.is_stale()),
        "last_error": host.as_ref().and_then(|host| host.last_error()),
    })
}

async fn reload_managed_host(state: &AppState) -> Option<String> {
    let host = managed_host(state)?;
    let global_mutex = state.chat_locks.mutex_for("__global__").await;
    let Ok(_chat_guard) = global_mutex.try_lock() else {
        host.mark_stale();
        return Some(
            "provider or client changes are saved; restart OpenCode after the operator turn finishes"
                .to_owned(),
        );
    };
    if state.store.count_active_agents().unwrap_or(0) > 0 {
        host.mark_stale();
        return Some(
            "provider or client changes are saved; restart OpenCode after active agents finish"
                .to_owned(),
        );
    }
    let Some(broker) = state.broker.as_ref() else {
        return Some("broker is not running".to_owned());
    };
    match host.restart(broker).await {
        Ok(()) => None,
        Err(error) => {
            host.mark_stale();
            Some(format!("OpenCode host restart failed: {error}"))
        }
    }
}

async fn list_providers(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let broker = broker(&state)?;
    Ok(Json(json!({
        "file": broker.providers_file(),
        "encrypted": broker.providers_encrypted(),
        "providers": broker
            .public_providers()
            .map_err(|error| transport_hardening::internal_error("listing providers", error))?,
        "restart_required": false,
    })))
}

fn provider_from_input(
    existing: Option<crate::broker::ProviderConfig>,
    input: ProviderInput,
) -> Result<crate::broker::ProviderConfig, ApiError> {
    validate_provider_url(&input.upstream)?;
    let auth = input
        .auth
        .filter(|value| !value.trim().is_empty())
        .or_else(|| existing.as_ref().map(|provider| provider.auth.clone()))
        .unwrap_or_else(|| "bearer".into());
    if !matches!(
        auth.as_str(),
        "bearer" | "x-api-key" | "oauth" | "openai-oauth"
    ) {
        return Err(ApiError::bad_request("unsupported auth style"));
    }

    let mut provider = existing.unwrap_or_else(|| crate::broker::ProviderConfig {
        upstream: String::new(),
        auth: auth.clone(),
        credential: None,
        oauth: None,
        models: None,
        originator: None,
    });
    provider.upstream = input.upstream;
    provider.auth = auth.clone();
    if let Some(credential) = nonempty(input.credential) {
        provider.credential = Some(credential);
    }
    if let Some(models) = input.models {
        provider.models = models;
    }
    if let Some(originator) = nonempty(input.originator) {
        provider.originator = Some(originator);
    }
    if let Some(input_oauth) = input.oauth {
        let mut oauth = provider.oauth.take().unwrap_or_default();
        if let Some(value) = nonempty(input_oauth.token_url) {
            oauth.token_url = value;
        }
        if let Some(value) = nonempty(input_oauth.client_id) {
            oauth.client_id = value;
        }
        if let Some(value) = nonempty(input_oauth.client_secret) {
            oauth.client_secret = value;
        }
        if let Some(value) = nonempty(input_oauth.refresh_token) {
            oauth.refresh_token = value;
        }
        if let Some(value) = nonempty(input_oauth.access_token) {
            oauth.access_token = Some(value);
        }
        if let Some(value) = input_oauth.expires_at {
            oauth.expires_at = Some(value);
        }
        if let Some(value) = nonempty(input_oauth.scope) {
            oauth.scope = Some(value);
        }
        if let Some(value) = nonempty(input_oauth.auth_style) {
            oauth.auth_style = value;
        }
        if let Some(value) = nonempty(input_oauth.account_id) {
            oauth.account_id = Some(value);
        }
        provider.oauth = Some(oauth);
    }
    Ok(provider)
}

async fn put_provider(
    State(state): State<AppState>,
    AxumPath(name): AxumPath<String>,
    Json(input): Json<ProviderInput>,
) -> Result<Json<Value>, ApiError> {
    if name.trim().is_empty() || name.contains('/') {
        return Err(ApiError::bad_request(
            "provider name must be a simple identifier",
        ));
    }
    let broker = broker(&state)?;
    let provider = provider_from_input(broker.provider(&name), input)?;
    broker
        .upsert_provider(&name, provider)
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    let entry = broker
        .public_providers()
        .map_err(|error| transport_hardening::internal_error("refreshing provider list", error))?
        .into_iter()
        .find(|provider| provider["id"] == name)
        .unwrap_or(Value::Null);
    let host_warning = reload_managed_host(&state).await;
    Ok(Json(json!({
        "provider": entry,
        "restart_required": false,
        "host_warning": host_warning,
        "opencode": opencode_status(&state),
    })))
}

async fn delete_provider(
    State(state): State<AppState>,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let broker = broker(&state)?;
    let removed = broker
        .remove_provider(&name)
        .map_err(|error| transport_hardening::internal_error("removing provider", error))?;
    if !removed {
        return Err(ApiError::not_found(format!("provider {name} not found")));
    }
    let host_warning = reload_managed_host(&state).await;
    Ok(Json(json!({
        "removed": name,
        "restart_required": false,
        "host_warning": host_warning,
        "opencode": opencode_status(&state),
    })))
}

fn validate_provider_url(raw: &str) -> Result<(), ApiError> {
    let url =
        Url::parse(raw).map_err(|error| ApiError::bad_request(format!("upstream: {error}")))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ApiError::bad_request(
            "upstream must not contain credentials",
        ));
    }
    if url.host_str().is_none() {
        return Err(ApiError::bad_request("upstream needs a host"));
    }
    match url.scheme() {
        "https" | "http" => Ok(()),
        other => Err(ApiError::bad_request(format!(
            "unsupported upstream scheme {other}"
        ))),
    }
}

/* -------------------------------------------------------------------- hosts */

#[derive(Deserialize)]
struct AddHostArgs {
    name: String,
    #[serde(default)]
    providers: Option<Vec<String>>,
    #[serde(default)]
    models: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct HostProvidersArgs {
    #[serde(default)]
    providers: Vec<String>,
}

async fn list_hosts_ui(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let broker = broker(&state)?;
    Ok(Json(json!({
        "hosts": broker
            .public_hosts()
            .map_err(|error| transport_hardening::internal_error("listing hosts", error))?,
        "providers": broker
            .public_providers()
            .map_err(|error| transport_hardening::internal_error("listing providers", error))?,
    })))
}

async fn add_host_ui(
    State(state): State<AppState>,
    Json(args): Json<AddHostArgs>,
) -> Result<Json<Value>, ApiError> {
    let broker = broker(&state)?;
    let name = args.name.trim();
    if name.is_empty() {
        return Err(ApiError::bad_request("host name must not be empty"));
    }
    let token = broker
        .create_host(name, args.providers, args.models)
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    Ok(Json(json!({
        "host": { "name": name, "enabled": true },
        "token": token,
        "restart_required": false,
    })))
}

async fn host_action_ui(
    State(state): State<AppState>,
    AxumPath((name, action)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let broker = broker(&state)?;
    let affected = managed_host(&state).is_some_and(|host| host.host_name == name);
    if affected
        && action != "enable"
        && (state.store.count_active_agents().unwrap_or(0) > 0
            || state
                .chat_locks
                .mutex_for("__global__")
                .await
                .try_lock()
                .is_err())
    {
        return Err(ApiError::conflict(
            "the managed client is in use; wait for agents and the operator to finish",
        ));
    }
    let value = match action.as_str() {
        "enable" | "disable" => {
            let enabled = action == "enable";
            broker
                .set_host_enabled(&name, enabled)
                .map_err(|error| ApiError::not_found(error.to_string()))?;
            json!({ "host": name, "enabled": enabled })
        }
        "rotate" => {
            let token = broker
                .rotate_host(&name)
                .map_err(|error| ApiError::not_found(error.to_string()))?;
            json!({ "host": name, "token": token })
        }
        "delete" => {
            broker
                .delete_host(&name)
                .map_err(|error| ApiError::not_found(error.to_string()))?;
            json!({ "host": name, "deleted": true })
        }
        _ => return Err(ApiError::bad_request("unsupported host action")),
    };
    let host_warning = if affected {
        reload_managed_host(&state).await
    } else {
        None
    };
    let mut value = value;
    value["host_warning"] = json!(host_warning);
    value["opencode"] = opencode_status(&state);
    Ok(Json(value))
}

async fn set_host_providers_ui(
    State(state): State<AppState>,
    AxumPath(name): AxumPath<String>,
    Json(args): Json<HostProvidersArgs>,
) -> Result<Json<Value>, ApiError> {
    let broker = broker(&state)?;
    if managed_host(&state).is_some_and(|host| host.host_name == name)
        && (state.store.count_active_agents().unwrap_or(0) > 0
            || state
                .chat_locks
                .mutex_for("__global__")
                .await
                .try_lock()
                .is_err())
    {
        return Err(ApiError::conflict(
            "the managed client is in use; wait for agents and the operator to finish",
        ));
    }
    let mut providers = args.providers;
    providers.sort();
    providers.dedup();
    broker
        .set_host_providers(&name, providers.clone())
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    let host_warning = if managed_host(&state).is_some_and(|host| host.host_name == name) {
        reload_managed_host(&state).await
    } else {
        None
    };
    Ok(Json(json!({
        "host": name,
        "providers": providers,
        "host_warning": host_warning,
        "opencode": opencode_status(&state),
    })))
}

async fn restart_daemon(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    if state.store.count_active_agents()? > 0 {
        return Err(ApiError::conflict(
            "agents are running; restart Kongchi after they finish",
        ));
    }
    let global_mutex = state.chat_locks.mutex_for("__global__").await;
    let _chat_guard = global_mutex.try_lock().map_err(|_| {
        ApiError::conflict("an operator turn is running; restart Kongchi after it finishes")
    })?;
    super::schedule_daemon_restart().map_err(ApiError::internal)?;
    Ok(Json(json!({ "restarting": true })))
}

async fn restart_opencode(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let Some(host) = managed_host(&state) else {
        return Err(ApiError::conflict(
            "this daemon is using an external OpenCode process",
        ));
    };
    let global_mutex = state.chat_locks.mutex_for("__global__").await;
    let _chat_guard = global_mutex.try_lock().map_err(|_| {
        ApiError::conflict("an operator turn is running; restart OpenCode after it finishes")
    })?;
    if state.store.count_active_agents().unwrap_or(0) > 0 {
        return Err(ApiError::conflict(
            "agents are running; restart OpenCode after they finish",
        ));
    }
    let broker = broker(&state)?;
    host.restart(broker)
        .await
        .map_err(|error| ApiError::internal(format!("restarting OpenCode: {error}")))?;
    Ok(Json(json!({
        "restarted": true,
        "opencode": opencode_status(&state),
    })))
}

/* -------------------------------------------------------------------- chat */

#[derive(Deserialize, Default)]
struct ChatRepoQuery {
    #[serde(default)]
    repo: Option<String>,
}

async fn chat_state(
    State(state): State<AppState>,
    Query(query): Query<ChatRepoQuery>,
) -> Result<Json<Value>, ApiError> {
    let Some(raw) = query.repo.as_deref().filter(|repo| !repo.trim().is_empty()) else {
        return Ok(Json(json!({
            "repo": null,
            "session_id": null,
            "messages": [],
            "warning": "select a repository to open its operator",
        })));
    };
    let repo = validate_repo(raw)?;
    let repo_key = repo.to_string_lossy().to_string();
    let provider_warning = operator_provider_warning(&state);
    let Some(session_id) = state.store.get_operator_session(&repo_key)? else {
        return Ok(Json(json!({
            "repo": repo_key,
            "session_id": null,
            "messages": [],
            "warning": provider_warning,
        })));
    };
    let Some((server, password)) = host_settings(&state) else {
        return Ok(Json(json!({
            "repo": repo_key,
            "session_id": session_id,
            "messages": [],
            "warning": "the managed OpenCode host is not ready",
        })));
    };
    let client = opencode_client(&server, password)?;
    if client.session(&session_id).await.is_err() {
        state.store.clear_operator_session(&repo_key)?;
        return Ok(Json(json!({
            "repo": repo_key,
            "session_id": null,
            "messages": [],
            "warning": provider_warning,
        })));
    }
    let raw = client.messages(&session_id).await.ok();
    let warning = provider_warning.or_else(|| raw.as_ref().and_then(session_error));
    let messages = raw.as_ref().map(transcript).unwrap_or_default();
    Ok(Json(json!({
        "repo": repo_key,
        "session_id": session_id,
        "messages": messages,
        "warning": warning,
    })))
}

#[derive(Deserialize)]
struct ChatRequest {
    message: String,
    #[serde(default)]
    repo: Option<String>,
    /// Data URLs such as `data:image/png;base64,...`.
    #[serde(default)]
    images: Vec<String>,
}

async fn reset_chat(
    State(state): State<AppState>,
    Query(query): Query<ChatRepoQuery>,
) -> Result<Json<Value>, ApiError> {
    let raw = query
        .repo
        .as_deref()
        .ok_or_else(|| ApiError::bad_request("repository is required"))?;
    let repo = validate_repo(raw)?;
    let repo_key = repo.to_string_lossy().to_string();
    if let Some(session_id) = state.store.get_operator_session(&repo_key)? {
        if let Some((server, password)) = host_settings(&state) {
            if let Ok(client) = opencode_client(&server, password) {
                let _ = client.delete_session(&session_id).await;
            }
        }
        if let Some(workspaces) = state.mcp_workspaces.as_ref() {
            let _ = workspaces.remove(&session_id).await;
        }
        state.store.clear_operator_session(&repo_key)?;
    }
    Ok(Json(json!({ "repo": repo_key, "cleared": true })))
}

async fn chat(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Json(request): Json<ChatRequest>,
) -> Result<Json<Value>, ApiError> {
    let message = request.message.trim();
    // V2-17: boundary validation (message cap, image count, data-URL shape,
    // per-image size) lives in the transport-hardening module.
    transport_hardening::validate_chat_request(message, &request.images)
        .map_err(ApiError::bad_request)?;
    let raw_repo = request
        .repo
        .as_deref()
        .ok_or_else(|| ApiError::bad_request("select a repository for this operator"))?;
    let repo = validate_repo(raw_repo)?;
    let repo_key = repo.to_string_lossy().to_string();
    user.require_repo(&repo_key)?;
    let attributed = format!("[{}] {}", user.name, message);
    let (session_id, reply, messages) =
        run_operator_turn(&state, &repo, &attributed, &request.images).await?;
    Ok(Json(json!({
        "repo": repo_key,
        "session_id": session_id,
        "reply": reply,
        "messages": messages,
    })))
}

/// Send one operator turn, creating the per-repo session if necessary.
/// Used by both the chat endpoint and the background operator waker.
pub(super) async fn run_operator_turn(
    state: &AppState,
    repo: &Path,
    message: &str,
    images: &[String],
) -> Result<(String, String, Vec<Value>), ApiError> {
    let repo_key = repo.to_string_lossy().to_string();
    let repo_mutex = state.chat_locks.mutex_for(&repo_key).await;
    let _guard = repo_mutex.lock().await;
    run_operator_turn_locked(state, repo, message, images).await
}

/// Body of [`run_operator_turn`] for callers that already hold the chat lock.
/// The nudge path uses this to re-check the run under the lock before
/// prompting, so a nudge decided while another operator turn was still running
/// cannot fire redundantly after that turn already topped the queue up.
pub(super) async fn run_operator_turn_locked(
    state: &AppState,
    repo: &Path,
    message: &str,
    images: &[String],
) -> Result<(String, String, Vec<Value>), ApiError> {
    let repo_key = repo.to_string_lossy().to_string();

    let (server, password) = host_settings(state)
        .ok_or_else(|| ApiError::conflict("the managed OpenCode host is not ready"))?;
    let workspaces = state
        .mcp_workspaces
        .clone()
        .ok_or_else(|| ApiError::conflict("MCP is not available in this daemon"))?;
    let client = opencode_client(&server, password)?;

    if let Some(warning) = operator_provider_warning(state) {
        return Err(ApiError::conflict(warning));
    }

    let operator_dir = operator_workspace(state, repo);
    // Sandbox hardening: resolve the workspace against the data root before
    // creating it, so a pre-created symlink cannot redirect the operator
    // workspace outside the Kongchi data directory (TOCTOU-safe).
    let operator_dir = sandbox_hardening::resolve_and_check(&state.paths.data_dir, &operator_dir)
        .map_err(|error| {
        transport_hardening::internal_error("resolving operator workspace", error)
    })?;
    std::fs::create_dir_all(&operator_dir)
        .map_err(|error| ApiError::internal(format!("creating operator workspace: {error}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&operator_dir, std::fs::Permissions::from_mode(0o700));
        if let Some(parent) = operator_dir.parent() {
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }

    let mut session_id = state.store.get_operator_session(&repo_key)?;
    if let Some(existing) = &session_id {
        if client.session(existing).await.is_err() {
            let _ = state.store.clear_operator_session(&repo_key);
            session_id = None;
        }
    }
    let repo_name = repo
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("repo");
    if session_id.is_none() {
        let body = json!({
            "title": format!("Kongchi operator — {repo_name} — {}", chrono::Utc::now().to_rfc3339()),
            "agent": "kongchi-operator",
            "model": parse_model(&state.config.load().models.operator)?,
            "location": { "directory": operator_dir.to_string_lossy() },
        });
        let created = client
            .create_session(&body)
            .await
            .map_err(|error| ApiError::internal(format!("creating operator session: {error}")))?;
        let Some(id) = created
            .get("data")
            .unwrap_or(&created)
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            return Err(ApiError::internal(
                "OpenCode returned no operator session id",
            ));
        };
        state
            .store
            .set_operator_session(&repo_key, &id)
            .map_err(|error| {
                transport_hardening::internal_error("persisting operator session", error)
            })?;
        session_id = Some(id);
    }
    let session_id = session_id.expect("session id set above");

    // The operator's file tools inspect the repository itself (read-only:
    // writes and shell are rejected for the role), so the workspace is the
    // repo root rather than the session's scratch directory.
    let workspace = Workspace::open(repo)
        .map_err(|error| ApiError::internal(format!("opening operator workspace: {error}")))?;
    if let Some(existing) = workspaces.bind(session_id.clone(), workspace).await {
        return Err(ApiError::conflict(format!(
            "operator session {session_id} is already bound to workspace {}",
            existing.display()
        )));
    }

    let scoped = format!("Repository scope: {repo_key}\n\n{message}");
    if let Err(error) = client
        .prompt_with_images(&session_id, &scoped, images)
        .await
    {
        // A daemon or managed-host restart can leave the browser with a stale
        // session id. Drop the mapping so the next attempt starts cleanly.
        let _ = state.store.clear_operator_session(&repo_key);
        if let Some(workspaces) = state.mcp_workspaces.as_ref() {
            let _ = workspaces.remove(&session_id).await;
        }
        return Err(ApiError::conflict(format!(
            "OpenCode did not accept the message ({error}). The managed process may have restarted; retry or use New chat."
        )));
    }

    // Wait for the operator turn to finish. The agent may create runs/tasks
    // through MCP while it works.
    for _ in 0..90 {
        match client.session(&session_id).await {
            Ok(value) => {
                let idle = value.pointer("/data/time/idle").and_then(Value::as_i64);
                let updated = value
                    .pointer("/data/time/updated")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                if idle.is_some_and(|idle| idle >= updated) {
                    break;
                }
            }
            Err(_) => break,
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }

    let messages = client
        .messages(&session_id)
        .await
        .map_err(|error| ApiError::internal(format!("reading operator reply: {error}")))?;
    if let Some(error) = session_error(&messages) {
        return Err(ApiError::conflict(error));
    }
    let reply = last_assistant_text(&messages).unwrap_or_else(|| "(no reply)".to_owned());
    Ok((session_id, reply, transcript(&messages)))
}

fn operator_provider_warning(state: &AppState) -> Option<String> {
    let live = state.config.load();
    let model = &live.models.operator;
    let provider = model.split_once('/').map(|(provider, _)| provider)?;
    let broker = state.broker.as_ref()?;
    let providers = broker.public_providers().ok()?;
    if providers
        .iter()
        .any(|item| item.get("id").and_then(Value::as_str) == Some(provider))
    {
        return None;
    }
    Some(format!(
        "Operator model {model} needs provider '{provider}'. Add it under Settings → Providers."
    ))
}

fn operator_workspace(state: &AppState, repo: &Path) -> PathBuf {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(repo.to_string_lossy().as_bytes());
    let hash: String = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let hash: String = hash.chars().take(12).collect();
    let name = repo
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("repo");
    state
        .paths
        .data_dir
        .join("operator")
        .join(format!("{name}-{hash}"))
}

fn opencode_client(server: &str, password: Option<String>) -> Result<OpencodeClient, ApiError> {
    let url = Url::parse(server)
        .map_err(|error| ApiError::bad_request(format!("invalid OpenCode server URL: {error}")))?;
    OpencodeClient::new(&Endpoint::new(url, password))
        .map_err(|error| ApiError::internal(format!("building OpenCode client: {error}")))
}

fn session_error(value: &Value) -> Option<String> {
    let messages = value
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| value.as_array())?;
    let latest = messages
        .iter()
        .find(|message| message.get("type").and_then(Value::as_str) == Some("idle"))?;
    if latest.get("outcome").and_then(Value::as_str) != Some("failed") {
        return None;
    }
    latest
        .pointer("/error/message")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn message_images(message: &Value) -> Vec<String> {
    let files = message
        .pointer("/payload/files")
        .or_else(|| message.get("files"))
        .and_then(Value::as_array);
    let Some(files) = files else {
        return Vec::new();
    };
    files
        .iter()
        .filter_map(|file| {
            let data = file.get("data").and_then(Value::as_str)?;
            let mime = file
                .get("mime")
                .and_then(Value::as_str)
                .unwrap_or("image/png");
            if data.len() > 8 * 1024 * 1024 {
                return None;
            }
            Some(format!("data:{mime};base64,{data}"))
        })
        .collect()
}

fn transcript(value: &Value) -> Vec<Value> {
    let Some(messages) = value
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| value.as_array())
    else {
        return Vec::new();
    };
    let mut items = Vec::new();
    for (index, message) in messages.iter().enumerate() {
        let mut role = message
            .get("role")
            .and_then(Value::as_str)
            .or_else(|| message.get("type").and_then(Value::as_str))
            .unwrap_or("event");
        if !matches!(role, "user" | "assistant") {
            continue;
        }
        let text = message
            .get("content")
            .and_then(Value::as_array)
            .map(|parts| {
                parts
                    .iter()
                    .filter(|part| part.get("type").and_then(Value::as_str) == Some("text"))
                    .filter_map(|part| part.get("text").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join("")
            })
            .filter(|text| !text.trim().is_empty())
            .or_else(|| {
                message
                    .get("text")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            });
        if let Some(mut text) = text {
            if role == "user" {
                if let Some(rest) = text.strip_prefix("Repository scope: ") {
                    if let Some((_, message)) = rest.split_once("\n\n") {
                        text = message.to_owned();
                    }
                }
                if text.starts_with("Operator message ") {
                    role = "handoff";
                    if let Some(index) = text.find("\n\nReview operator_inbox for this repository")
                    {
                        text.truncate(index);
                    }
                }
            }
            let created = message
                .pointer("/time/created")
                .and_then(Value::as_i64)
                .or_else(|| message.get("created").and_then(Value::as_i64))
                .unwrap_or(-(index as i64));
            items.push((
                created,
                json!({
                    "role": role,
                    "text": text,
                    "images": message_images(message),
                }),
            ));
        }
    }
    items.sort_by_key(|(created, _)| *created);
    items.into_iter().map(|(_, message)| message).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;

    fn build_request(method: Method, host: &str) -> axum::http::request::Builder {
        axum::http::Request::builder()
            .method(method)
            .header(header::HOST, host)
    }

    #[test]
    fn suggest_dirs_filters_to_matching_subdirectories() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("kongchi-suggest-{nanos}"));
        std::fs::create_dir_all(base.join("projects")).unwrap();
        std::fs::create_dir_all(base.join("playground")).unwrap();
        std::fs::write(base.join("readme.md"), "").unwrap();

        // Empty input lists every subdirectory (files excluded), sorted.
        assert_eq!(
            suggest_dirs(&base, "", 25),
            vec![
                base.join("playground").to_string_lossy().into_owned(),
                base.join("projects").to_string_lossy().into_owned(),
            ],
        );
        // A fragment filters case-insensitively on the directory names.
        assert_eq!(
            suggest_dirs(&base, "PROJ", 25),
            vec![base.join("projects").to_string_lossy().into_owned()],
        );
        // A trailing slash lists the children of the typed directory.
        assert_eq!(
            suggest_dirs(&base, "play/", 25),
            vec![base.join("playground").to_string_lossy().into_owned()],
        );
        // A not-yet-created folder falls back to its nearest existing
        // ancestor, so the dropdown still suggests matches for the fragment.
        assert!(suggest_dirs(&base, "deep/nested/thing", 25).is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn setup_repo_creates_an_initialized_repository() {
        let state = web_test_state();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("kongchi-setup-{nanos}"));
        let target = base.join("new-project");
        let value = setup_repo(
            State(state.clone()),
            Extension(AuthUser::local_admin()),
            Json(SetupRepoArgs {
                path: target.to_string_lossy().into_owned(),
                origin_url: Some("git@github.com:example/new-project.git".into()),
            }),
        )
        .await
        .expect("setup repo")
        .0;
        assert_eq!(
            value["repo"]["path"].as_str(),
            Some(target.to_string_lossy().as_ref())
        );
        // The folder now holds an initialized repository: an initial commit
        // on main (so runs can be created against it) and the origin remote.
        let repo = Repo::discover(&target).unwrap();
        assert_eq!(repo.current_branch().unwrap(), "main");
        assert!(!repo.branches().unwrap().is_empty());
        assert_eq!(
            repo.remote_url("origin").unwrap(),
            "git@github.com:example/new-project.git"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn git_key_endpoint_generates_and_registers() {
        let mut state = web_test_state();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("kongchi-git-key-{nanos}"));
        state.paths.config_dir = dir.clone();

        let value = generate_git_key(State(state.clone()), Json(GitKeyInput::default()))
            .await
            .expect("generate key")
            .0;
        assert_eq!(value["generated"], true);
        assert_eq!(value["registered"], true);
        let public = value["public_key"].as_str().expect("public key");
        assert!(public.starts_with("ssh-ed25519 "), "public key: {public}");

        // The key pair lands in the config dir; the private half stays 0600.
        let key_path = dir.join("ssh").join("kongchi_git");
        assert!(key_path.is_file());
        assert!(std::path::Path::new(&format!("{}.pub", key_path.display())).is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // The setting is remembered in the live config and persisted to
        // kongchi.toml so pushes keep the key after a restart.
        assert_eq!(
            state.config.load().git.ssh_key_path.as_deref(),
            Some(key_path.as_path())
        );
        let text = std::fs::read_to_string(dir.join("kongchi.toml")).unwrap();
        assert!(text.contains("[git]"));

        // Calling again without regenerating reuses the existing key.
        let again = generate_git_key(
            State(state.clone()),
            Json(GitKeyInput {
                regenerate: Some(false),
            }),
        )
        .await
        .expect("reuse key")
        .0;
        assert_eq!(again["generated"], false);
        assert_eq!(again["public_key"], value["public_key"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn console_accepts_non_loopback_hosts() {
        // Any valid authority is acceptable; the Host/Origin match below is
        // what blocks forged cross-origin requests.
        let request = build_request(Method::GET, "192.168.1.10:8787")
            .body(Body::empty())
            .expect("request");
        assert!(check_console_request(&request).is_ok());

        let request = build_request(Method::GET, "console.example.com")
            .body(Body::empty())
            .expect("request");
        assert!(check_console_request(&request).is_ok());

        let request = build_request(Method::GET, "invalid host")
            .body(Body::empty())
            .expect("request");
        assert!(check_console_request(&request).is_err());
    }

    #[test]
    fn console_allows_a_matching_non_loopback_origin() {
        let request = build_request(Method::POST, "192.168.1.10:8787")
            .header(header::ORIGIN, "http://192.168.1.10:8787")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::empty())
            .expect("request");
        assert!(check_console_request(&request).is_ok());
    }

    #[test]
    fn mcp_machine_endpoints_skip_browser_csrf_signals() {
        // The OpenCode host's MCP client authenticates with the bearer token
        // and sends no Origin/Sec-Fetch-Site; DELETE carries no JSON body at
        // all, so neither requirement may block it.
        let request = build_request(Method::POST, "127.0.0.1:8787")
            .uri("/mcp")
            .body(Body::empty())
            .expect("request");
        assert!(check_console_request(&request).is_ok());

        let request = build_request(Method::DELETE, "127.0.0.1:8787")
            .uri("/api/v1/mcp/sessions/ses_1")
            .body(Body::empty())
            .expect("request");
        assert!(check_console_request(&request).is_ok());
    }

    #[test]
    fn console_rejects_cross_origin_requests() {
        let request = build_request(Method::GET, "127.0.0.1:8787")
            .header(header::ORIGIN, "https://evil.example")
            .body(Body::empty())
            .expect("request");
        assert!(check_console_request(&request).is_err());

        let request = build_request(Method::GET, "127.0.0.1:8787")
            .header(header::ORIGIN, "http://127.0.0.1:9999")
            .body(Body::empty())
            .expect("request");
        assert!(check_console_request(&request).is_err());
    }

    #[test]
    fn console_accepts_same_origin_and_requires_json_mutations() {
        let request = build_request(Method::POST, "127.0.0.1:8787")
            .header(header::ORIGIN, "http://127.0.0.1:8787")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::empty())
            .expect("request");
        assert!(check_console_request(&request).is_ok());

        let request = build_request(Method::POST, "127.0.0.1:8787")
            .header(header::ORIGIN, "http://localhost:8787")
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Body::empty())
            .expect("request");
        assert!(check_console_request(&request).is_err());
    }

    #[test]
    fn console_mutations_require_a_positive_csrf_signal() {
        // A mutation with no Origin and no Sec-Fetch-Site is rejected even
        // though it sends JSON (red-team L2).
        let request = build_request(Method::POST, "127.0.0.1:8787")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::empty())
            .expect("request");
        assert!(check_console_request(&request).is_err());

        // Sec-Fetch-Site alone is a sufficient positive signal.
        let request = build_request(Method::PATCH, "127.0.0.1:8787")
            .header(SEC_FETCH_SITE, "same-origin")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::empty())
            .expect("request");
        assert!(check_console_request(&request).is_ok());

        // Safe methods stay lenient: no CSRF signal required for GET.
        let request = build_request(Method::GET, "127.0.0.1:8787")
            .body(Body::empty())
            .expect("request");
        assert!(check_console_request(&request).is_ok());
    }

    #[test]
    fn console_accepts_localhost_and_ipv6_loopback() {
        for host in ["localhost:8787", "[::1]:8787", "127.0.0.1"] {
            let request = build_request(Method::GET, host)
                .body(Body::empty())
                .expect("request");
            assert!(check_console_request(&request).is_ok(), "host {host}");
        }
    }

    #[test]
    fn action_detail_summarizes_operator_tools() {
        assert_eq!(
            action_detail(
                "task_update_state",
                &json!({ "task_id": "tsk_1", "state": "ready" })
            ),
            "tsk_1 → ready"
        );
        assert!(action_detail(
            "agent_message",
            &json!({ "task_id": "tsk_1", "body": "please verify" })
        )
        .contains("please verify"));
        assert_eq!(
            action_detail("task_create", &json!({ "title": "Build the HUD" })),
            "Build the HUD"
        );
        assert_eq!(action_detail("playbook_read", &json!({})), "");
        assert_eq!(
            action_detail(
                "kongchi_task_update_state",
                &json!({ "task_id": "tsk_1", "state": "ready" })
            ),
            "tsk_1 → ready"
        );
    }

    #[test]
    fn transcript_labels_operator_wakeups_as_handoffs() {
        let value = json!({
            "data": [{
                "role": "user",
                "content": [{
                    "type": "text",
                    "text": "Repository scope: /repo\n\nOperator message op_1 from task tsk_1 (run run_1).\n\nKind: handoff\nBody:\nhello\n\nData: null\n\nReview operator_inbox for this repository, acknowledge messages with operator_ack, and create or adjust follow-up tasks as needed. Act on the message; do not just describe it."
                }],
                "time": { "created": 1 }
            }]
        });
        let items = transcript(&value);
        assert_eq!(items[0]["role"], "handoff");
        let text = items[0]["text"].as_str().unwrap();
        assert!(text.contains("hello"));
        assert!(!text.contains("Review operator_inbox"));
        assert!(!text.contains("Repository scope"));
    }

    fn test_task(state: &str, created_at: &str) -> Task {
        Task {
            id: format!("tsk_{state}"),
            run_id: "run_1".into(),
            title: "Task".into(),
            name: None,
            role: "implementer".into(),
            state: state.into(),
            priority: 50,
            budget_usd: 0.25,
            spent_usd: 0.0,
            created_at: created_at.into(),
            updated_at: created_at.into(),
        }
    }

    #[test]
    fn task_summary_counts_states_as_a_digest() {
        let tasks = vec![
            test_task("merged", "2026-01-01T00:00:00Z"),
            test_task("running", "2026-01-02T00:00:00Z"),
            test_task("ready", "2026-01-03T00:00:00Z"),
        ];
        let summary = task_summary(&tasks);
        assert_eq!(summary["tasks"], 3);
        assert_eq!(summary["open"], 2);
        assert_eq!(summary["merged"], 1);
        assert_eq!(summary["cancelled"], 0);
        assert_eq!(summary["by_state"]["ready"], 1);
        assert!(
            summary.get("title").is_none(),
            "digest carries no task bodies"
        );
    }

    #[test]
    fn since_window_must_be_rfc3339() {
        assert!(normalize_since(None).unwrap().is_none());
        assert!(normalize_since(Some("   ")).unwrap().is_none());
        assert!(normalize_since(Some("yesterday")).is_err());
        assert_eq!(
            normalize_since(Some("2026-01-02T03:04:05+02:00"))
                .unwrap()
                .as_deref(),
            Some("2026-01-02T01:04:05.000Z")
        );
    }

    #[test]
    fn masked_secret_masks_to_set_flag_and_tail() {
        // Unset or whitespace-only secrets report set=false with no tail.
        assert_eq!(masked_secret(None), (false, None));
        assert_eq!(masked_secret(Some("")), (false, None));
        assert_eq!(masked_secret(Some("   ")), (false, None));
        // Short secrets are masked entirely: no tail leaks.
        assert_eq!(masked_secret(Some("abc")), (true, Some("••••".to_owned())));
        // Exactly five characters leave a one-character tail.
        assert_eq!(
            masked_secret(Some("abcde")),
            (true, Some("••••bcde".to_owned()))
        );
        // Longer secrets keep only the last four characters.
        assert_eq!(
            masked_secret(Some("sk-live-abcdef1234")),
            (true, Some("••••1234".to_owned()))
        );
        // Surrounding whitespace is trimmed before masking.
        assert_eq!(
            masked_secret(Some("  topic-name-999  ")),
            (true, Some("••••-999".to_owned()))
        );
    }

    #[tokio::test]
    async fn get_settings_masks_secrets_but_leaves_the_write_contract_alone() {
        let dir = std::env::temp_dir().join(format!("kongchi-settings-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = KongchiConfig::default();
        config.notify.ntfy_topic = Some("my-secret-topic-99".to_owned());
        config.notify.ntfy_token = Some("tk_live_abcdef".to_owned());
        config.notify.ntfy_server = Some("https://ntfy.example.com".to_owned());
        config.notify.ntfy_reminder_secs = 1800;
        config.opencode.server = Some("http://127.0.0.1:39999".to_owned());
        config.opencode.password = Some("opencode-password-42".to_owned());
        std::fs::write(dir.join("kongchi.toml"), config.to_toml().unwrap()).unwrap();

        let mut state = web_test_state();
        state.paths.config_dir = dir.clone();
        state.config = std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(config.clone()));

        let response = get_settings(State(state))
            .await
            .expect("get_settings renders");
        let settings = &response.0["settings"];
        let notify = &settings["notify"];
        // ntfy topic and token: set flag + masked tail, no raw values.
        assert_eq!(notify["ntfy_topic_set"], json!(true));
        assert_eq!(notify["ntfy_topic_masked"], json!("••••c-99"));
        assert_eq!(notify["ntfy_token_set"], json!(true));
        assert_eq!(notify["ntfy_token_masked"], json!("••••cdef"));
        // Non-secret fields pass through unchanged.
        assert_eq!(notify["ntfy_server"], json!("https://ntfy.example.com"));
        assert_eq!(notify["ntfy_reminder_secs"], json!(1800));
        // OpenCode password is masked the same way.
        let opencode = &settings["opencode"];
        assert_eq!(opencode["password_set"], json!(true));
        assert_eq!(opencode["password_masked"], json!("••••d-42"));
        // The raw secrets must not appear anywhere in the response body.
        let serialized = serde_json::to_string(&response.0).unwrap();
        for secret in [
            "my-secret-topic-99",
            "tk_live_abcdef",
            "opencode-password-42",
        ] {
            assert!(
                !serialized.contains(secret),
                "raw secret leaked into settings GET: {secret}"
            );
        }

        // Unset secrets render as set=false with a null tail. Use a fresh
        // empty config dir so the defaults come from KongchiConfig::default.
        let bare_dir =
            std::env::temp_dir().join(format!("kongchi-settings-bare-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&bare_dir).unwrap();
        let mut bare = web_test_state();
        bare.paths.config_dir = bare_dir.clone();
        let response = get_settings(State(bare)).await.expect("defaults render");
        let notify = &response.0["settings"]["notify"];
        assert_eq!(notify["ntfy_topic_set"], json!(false));
        assert_eq!(notify["ntfy_topic_masked"], json!(null));
        assert_eq!(notify["ntfy_token_set"], json!(false));
        assert_eq!(notify["ntfy_token_masked"], json!(null));
        assert_eq!(
            response.0["settings"]["opencode"]["password_set"],
            json!(false)
        );
        assert_eq!(
            response.0["settings"]["opencode"]["password_masked"],
            json!(null)
        );

        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&bare_dir).ok();
    }

    #[tokio::test]
    async fn settings_secret_merge_round_trips_masks() {
        let dir =
            std::env::temp_dir().join(format!("kongchi-settings-merge-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = KongchiConfig::default();
        config.notify.ntfy_topic = Some("stored-topic-99".to_owned());
        config.notify.ntfy_token = Some("stored-token-abcdef".to_owned());
        config.opencode.server = Some("http://127.0.0.1:39999".to_owned());
        config.opencode.password = Some("stored-password-42".to_owned());
        std::fs::write(dir.join("kongchi.toml"), config.to_toml().unwrap()).unwrap();

        let state = web_test_state();
        let seeded = AppState {
            paths: Paths {
                config_dir: dir.clone(),
                ..state.paths.clone()
            },
            ..state
        };
        let put = |body: Value| {
            let update: SettingsUpdate = serde_json::from_value(body).unwrap();
            put_settings(State(seeded.clone()), Json(update))
        };

        // 1. A client echoing the masked GET response: the `••••` sentinels
        //    keep the stored secrets instead of clobbering them.
        let _ = put(json!({
            "notify": { "ntfy_topic": "••••y-99", "ntfy_token": "••••cdef" },
            "opencode": { "password": "••••d-42" },
        }))
        .await
        .expect("masked echo merges");
        let saved = KongchiConfig::load_or_default(&dir.join("kongchi.toml"))
            .unwrap()
            .0;
        assert_eq!(saved.notify.ntfy_topic.as_deref(), Some("stored-topic-99"));
        assert_eq!(
            saved.notify.ntfy_token.as_deref(),
            Some("stored-token-abcdef")
        );
        assert_eq!(
            saved.opencode.password.as_deref(),
            Some("stored-password-42")
        );

        // 2. An empty string clears each secret.
        let _ = put(json!({
            "notify": { "ntfy_topic": "", "ntfy_token": "" },
            "opencode": { "password": "" },
        }))
        .await
        .expect("empty clears");
        let saved = KongchiConfig::load_or_default(&dir.join("kongchi.toml"))
            .unwrap()
            .0;
        assert_eq!(saved.notify.ntfy_topic, None);
        assert_eq!(saved.notify.ntfy_token, None);
        assert_eq!(saved.opencode.password, None);

        // 3. A plain value replaces the secret, stored trimmed.
        let _ = put(json!({
            "notify": { "ntfy_topic": "  fresh-topic-7  ", "ntfy_token": "tk_fresh_123456" },
            "opencode": { "password": "  fresh-pass  " },
        }))
        .await
        .expect("plain value replaces");
        let saved = KongchiConfig::load_or_default(&dir.join("kongchi.toml"))
            .unwrap()
            .0;
        assert_eq!(saved.notify.ntfy_topic.as_deref(), Some("fresh-topic-7"));
        assert_eq!(saved.notify.ntfy_token.as_deref(), Some("tk_fresh_123456"));
        assert_eq!(saved.opencode.password.as_deref(), Some("fresh-pass"));

        // 4. Absent secret fields keep what is stored while non-secret
        //    fields still update.
        let _ = put(json!({
            "notify": { "ntfy_reminder_secs": 900 },
            "opencode": { "server": "http://127.0.0.1:39998" },
        }))
        .await
        .expect("absent keeps");
        let saved = KongchiConfig::load_or_default(&dir.join("kongchi.toml"))
            .unwrap()
            .0;
        assert_eq!(saved.notify.ntfy_topic.as_deref(), Some("fresh-topic-7"));
        assert_eq!(saved.notify.ntfy_token.as_deref(), Some("tk_fresh_123456"));
        assert_eq!(saved.opencode.password.as_deref(), Some("fresh-pass"));
        assert_eq!(saved.notify.ntfy_reminder_secs, 900);
        assert_eq!(
            saved.opencode.server.as_deref(),
            Some("http://127.0.0.1:39998")
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn put_settings_accepts_calibration_knobs() {
        // churn_threshold, review_confidence_floor, and nix_timeout_secs are
        // exposed on GET; the PUT write contract must accept them too.
        let dir = std::env::temp_dir().join(format!(
            "kongchi-settings-calibration-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let state = web_test_state();
        let seeded = AppState {
            paths: Paths {
                config_dir: dir.clone(),
                ..state.paths.clone()
            },
            ..state
        };
        let update: SettingsUpdate = serde_json::from_value(json!({
            "scheduler": {
                "nix_timeout_secs": 900,
                "churn_threshold": 4,
                "review_confidence_floor": 0.85
            }
        }))
        .unwrap();
        let _ = put_settings(State(seeded.clone()), Json(update))
            .await
            .expect("calibration knobs apply");
        let saved = KongchiConfig::load_or_default(&dir.join("kongchi.toml"))
            .unwrap()
            .0;
        assert_eq!(saved.scheduler.nix_timeout_secs, 900);
        assert_eq!(saved.scheduler.churn_threshold, 4);
        assert_eq!(saved.scheduler.review_confidence_floor, 0.85);

        // Clamping keeps typos sane: a sub-minute Nix timeout becomes 60s
        // and an out-of-range confidence floor is clamped into 0.0–1.0.
        let update: SettingsUpdate = serde_json::from_value(json!({
            "scheduler": { "nix_timeout_secs": 10, "review_confidence_floor": 1.5 }
        }))
        .unwrap();
        let _ = put_settings(State(seeded), Json(update))
            .await
            .expect("clamped knobs apply");
        let saved = KongchiConfig::load_or_default(&dir.join("kongchi.toml"))
            .unwrap()
            .0;
        assert_eq!(saved.scheduler.nix_timeout_secs, 60);
        assert_eq!(saved.scheduler.review_confidence_floor, 1.0);
        // churn_threshold survives the partial update (absent fields keep).
        assert_eq!(saved.scheduler.churn_threshold, 4);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn save_repo_response_echoes_repo_and_config_path() {
        // The response names the repo the settings were applied to (not just
        // the internal config-file path), so clients can confirm the target.
        let repo_dir = test_web_git_repo("settings-response");
        let input = RepoSettingsInput {
            path: repo_dir.to_string_lossy().into_owned(),
            base_branch: "main".into(),
            landing_mode: Some("pr".into()),
            paths: vec![],
            deny_paths: vec![],
            agent_timeout_enabled: Some(true),
            agent_timeout_minutes: Some(30),
            implementer_retry_enabled: Some(true),
            implementer_retry_budget: Some(2),
        };
        let response = save_repo(State(web_test_state()), Json(input))
            .await
            .expect("save_repo renders");
        assert_eq!(response.0["saved"], json!(true));
        assert_eq!(response.0["repo"], json!(repo_dir.to_string_lossy()));
        assert_eq!(
            response.0["path"],
            json!(repo_dir.join(".kongchi").join("repo.toml"))
        );
        std::fs::remove_dir_all(&repo_dir).ok();
    }

    fn web_test_state() -> AppState {
        AppState {
            config: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(KongchiConfig::default())),
            paths: Paths {
                config_dir: "/tmp/config".into(),
                data_dir: "/tmp/data".into(),
                cache_dir: "/tmp/cache".into(),
                runtime_dir: "/tmp/run".into(),
            },
            store: std::sync::Arc::new(Store::open_in_memory().unwrap()),
            bind: "127.0.0.1:0".into(),
            mcp_workspaces: None,
            mcp_token: None,
            auth: std::sync::Arc::new(super::super::auth::AuthState::disabled()),
            verifying: std::sync::Arc::new(std::sync::Mutex::new(HashSet::new())),
            injected_notes: std::sync::Arc::new(std::sync::Mutex::new(HashMap::new())),
            nudged_runs: std::sync::Arc::new(std::sync::Mutex::new(HashMap::new())),
            build_queue: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
                crate::build_queue::BuildQueue::new(1),
            )),
            chat_locks: std::sync::Arc::new(super::transport_hardening::RepoChatLocks::new()),
            broker: None,
            managed_host: std::sync::Arc::new(std::sync::RwLock::new(None)),
            max_concurrent: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(
                KongchiConfig::default().scheduler.max_concurrent,
            )),
            scheduler_paused: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    fn test_web_git_repo(prefix: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("kongchi-web-{prefix}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let status = std::process::Command::new("git")
            .args(["init", "-q", "-b", "main"])
            .current_dir(&dir)
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::write(dir.join("README.md"), "base").unwrap();
        let repo = Repo::discover(&dir).unwrap();
        repo.commit_all(&dir, "base", "").unwrap();
        dir.canonicalize().unwrap()
    }

    #[tokio::test]
    async fn repo_scoped_handlers_enforce_user_repo_access() {
        let state = web_test_state();
        let repo_dir = test_web_git_repo("authz");
        let repo = repo_dir.to_string_lossy().to_string();

        // add_repo: a user scoped elsewhere cannot register a valid repo path.
        let error = add_repo(
            State(state.clone()),
            Extension(AuthUser::for_tests("u1", "scoped", &["/elsewhere"])),
            Json(AddRepoArgs { path: repo.clone() }),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, "repo_forbidden");

        // add_repo: a user scoped to the repo registers it.
        let response = add_repo(
            State(state.clone()),
            Extension(AuthUser::for_tests("u2", "owner", &[repo.as_str()])),
            Json(AddRepoArgs { path: repo.clone() }),
        )
        .await
        .expect("in-scope add_repo");
        assert!(response.0["repo"]["path"].is_string());

        // decide: the proposal's repo comes from the body, so scope is checked
        // against the proposal record, not a query parameter.
        let proposal = state
            .store
            .create_repo_playbook_proposal(&repo, "guidance", 0, Some("operator"))
            .unwrap();
        let error = decide_playbook_proposal(
            State(state.clone()),
            Extension(AuthUser::for_tests("u3", "scoped", &["/elsewhere"])),
            Json(PlaybookDecision {
                id: proposal.id.clone(),
                approve: true,
                note: None,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, "repo_forbidden");
        let decided = decide_playbook_proposal(
            State(state.clone()),
            Extension(AuthUser::for_tests("u4", "owner", &[repo.as_str()])),
            Json(PlaybookDecision {
                id: proposal.id,
                approve: true,
                note: None,
            }),
        )
        .await
        .expect("in-scope decide");
        assert_eq!(decided.0["proposal"]["status"], "approved");

        // revert: scope is checked against the body-supplied repo path.
        let error = revert_playbook(
            State(state.clone()),
            Extension(AuthUser::for_tests("u5", "scoped", &["/elsewhere"])),
            Json(PlaybookRevert {
                repo: repo.clone(),
                revision: 1,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, "repo_forbidden");

        std::fs::remove_dir_all(&repo_dir).ok();
    }

    #[tokio::test]
    async fn inbox_lists_operator_notes_only_until_they_are_read() {
        let state = web_test_state();
        state.store.add_repo("/repo", "repo").unwrap();
        let message = state
            .store
            .create_user_message(kongchi_store::NewUserMessage {
                repo: "/repo".into(),
                run_id: None,
                task_id: None,
                title: "Heads up".into(),
                body: "**bold** guidance".into(),
                questions: vec![],
            })
            .unwrap();

        let list = |state: AppState| async move {
            inbox(
                State(state),
                Extension(AuthUser::local_admin()),
                Query(TaskQuery {
                    repo: Some("/repo".into()),
                    state: None,
                    limit: None,
                }),
            )
            .await
            .expect("inbox")
            .0
        };

        let before = list(state.clone()).await;
        assert_eq!(before["user_messages"].as_array().unwrap().len(), 1);
        assert!(before["read_user_messages"].as_array().unwrap().is_empty());
        assert_eq!(before["count"], 1);

        let _ = read_user_message(
            State(state.clone()),
            Extension(AuthUser::local_admin()),
            AxumPath(message.id.clone()),
        )
        .await
        .expect("mark read");

        let after = list(state.clone()).await;
        assert!(after["user_messages"].as_array().unwrap().is_empty());
        assert_eq!(after["read_user_messages"].as_array().unwrap().len(), 1);
        assert_eq!(after["read_user_messages"][0]["id"], message.id);
        assert_eq!(after["count"], 0);
    }

    #[tokio::test]
    async fn inbox_includes_pending_dep_approvals_with_parsed_diff() {
        // Dependency approvals are an inbox source like devshells and
        // playbook proposals: pending revisions surface with their diff
        // parsed into structured data, and a decided revision drops out.
        let state = web_test_state();
        state.store.add_repo("/repo", "repo").unwrap();
        state
            .store
            .ensure_repo_dep_approval(
                "/repo",
                "dep_hash_1",
                "base_sha_1",
                r#"{"manifests":[{"manifest":"crates/demo/Cargo.toml","added":[{"name":"demo-dep","version":null}],"changed":[],"removed":[]}]}"#,
            )
            .unwrap();

        let list = |state: AppState| async move {
            inbox(
                State(state),
                Extension(AuthUser::local_admin()),
                Query(TaskQuery {
                    repo: Some("/repo".into()),
                    state: None,
                    limit: None,
                }),
            )
            .await
            .expect("inbox")
            .0
        };

        let before = list(state.clone()).await;
        let approvals = before["dep_approvals"].as_array().unwrap();
        assert_eq!(approvals.len(), 1);
        assert_eq!(approvals[0]["source_hash"], "dep_hash_1");
        assert_eq!(approvals[0]["status"], "pending");
        // The stored diff string is parsed for the console, not shipped raw.
        assert_eq!(
            approvals[0]["diff"]["manifests"][0]["manifest"],
            "crates/demo/Cargo.toml"
        );
        assert_eq!(
            approvals[0]["diff"]["manifests"][0]["added"][0]["name"],
            "demo-dep"
        );
        assert_eq!(before["count"], 1);

        state
            .store
            .decide_repo_dep_approval("/repo", "dep_hash_1", true, "human")
            .unwrap();
        let after = list(state.clone()).await;
        assert!(after["dep_approvals"].as_array().unwrap().is_empty());
        assert_eq!(after["count"], 0);
    }

    #[tokio::test]
    async fn overview_badge_counts_pending_dep_approvals() {
        // The inbox badge must include dependency approvals so a pending
        // revision is visible before the operator opens the inbox.
        let state = web_test_state();
        state.store.add_repo("/repo", "repo").unwrap();
        state
            .store
            .ensure_repo_dep_approval("/repo", "dep_hash_1", "base_sha_1", "{}")
            .unwrap();
        let value = overview(
            State(state),
            Extension(AuthUser::local_admin()),
            Query(RepoQuery { repo: None }),
        )
        .await
        .expect("overview")
        .0;
        assert_eq!(value["counts"]["inbox"], 1);
    }

    #[tokio::test]
    async fn answering_a_user_message_records_answers_and_wakes_the_operator() {
        let state = web_test_state();
        state.store.add_repo("/repo", "repo").unwrap();
        let message = state
            .store
            .create_user_message(kongchi_store::NewUserMessage {
                repo: "/repo".into(),
                run_id: None,
                task_id: None,
                title: "Pick a database".into(),
                body: "Which database should we use?".into(),
                questions: vec![
                    kongchi_store::MessageQuestion {
                        id: "q1".into(),
                        question: "Which database?".into(),
                        options: vec!["postgres".into(), "sqlite".into()],
                    },
                    kongchi_store::MessageQuestion {
                        id: "q2".into(),
                        question: "Anything else?".into(),
                        options: vec![],
                    },
                ],
            })
            .unwrap();

        let mut answers = std::collections::HashMap::new();
        answers.insert("q1".to_owned(), "sqlite".to_owned());
        answers.insert("q2".to_owned(), "small team".to_owned());
        let Json(body) = answer_user_message(
            State(state.clone()),
            Extension(AuthUser::local_admin()),
            AxumPath(message.id.clone()),
            Json(AnswerUserMessageRequest { answers }),
        )
        .await
        .expect("answer");

        assert_eq!(body["message"]["id"], message.id);
        let stored = state
            .store
            .get_user_message(&message.id)
            .unwrap()
            .expect("message");
        assert!(stored.read_at.is_some());
        let stored_answers = stored.answers.expect("answers recorded");
        assert_eq!(stored_answers["q1"], serde_json::json!("sqlite"));
        assert_eq!(stored_answers["q2"], serde_json::json!("small team"));
        assert_eq!(stored.questions.len(), 2);

        // The answer wakes the operator with a user_answer message that keeps
        // the question/answer pairs in its body.
        let wakes = state
            .store
            .list_operator_messages("/repo", true, 10)
            .unwrap();
        assert_eq!(wakes.len(), 1);
        assert_eq!(wakes[0].kind, "user_answer");
        assert_eq!(wakes[0].repo, "/repo");
        assert!(wakes[0].body.contains("Which database? -> sqlite"));
        assert!(wakes[0].body.contains("Anything else? -> small team"));
    }

    #[tokio::test]
    async fn answering_a_user_message_validates_input() {
        let state = web_test_state();
        state.store.add_repo("/repo", "repo").unwrap();
        let message = state
            .store
            .create_user_message(kongchi_store::NewUserMessage {
                repo: "/repo".into(),
                run_id: None,
                task_id: None,
                title: "FYI".into(),
                body: "Heads up.".into(),
                questions: vec![],
            })
            .unwrap();

        // No answers at all.
        let error = answer_user_message(
            State(state.clone()),
            Extension(AuthUser::local_admin()),
            AxumPath(message.id.clone()),
            Json(AnswerUserMessageRequest {
                answers: std::collections::HashMap::new(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, "invalid_request");

        // A blank answer.
        let mut blank = std::collections::HashMap::new();
        blank.insert("q1".to_owned(), "   ".to_owned());
        let error = answer_user_message(
            State(state.clone()),
            Extension(AuthUser::local_admin()),
            AxumPath(message.id.clone()),
            Json(AnswerUserMessageRequest { answers: blank }),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, "invalid_request");

        // A message in a repo the user cannot reach.
        let mut answer = std::collections::HashMap::new();
        answer.insert("q1".to_owned(), "yes".to_owned());
        let error = answer_user_message(
            State(state),
            Extension(AuthUser::for_tests("u9", "scoped", &["/elsewhere"])),
            AxumPath(message.id),
            Json(AnswerUserMessageRequest { answers: answer }),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, "not_found");
    }

    #[tokio::test]
    async fn note_and_playbook_handlers_normalize_repo_paths() {
        let state = web_test_state();
        let repo_dir = test_web_git_repo("normalize");
        let canonical = repo_dir.to_string_lossy().to_string();

        // Trailing slashes and dot segments normalize to the canonical path.
        let listed = list_notes(
            State(state.clone()),
            Query(NotesQuery {
                repo: format!("{canonical}/"),
                prefix: None,
            }),
        )
        .await
        .expect("list_notes normalizes");
        assert_eq!(listed.0["repo"], canonical.as_str());

        let playbook = get_playbook(
            State(state.clone()),
            Query(NotesQuery {
                repo: format!("{canonical}/./"),
                prefix: None,
            }),
        )
        .await
        .expect("get_playbook normalizes");
        assert_eq!(playbook.0["repo"], canonical.as_str());

        let cleanup = cleanup_orphan_branches(
            State(state),
            Query(RepoQuery {
                repo: Some(format!("{canonical}/")),
            }),
        )
        .await
        .expect("cleanup normalizes");
        assert!(cleanup.0.branches_deleted <= 1);

        std::fs::remove_dir_all(&repo_dir).ok();
    }

    #[tokio::test]
    async fn guard_console_adds_referrer_and_permissions_policies() {
        use tower::ServiceExt;

        let app = Router::new()
            .route("/api/v1/thing", get(|| async { StatusCode::OK }))
            .layer(axum::middleware::from_fn(guard_console));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/thing")
                    .header(header::HOST, "console.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.headers().get(header::REFERRER_POLICY).unwrap(),
            "same-origin"
        );
        assert!(response.headers().contains_key(PERMISSIONS_POLICY));
        assert_eq!(
            response.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
    }

    #[test]
    fn needs_rework_counts_as_needing_a_human() {
        // A rework-parked task belongs in the inbox; in-flight states do not.
        assert!(needs_human("needs_rework"));
        assert!(needs_human("awaiting_human_merge"));
        assert!(!needs_human("running"));
    }

    #[test]
    fn landed_and_removed_runs_keep_their_agents_out_of_the_live_view() {
        // Landed (done), cancelled, and removed (deleting) runs keep their
        // session rows for history, but their agents must not show up in the
        // live graph after the run is no longer running.
        let run = |state: &str| kongchi_store::Run {
            id: format!("run_{state}"),
            name: None,
            goal: "goal".into(),
            repo: "/repo".into(),
            base_branch: "main".into(),
            base_sha: None,
            state: state.into(),
            mode: "standard".into(),
            plan_approved_at: None,
            ends_at: None,
            landing_mode: None,
            budget_usd: 0.0,
            spent_usd: 0.0,
            created_at: "2026-12-15T00:00:00Z".into(),
            updated_at: "2026-12-15T00:00:00Z".into(),
        };
        assert!(run_has_live_agents(&run("running")));
        assert!(run_has_live_agents(&run("created")));
        assert!(!run_has_live_agents(&run("done")));
        assert!(!run_has_live_agents(&run("cancelled")));
        assert!(!run_has_live_agents(&run("deleting")));
    }

    #[tokio::test]
    async fn task_items_reports_a_queued_verification_position() {
        // A submitted task with no verify evidence yet is "pending". The
        // console must be able to tell a task waiting for a build slot from
        // one whose checks are already running, so the queue position is part
        // of the task item payload.
        let state = web_test_state();
        let run = state
            .store
            .create_run(kongchi_store::NewRun::new("verify", "/repo"))
            .unwrap();
        let task = state
            .store
            .create_task(kongchi_store::NewTask {
                run_id: run.id.clone(),
                title: "queued verification".into(),
                name: None,
                role: "implementer".into(),
                priority: 10,
                budget_usd: 0.1,
            })
            .unwrap();
        state
            .store
            .update_task_state(&task.id, "submitted")
            .unwrap();

        // Hold the only build slot, then queue this task behind it.
        let held = state
            .build_queue
            .load()
            .acquire("/repo", "task-holding-slot")
            .await;
        let queue = state.build_queue.load();
        let task_id = task.id.clone();
        let waiter = tokio::spawn(async move { queue.acquire("/repo", &task_id).await });
        for _ in 0..10_000 {
            if state.build_queue.load().queue_position(&task.id) == Some(1) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(state.build_queue.load().queue_position(&task.id), Some(1));

        let items = task_items(&state, None, None, 10).unwrap();
        assert_eq!(items[0]["build_queue_position"].as_u64(), Some(1));

        drop(held);
        drop(waiter.await.expect("queued verification gets the slot"));
    }

    #[tokio::test]
    async fn overview_inbox_count_follows_the_selected_repo() {
        // The badge counts the selected repo only: with two repos holding one
        // unread message each, the global view shows both and the scoped view
        // shows one.
        let state = web_test_state();
        state.store.add_repo("/alpha", "alpha").unwrap();
        state.store.add_repo("/beta", "beta").unwrap();
        for repo in ["/alpha", "/beta"] {
            state
                .store
                .create_user_message(kongchi_store::NewUserMessage {
                    repo: repo.into(),
                    run_id: None,
                    task_id: None,
                    title: format!("{repo} heads up"),
                    body: "note".into(),
                    questions: vec![],
                })
                .unwrap();
        }

        let overview = |repo: Option<String>| {
            let state = state.clone();
            async move {
                overview(
                    State(state),
                    Extension(AuthUser::local_admin()),
                    Query(RepoQuery { repo }),
                )
                .await
                .expect("overview")
                .0
            }
        };

        let all = overview(None).await;
        assert_eq!(all["counts"]["inbox"], 2);
        let alpha = overview(Some("/alpha".to_owned())).await;
        assert_eq!(alpha["counts"]["inbox"], 1);
    }

    #[tokio::test]
    async fn inbox_skips_items_from_removed_repos() {
        // Removing a repo keeps its runs and tasks but must stop them from
        // asking for inbox attention afterwards.
        let state = web_test_state();
        state.store.add_repo("/doomed", "doomed").unwrap();
        state
            .store
            .create_user_message(kongchi_store::NewUserMessage {
                repo: "/doomed".into(),
                run_id: None,
                task_id: None,
                title: "stale approval".into(),
                body: "old decision request".into(),
                questions: vec![],
            })
            .unwrap();
        let run = state
            .store
            .create_run(kongchi_store::NewRun::new("stale", "/doomed"))
            .unwrap();
        let task = state
            .store
            .create_task(kongchi_store::NewTask {
                run_id: run.id.clone(),
                title: "awaiting review".into(),
                name: None,
                role: "implementer".into(),
                priority: 10,
                budget_usd: 0.1,
            })
            .unwrap();
        state
            .store
            .update_task_state(&task.id, "submitted")
            .unwrap();

        let inbox = || {
            let state = state.clone();
            async move {
                inbox(
                    State(state),
                    Extension(AuthUser::local_admin()),
                    Query(TaskQuery {
                        repo: None,
                        state: None,
                        limit: None,
                    }),
                )
                .await
                .expect("inbox")
                .0
            }
        };

        let before = inbox().await;
        assert_eq!(before["count"], 2);

        state.store.remove_repo("/doomed").unwrap();

        let after = inbox().await;
        assert_eq!(after["count"], 0);
        assert!(after["user_messages"].as_array().unwrap().is_empty());
        assert!(after["tasks"].as_array().unwrap().is_empty());
    }
}
