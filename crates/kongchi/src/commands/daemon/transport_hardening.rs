//! Transport hardening helpers for the daemon HTTP surface (v2 audit lane:
//! `docs/security/audit-2026-12-15-v2/daemon-surface/findings.md`).
//!
//! Self-contained module: no changes to shared files are required to compile.
//! Wiring into `daemon.rs` / `web.rs` is left to the integrator and is listed
//! in `docs/security/remediation-2026-12-15-v2/transport/fixes.md` §Wiring.
//!
//! Finding coverage:
//! - V2-01 (DS-01): bind exposure + optional TLS — [`parse_bind`],
//!   [`check_bind_policy`], [`TlsOptions`], [`build_rustls_config`].
//! - V2-15 (DS-02): HTTP timeouts / connection limits — [`TransportLimits`],
//!   [`hardening_middleware`], [`console_router`].
//! - V2-16 (DS-03): per-repo chat locking — [`RepoChatLocks`].
//! - V2-17 (DS-04): chat request caps — [`validate_chat_request`].
//! - V2-18 (DS-05 + PWA-5): CSP + COOP/CORP/HSTS — [`StylePolicy`],
//!   [`content_security_policy`], [`hardening_headers`], [`cors_allow_origin`].
//! - V2-48 (DS-06): minimal public health payload — [`health_payload`].
//! - V2-49 (DS-07): no WS/SSE surface; polling stays bounded — doc note only.
//! - v1 residuals (not covered by the 64 consolidated ids):
//!   A2 raw internal errors — [`internal_error`]; A6 `X-Forwarded-Proto`
//!   trust — [`session_cookie_secure`]; C-01/B-02 push endpoint validation —
//!   [`validate_push_endpoint`], [`parse_push_scope`]; C-02 push timeouts —
//!   [`push_http_client`]; B-04 repo settings validation —
//!   [`validate_repo_settings`]; B-05 notify URL validation —
//!   [`validate_notify_url`].

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use axum::extract::connect_info::ConnectInfo;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::{self, HeaderName};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::{json, Value};
use url::Url;

use super::ApiError;

/* ------------------------------------------------------------------ */
/* V2-01 — bind address exposure + TLS policy                          */
/* ------------------------------------------------------------------ */

/// TLS material for the console listener (V2-01). The integrator maps the
/// (new) `server.tls_cert_file` / `server.tls_key_file` config fields onto
/// this struct; the module itself does not read config.
#[derive(Debug, Clone, Default)]
pub struct TlsOptions {
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    /// Opt out of the "non-loopback binds must use TLS" rule when a
    /// TLS-terminating proxy sits in front of the daemon, or when the console
    /// is deliberately served over plain HTTP on a trusted network. When
    /// `true` and no cert/key are configured, a plaintext non-loopback bind is
    /// accepted; cookies then follow the transport that was actually used, so
    /// they are only marked `Secure` behind TLS or a `https` proxy.
    pub allow_plain_http: bool,
}

/// A parsed `host:port` bind string. An empty host means "all interfaces"
/// (the usual `:8787` form) and is treated as non-loopback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindAddress {
    pub host: String,
    pub port: u16,
}

/// Outcome of [`check_bind_policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindDecision {
    /// Loopback bind; plaintext HTTP is acceptable.
    Loopback,
    /// Non-loopback bind with TLS configured on the listener.
    RemoteTls,
    /// Non-loopback bind, plaintext explicitly allowed via
    /// [`TlsOptions::allow_plain_http`] (TLS-terminating proxy assumed).
    RemotePlainHttp,
}

/// Default port used when a bind string omits `:port` (mirrors
/// `default_daemon_url` in `daemon.rs`).
const DEFAULT_BIND_PORT: u16 = 8787;

/// Parse a bind address like `127.0.0.1:8787`, `0.0.0.0:8080`, `[::]:80`,
/// `:9000` (all interfaces), or a bare host with the default port.
pub fn parse_bind(bind: &str) -> Result<BindAddress, String> {
    let bind = bind.trim();
    if bind.is_empty() {
        return Err("bind address must not be empty".to_string());
    }
    let (host, port_text) = match bind.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (bind, None),
    };
    // IPv6 literals arrive bracketed (`[::1]:8787`); strip the brackets.
    // An empty host (the `:9000` form) means "all interfaces" and is kept
    // as-is; `is_loopback_host("")` is false, so it requires TLS policy.
    let host = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = match port_text {
        Some(text) => text
            .parse::<u16>()
            .map_err(|_| format!("bind port {text:?} is not a valid port number"))?,
        None => DEFAULT_BIND_PORT,
    };
    Ok(BindAddress { host, port })
}

/// True for `127.0.0.0/8`, `::1`, and `*.localhost` host strings.
pub fn is_loopback_host(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    if let Ok(ip) = host.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    host == "localhost" || host.ends_with(".localhost")
}

/// Validate a bind address against the TLS policy (V2-01).
///
/// - Loopback hosts pass with or without TLS.
/// - Non-loopback hosts require either a cert+key pair or the explicit
///   [`TlsOptions::allow_plain_http`] opt-out; otherwise the daemon would
///   serve credentials and session cookies in plaintext on the LAN.
pub fn check_bind_policy(bind: &str, tls: &TlsOptions) -> Result<BindDecision, String> {
    let parsed = parse_bind(bind)?;
    let has_cert = tls.cert_file.is_some();
    let has_key = tls.key_file.is_some();
    if has_cert != has_key {
        return Err(
            "tls_cert_file and tls_key_file must be set together for the console listener"
                .to_string(),
        );
    }
    if is_loopback_host(&parsed.host) {
        return Ok(BindDecision::Loopback);
    }
    if has_cert && has_key {
        return Ok(BindDecision::RemoteTls);
    }
    if tls.allow_plain_http {
        return Ok(BindDecision::RemotePlainHttp);
    }
    Err(format!(
        "non-loopback bind {bind} requires TLS: set server.tls_cert_file + \
         server.tls_key_file, run behind a TLS-terminating proxy with \
         allow_plain_http = true, or bind to a loopback address"
    ))
}

/// Build a rustls server configuration for the console listener from PEM
/// cert/key files, mirroring the broker's `build_tls` path (V2-01). The
/// integrator serves with `axum_server::bind_rustls(addr, config)` when this
/// returns `Ok`.
pub fn build_rustls_config(
    tls: &TlsOptions,
) -> anyhow::Result<axum_server::tls_rustls::RustlsConfig> {
    use std::fs::File;
    use std::io::BufReader;

    let cert_file = tls
        .cert_file
        .as_deref()
        .context("TLS cert file is required")?;
    let key_file = tls
        .key_file
        .as_deref()
        .context("TLS key file is required")?;

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let certs = rustls_pemfile::certs(&mut BufReader::new(
        File::open(cert_file).with_context(|| format!("opening {}", cert_file.display()))?,
    ))
    .collect::<Result<Vec<_>, _>>()
    .with_context(|| format!("reading certificates from {}", cert_file.display()))?;
    if certs.is_empty() {
        anyhow::bail!("{} contains no certificates", cert_file.display());
    }
    let key = rustls_pemfile::private_key(&mut BufReader::new(
        File::open(key_file).with_context(|| format!("reading key from {}", key_file.display()))?,
    ))
    .with_context(|| format!("reading private key from {}", key_file.display()))?
    .context("TLS private key file is empty")?;

    let server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("building console TLS config")?;
    Ok(axum_server::tls_rustls::RustlsConfig::from_config(
        Arc::new(server_config),
    ))
}

/* ------------------------------------------------------------------ */
/* v1 A6 — session cookie `Secure` flag decision                       */
/* ------------------------------------------------------------------ */

const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");

/// True when a client-sent `X-Forwarded-Proto` header's first value claims
/// `https`. Kept local so `auth.rs` does not have to expose its private
/// helper; the wiring notes recommend `auth.rs` delegate to this one.
pub fn forwarded_proto_is_https(headers: &HeaderMap) -> bool {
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

/// Decide the session-cookie `Secure` flag (v1 A6).
///
/// The flag follows the transport the browser actually used: the listener's
/// own TLS, or a proxy reporting `https`. A non-loopback plaintext bind is an
/// explicit [`TlsOptions::allow_plain_http`] choice, and marking those cookies
/// `Secure` would make browsers drop them, so the login would silently fail.
/// Deployments that want `Secure` without terminating TLS in the daemon put a
/// TLS proxy in front and forward `X-Forwarded-Proto: https`.
pub fn session_cookie_secure(tls_enabled: bool, headers: &HeaderMap) -> bool {
    tls_enabled || forwarded_proto_is_https(headers)
}

/* ------------------------------------------------------------------ */
/* V2-15 — HTTP timeouts + per-peer connection limits                  */
/* ------------------------------------------------------------------ */

/// Tunable transport limits (V2-15). Clone shares the in-flight registry, so
/// build one instance and pass it to [`console_router`].
#[derive(Clone)]
pub struct TransportLimits {
    /// Upper bound on handler processing time per request. Operator chat
    /// turns can legitimately run for minutes; the default leaves headroom.
    pub request_timeout: Duration,
    /// Idle keep-alive expectation: wired on the TLS branch as the HTTP/1
    /// `header_read_timeout` (how long an idle connection may wait for the
    /// next request before the server closes it); request-level bounds are
    /// enforced by [`hardening_middleware`]. The plaintext branch keeps
    /// hyper-util's defaults (see the `daemon.rs` serve wiring note).
    pub keep_alive_idle: Duration,
    /// Max concurrent in-flight requests per peer address.
    pub max_inflight_per_peer: usize,
    /// Request body ceiling; mirrors the `DefaultBodyLimit` already applied
    /// in `daemon.rs` (kept here so all DoS bounds live in one place).
    pub max_body_bytes: usize,
    inflight: Arc<Mutex<HashMap<String, usize>>>,
}

impl Default for TransportLimits {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(300),
            keep_alive_idle: Duration::from_secs(75),
            max_inflight_per_peer: 64,
            max_body_bytes: 16 * 1024 * 1024,
            inflight: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl TransportLimits {
    fn acquire(&self, peer: &str) -> bool {
        let mut counts = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
        let count = counts.get(peer).copied().unwrap_or(0);
        if count >= self.max_inflight_per_peer {
            return false;
        }
        counts.insert(peer.to_string(), count + 1);
        true
    }

    fn release(&self, peer: &str) {
        let mut counts = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(count) = counts.get_mut(peer) {
            if *count <= 1 {
                counts.remove(peer);
            } else {
                *count -= 1;
            }
        }
    }
}

/// Axum middleware enforcing V2-15 bounds:
/// - per-peer in-flight cap (slowloris-style connection hoarding),
/// - per-request processing timeout (slow handlers / slow bodies).
///
/// Wire with [`console_router`]. Peer identity comes from
/// `ConnectInfo<SocketAddr>`, which requires serving with
/// `Router::into_make_service_with_connect_info::<SocketAddr>()`; without
/// it every request counts as one shared `unknown` peer.
pub async fn hardening_middleware(
    State(limits): State<TransportLimits>,
    request: Request,
    next: Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    if !limits.acquire(&peer) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "1")],
            Json(json!({
                "error": {
                    "code": "too_many_requests",
                    "message": "too many concurrent requests from this peer",
                }
            })),
        )
            .into_response();
    }
    let response = match tokio::time::timeout(limits.request_timeout, next.run(request)).await {
        Ok(response) => response,
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": {
                    "code": "request_timeout",
                    "message": "request exceeded the server time limit",
                }
            })),
        )
            .into_response(),
    };
    limits.release(&peer);
    response
}

/// Wrap a console router with the V2-15 hardening middleware. The integrator
/// calls this instead of using the bare `app(...)` result. Generic over the
/// router state so it composes before `.with_state(...)`.
pub fn console_router<S>(router: Router<S>, limits: TransportLimits) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    // V2-15: the body ceiling is read from TransportLimits before the limits
    // move into the middleware state, so all DoS bounds (timeouts, in-flight
    // caps, body size) live in one place. `daemon.rs`'s outer
    // `DefaultBodyLimit::max(16 MiB)` layer stays as the documented
    // belt-and-braces guard; both bounds are the same 16 MiB default.
    let max_body_bytes = limits.max_body_bytes;
    router
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .layer(axum::middleware::from_fn_with_state(
            limits,
            hardening_middleware,
        ))
}

/* ------------------------------------------------------------------ */
/* V2-16 — per-repo chat locking                                       */
/* ------------------------------------------------------------------ */

/// Per-repo chat mutex registry (V2-16). Replaces the single global
/// `chat_lock` so one repository's slow operator turn cannot serialize every
/// other repository's chat, managed-host gating, and the operator waker.
///
/// Migration: `state.chat_lock.lock().await` becomes
/// `locks.mutex_for(&repo_key).await.lock().await` (and `try_lock()` becomes
/// `locks.mutex_for(&repo_key).await.try_lock().ok()`). Global-only gates
/// (daemon/OpenCode restart) may use `mutex_for("__global__")` or keep a
/// dedicated `Arc<tokio::sync::Mutex<()>>`.
#[derive(Debug, Default)]
pub struct RepoChatLocks {
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl RepoChatLocks {
    pub fn new() -> Self {
        Self::default()
    }

    /// Get-or-create the mutex for `repo_key` (blocking-free: only the short
    /// registry lookup is synchronous).
    pub async fn mutex_for(&self, repo_key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.locks.lock().unwrap_or_else(|p| p.into_inner());
        locks.entry(repo_key.to_string()).or_default().clone()
    }
}

/* ------------------------------------------------------------------ */
/* V2-17 — chat request caps                                           */
/* ------------------------------------------------------------------ */

pub const CHAT_MESSAGE_MAX_BYTES: usize = 16 * 1024;
pub const CHAT_IMAGE_MAX_COUNT: usize = 4;
pub const CHAT_IMAGE_MAX_BYTES: usize = 8 * 1024 * 1024;

/// Validate `ChatRequest` fields at the handler boundary (V2-17). Mirrors
/// the existing checks in `web.rs::chat` and adds the missing message-size
/// cap so ~16 MiB of prompt text cannot be injected per turn.
pub fn validate_chat_request(message: &str, images: &[String]) -> Result<(), String> {
    let mut errors = Vec::new();
    if message.trim().is_empty() {
        errors.push("message must not be empty".to_string());
    }
    if message.len() > CHAT_MESSAGE_MAX_BYTES {
        errors.push(format!(
            "message must be under {} KiB",
            CHAT_MESSAGE_MAX_BYTES / 1024
        ));
    }
    if images.len() > CHAT_IMAGE_MAX_COUNT {
        errors.push(format!(
            "at most {} images per message",
            CHAT_IMAGE_MAX_COUNT
        ));
    }
    for image in images {
        if !image.starts_with("data:image/") {
            errors.push("images must be data URLs".to_string());
            break;
        }
        if image.len() > CHAT_IMAGE_MAX_BYTES {
            errors.push(format!(
                "each image must be under {} MiB",
                CHAT_IMAGE_MAX_BYTES / (1024 * 1024)
            ));
            break;
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/* ------------------------------------------------------------------ */
/* V2-18 — CSP + hardening headers (+ optional CORS)                   */
/* ------------------------------------------------------------------ */

/// Inline-style strategy for the console CSP (V2-18). The console lane owns
/// moving `web/app.js` / `index.html` to a nonce or hash; until then
/// [`StylePolicy::InlineUnsafe`] preserves current behavior.
///
/// Wiring status: `guard_console` (web.rs) currently constructs
/// `InlineUnsafe`. `Nonce`/`Hash` are reserved extension points for the
/// console lane to adopt nonced/hashed inline styles (coordinate with
/// V2-02); they are intentionally not constructed yet.
#[derive(Debug, Clone)]
pub enum StylePolicy {
    /// Keep `style-src 'self' 'unsafe-inline'` (current CSP).
    InlineUnsafe,
    /// `style-src 'self' 'nonce-<value>'` — requires the console to emit
    /// nonced `<style>` blocks. Reserved extension point (see wiring note).
    #[allow(dead_code)]
    Nonce(String),
    /// `style-src 'self' '<hash>'` — requires the console to pin a sha256
    /// hash of its single inline style block. Reserved extension point.
    #[allow(dead_code)]
    Hash(&'static str),
}

impl StylePolicy {
    fn directive_value(&self) -> String {
        match self {
            StylePolicy::InlineUnsafe => "'self' 'unsafe-inline'".to_string(),
            StylePolicy::Nonce(nonce) => {
                format!("'self' 'nonce-{}'", nonce.trim_start_matches("nonce-"))
            }
            StylePolicy::Hash(hash) => format!("'self' '{}'", hash.trim_start_matches('\'')),
        }
    }
}

/// Build the console Content-Security-Policy (V2-18). Keeps the strong
/// `script-src 'self'` (no unsafe-inline/eval) and parameterizes only the
/// style source.
pub fn content_security_policy(style: &StylePolicy) -> String {
    format!(
        "default-src 'self'; img-src 'self' data: blob:; style-src {}; \
         script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; \
         form-action 'self'; frame-ancestors 'none'",
        style.directive_value()
    )
}

/// New hardening headers (V2-18): CSP, COOP, CORP, and HSTS when the
/// response is served over TLS (or by a TLS-terminating proxy). Existing
/// headers in `guard_console` (X-Frame-Options, nosniff, Cache-Control,
/// Referrer-Policy, Permissions-Policy) stay as they are.
pub fn hardening_headers(tls_terminated: bool, style: &StylePolicy) -> Vec<(HeaderName, String)> {
    let mut headers = vec![
        (
            header::CONTENT_SECURITY_POLICY,
            content_security_policy(style),
        ),
        (
            HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin".to_string(),
        ),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-site".to_string(),
        ),
    ];
    if tls_terminated {
        headers.push((
            HeaderName::from_static("strict-transport-security"),
            "max-age=31536000; includeSubDomains".to_string(),
        ));
    }
    headers
}

/// Optional CORS helper (task lens: CORS). The console is same-origin today
/// and mutations are CSRF-checked via Origin/Sec-Fetch-Site, so no CORS
/// headers are currently required. If the API is ever consumed from another
/// origin, echo the request origin only when it matches the allowlist.
///
/// Wiring status: intentionally not called by `guard_console` yet (the
/// same-origin console needs no CORS headers); reserved extension point for
/// a future cross-origin API consumer.
#[allow(dead_code)]
pub fn cors_allow_origin(origin: &str, allowed_origins: &[String]) -> Option<String> {
    let origin = origin.trim();
    if origin.is_empty() {
        return None;
    }
    allowed_origins
        .iter()
        .any(|allowed| allowed.trim().eq_ignore_ascii_case(origin))
        .then(|| origin.to_string())
}

/* ------------------------------------------------------------------ */
/* V2-48 — minimal public health payload                               */
/* ------------------------------------------------------------------ */

/// Public `/health` payload (V2-48). Default is the minimal
/// `{"status":"ok"}` so unauthenticated callers cannot fingerprint the
/// version; `verbose = true` adds name+version for operators who need it
/// (or move it behind auth entirely — see fixes.md §Wiring).
pub fn health_payload(verbose: bool) -> Value {
    if verbose {
        json!({
            "status": "ok",
            "name": "kongchi",
            "version": env!("CARGO_PKG_VERSION"),
        })
    } else {
        json!({ "status": "ok" })
    }
}

/* ------------------------------------------------------------------ */
/* v1 A2 — generic internal errors                                     */
/* ------------------------------------------------------------------ */

/// Map an internal failure to a generic client-facing `ApiError` while
/// recording the detail server-side (v1 A2: raw internal error strings must
/// not leak in HTTP responses). Wiring: replace
/// `ApiError::internal(error.to_string())` in `web.rs` handlers with this.
/// The logged detail passes through the shared secrets redactor (S-04) so a
/// credential-shaped fragment in an error string cannot reach the daemon log.
pub fn internal_error(context: &str, error: impl std::fmt::Display) -> ApiError {
    let detail = error.to_string();
    tracing::warn!(
        context,
        error = %super::secrets_config::redact_text_for_logs(&detail),
        "console request failed"
    );
    ApiError::internal("internal error; see the daemon log for details")
}

/* ------------------------------------------------------------------ */
/* v1 C-01/C-02/B-02 — web push surface validation                     */
/* ------------------------------------------------------------------ */

pub const PUSH_ENDPOINT_MAX_LEN: usize = 2048;

/// Validate a web-push service endpoint (v1 C-01/B-02): length-bounded,
/// parseable URL, `https` (or `http` only for loopback push services), no
/// embedded credentials.
pub fn validate_push_endpoint(endpoint: &str) -> Result<Url, String> {
    validate_service_url(endpoint, PUSH_ENDPOINT_MAX_LEN)
}

/// Which devices a push unsubscribe should remove (v1 A1). Deleting *all*
/// subscriptions now requires the explicit `scope=all` signal instead of
/// being the silent default when no endpoint is given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushScope {
    Device(String),
    AllDevices,
}

/// Parse the unsubscribe scope from optional `endpoint` + `scope` inputs.
/// An endpoint (non-empty after trim) selects a single device and is
/// validated; without one, the caller must send `scope=all`.
pub fn parse_push_scope(
    endpoint: Option<String>,
    scope: Option<&str>,
) -> Result<PushScope, String> {
    if let Some(endpoint) = endpoint {
        let endpoint = endpoint.trim();
        if !endpoint.is_empty() {
            validate_push_endpoint(endpoint)?;
            return Ok(PushScope::Device(endpoint.to_string()));
        }
    }
    match scope.map(str::trim).map(str::to_ascii_lowercase) {
        Some(scope) if scope == "all" => Ok(PushScope::AllDevices),
        _ => Err("endpoint or scope=all is required".to_string()),
    }
}

/// Bounded HTTP client for outbound push sends (v1 C-02): total + connect
/// timeouts, capped redirects, stable user agent. Replaces
/// `reqwest::Client::new()` in the push test/send paths.
pub fn push_http_client() -> anyhow::Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::limited(3))
        .user_agent("kongchi-daemon-push/1.0")
        .build()
        .context("building push HTTP client")
}

/* ------------------------------------------------------------------ */
/* v1 B-04/B-05 — settings write-time validation                       */
/* ------------------------------------------------------------------ */

const FIELD_MAX_LEN: usize = 255;
const NOTIFY_URL_MAX_LEN: usize = 512;
const MAX_CHECKS: usize = 32;
const MAX_PATHS: usize = 64;

/// Validate `RepoSettingsInput` fields at write time (v1 B-04): bounded,
/// control-char-free branch name; bounded list sizes; relative, traversal-
/// free paths; a known landing mode.
pub fn validate_repo_settings(
    base_branch: &str,
    landing_mode: &str,
    checks: &[String],
    paths: &[String],
    deny_paths: &[String],
) -> Result<(), String> {
    let branch = base_branch.trim();
    if branch.is_empty() {
        return Err("base branch must not be empty".to_string());
    }
    if branch.len() > FIELD_MAX_LEN {
        return Err(format!(
            "base branch must be under {FIELD_MAX_LEN} characters"
        ));
    }
    if branch.contains("..") || branch.contains("@{") || branch.starts_with('-') {
        return Err("base branch contains reserved git-ref characters".to_string());
    }
    if branch.chars().any(char::is_control) {
        return Err("base branch must not contain control characters".to_string());
    }
    if !matches!(landing_mode, "land" | "pr") {
        return Err("landing mode must be 'land' or 'pr'".to_string());
    }
    if checks.len() > MAX_CHECKS {
        return Err(format!("at most {MAX_CHECKS} checks per repository"));
    }
    if paths.len() > MAX_PATHS || deny_paths.len() > MAX_PATHS {
        return Err(format!("at most {MAX_PATHS} entries per path list"));
    }
    for (label, entries) in [
        ("check", checks),
        ("path", paths),
        ("deny path", deny_paths),
    ] {
        for entry in entries {
            let entry = entry.trim();
            if entry.is_empty() {
                return Err(format!("{label}s must not be empty"));
            }
            if entry.len() > FIELD_MAX_LEN {
                return Err(format!("{label}s must be under {FIELD_MAX_LEN} characters"));
            }
            if entry.chars().any(char::is_control) {
                return Err(format!("{label}s must not contain control characters"));
            }
            if (label == "path" || label == "deny path") && entry.starts_with('/') {
                return Err(format!("{label}s must be repository-relative"));
            }
        }
    }
    Ok(())
}

/// Validate a notify (ntfy) server URL at settings write time (v1 B-05,
/// adjacent to V2-47): bounded length, `https` required (or `http` for
/// loopback hosts), no embedded credentials.
pub fn validate_notify_url(url: &str) -> Result<Url, String> {
    validate_service_url(url, NOTIFY_URL_MAX_LEN)
}

/// Shared scheme/host/credential rules for outbound service URLs (push
/// endpoints and notify servers).
fn validate_service_url(raw: &str, max_len: usize) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("url must not be empty".to_string());
    }
    if trimmed.len() > max_len {
        return Err(format!("url must be under {max_len} characters"));
    }
    let url = Url::parse(trimmed).map_err(|error| format!("url is not parseable: {error}"))?;
    match url.scheme() {
        "https" => {}
        "http" => {
            let host = url.host_str().unwrap_or_default();
            if !is_loopback_host(host) {
                return Err(
                    "http is only allowed for loopback hosts; use https for remote services"
                        .to_string(),
                );
            }
        }
        scheme => {
            return Err(format!(
                "url scheme {scheme:?} is not supported; use https (or http for loopback)"
            ))
        }
    }
    if url.host_str().unwrap_or_default().is_empty() {
        return Err("url must include a host".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("url must not embed credentials; pass secrets via headers".to_string());
    }
    Ok(url)
}

/* ------------------------------------------------------------------ */
/* Unit tests (pure logic; run with cargo test once the sandbox allows) */
/* ------------------------------------------------------------------ */

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bind_handles_common_forms() {
        assert_eq!(
            parse_bind("127.0.0.1:8787").unwrap(),
            BindAddress {
                host: "127.0.0.1".into(),
                port: 8787
            }
        );
        assert_eq!(
            parse_bind("0.0.0.0:8080").unwrap(),
            BindAddress {
                host: "0.0.0.0".into(),
                port: 8080
            }
        );
        assert_eq!(
            parse_bind("[::]:80").unwrap(),
            BindAddress {
                host: "::".into(),
                port: 80
            }
        );
        // Bare port = all interfaces (empty host, non-loopback policy).
        assert_eq!(
            parse_bind(":9000").unwrap(),
            BindAddress {
                host: String::new(),
                port: 9000
            }
        );
        assert!(parse_bind("127.0.0.1:notaport").is_err());
        assert!(parse_bind("").is_err());
    }

    #[test]
    fn loopback_detection() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("127.5.5.5"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("MyDaemon.LOCALHOST"));
        assert!(!is_loopback_host("0.0.0.0"));
        assert!(!is_loopback_host("example.com"));
    }

    #[test]
    fn bind_policy_requires_tls_off_loopback() {
        let plain = TlsOptions::default();
        assert_eq!(
            check_bind_policy("127.0.0.1:8787", &plain).unwrap(),
            BindDecision::Loopback
        );
        assert!(check_bind_policy("0.0.0.0:8787", &plain).is_err());
        let tls = TlsOptions {
            cert_file: Some(PathBuf::from("/etc/kongchi/tls/cert.pem")),
            key_file: Some(PathBuf::from("/etc/kongchi/tls/key.pem")),
            allow_plain_http: false,
        };
        assert_eq!(
            check_bind_policy("0.0.0.0:8787", &tls).unwrap(),
            BindDecision::RemoteTls
        );
        let proxy = TlsOptions {
            allow_plain_http: true,
            ..Default::default()
        };
        assert_eq!(
            check_bind_policy("[::]:80", &proxy).unwrap(),
            BindDecision::RemotePlainHttp
        );
        // Cert without key is a configuration error even on loopback.
        let half = TlsOptions {
            cert_file: Some(PathBuf::from("cert.pem")),
            ..Default::default()
        };
        assert!(check_bind_policy("127.0.0.1:8787", &half).is_err());
    }

    #[test]
    fn secure_cookie_follows_the_transport() {
        // A plaintext LAN bind must keep logging in working: no TLS and no
        // proxy header means no `Secure`, so browsers still store the cookie.
        let mut headers = HeaderMap::new();
        assert!(!session_cookie_secure(false, &headers));
        // Behind a TLS-terminating proxy the browser's connection is https.
        headers.insert(
            X_FORWARDED_PROTO,
            axum::http::HeaderValue::from_static("https"),
        );
        assert!(session_cookie_secure(false, &headers));
        // A TLS listener needs no proxy header.
        assert!(session_cookie_secure(true, &HeaderMap::new()));
        // Only the first hop's value counts, so a chained header cannot
        // upgrade the flag on its own.
        let mut chained = HeaderMap::new();
        chained.insert(
            X_FORWARDED_PROTO,
            axum::http::HeaderValue::from_static("http, https"),
        );
        assert!(!session_cookie_secure(false, &chained));
    }

    #[test]
    fn chat_request_caps() {
        assert!(validate_chat_request("hello", &[]).is_ok());
        assert!(validate_chat_request("   ", &[]).is_err());
        let big = "a".repeat(CHAT_MESSAGE_MAX_BYTES + 1);
        assert!(validate_chat_request(&big, &[]).is_err());
        let images: Vec<String> = (0..5).map(|_| "data:image/png;base64,AA".into()).collect();
        assert!(validate_chat_request("ok", &images).is_err());
        assert!(validate_chat_request("ok", &["file:///etc/passwd".into()]).is_err());
        let huge = format!("data:image/png;base64,{}", "A".repeat(CHAT_IMAGE_MAX_BYTES));
        assert!(validate_chat_request("ok", &[huge]).is_err());
    }

    #[test]
    fn csp_and_headers_follow_style_policy() {
        let csp = content_security_policy(&StylePolicy::InlineUnsafe);
        assert!(csp.contains("style-src 'self' 'unsafe-inline'"));
        assert!(csp.contains("script-src 'self'"));
        let nonced = content_security_policy(&StylePolicy::Nonce("abc123".into()));
        assert!(nonced.contains("'nonce-abc123'"));
        let hashed = content_security_policy(&StylePolicy::Hash("'sha256-AAA'"));
        assert!(hashed.contains("'sha256-AAA'"));
        let tls_headers = hardening_headers(true, &StylePolicy::InlineUnsafe);
        assert!(tls_headers
            .iter()
            .any(|(name, _)| *name == header::STRICT_TRANSPORT_SECURITY));
        let plain_headers = hardening_headers(false, &StylePolicy::InlineUnsafe);
        assert!(!plain_headers
            .iter()
            .any(|(name, _)| *name == header::STRICT_TRANSPORT_SECURITY));
        assert!(plain_headers
            .iter()
            .any(|(name, _)| *name == HeaderName::from_static("cross-origin-opener-policy")));
    }

    #[test]
    fn cors_helper_matches_only_allowlisted_origins() {
        let allowed = vec!["https://ops.example.com".to_string()];
        assert_eq!(
            cors_allow_origin("https://ops.example.com", &allowed).as_deref(),
            Some("https://ops.example.com")
        );
        assert!(cors_allow_origin("https://evil.example.com", &allowed).is_none());
        assert!(cors_allow_origin("", &allowed).is_none());
    }

    #[test]
    fn health_payload_is_minimal_by_default() {
        assert_eq!(health_payload(false), json!({ "status": "ok" }));
        let verbose = health_payload(true);
        assert_eq!(verbose["status"], json!("ok"));
        assert_eq!(verbose["name"], json!("kongchi"));
        assert!(verbose["version"].as_str().is_some());
    }

    #[test]
    fn push_endpoint_validation() {
        assert!(validate_push_endpoint("https://ntfy.sh/topic/abc").is_ok());
        assert!(validate_push_endpoint("http://localhost:8080/push").is_ok());
        assert!(validate_push_endpoint("ftp://ntfy.sh/topic").is_err());
        assert!(validate_push_endpoint(&format!(
            "https://ntfy.sh/{}",
            "a".repeat(PUSH_ENDPOINT_MAX_LEN)
        ))
        .is_err());
        assert!(validate_push_endpoint("https://user:pass@ntfy.sh/t").is_err());
        assert!(validate_push_endpoint("").is_err());
    }

    #[test]
    fn push_scope_requires_explicit_all() {
        assert_eq!(
            parse_push_scope(Some(" https://ntfy.sh/t ".into()), None).unwrap(),
            PushScope::Device("https://ntfy.sh/t".into())
        );
        assert!(parse_push_scope(None, None).is_err());
        assert!(parse_push_scope(None, Some("")).is_err());
        assert_eq!(
            parse_push_scope(None, Some("ALL")).unwrap(),
            PushScope::AllDevices
        );
        assert!(parse_push_scope(Some("   ".into()), None).is_err());
    }

    #[test]
    fn repo_settings_validation() {
        let empty: Vec<String> = Vec::new();
        assert!(validate_repo_settings("main", "land", &empty, &empty, &empty).is_ok());
        assert!(validate_repo_settings("main", "pr", &empty, &empty, &empty).is_ok());
        assert!(validate_repo_settings("  ", "land", &empty, &empty, &empty).is_err());
        assert!(
            validate_repo_settings("feature/JIRA-1..x", "land", &empty, &empty, &empty).is_err()
        );
        assert!(
            validate_repo_settings("refs/heads@{0}", "land", &empty, &empty, &empty).is_err()
        );
        let long = "b".repeat(FIELD_MAX_LEN + 1);
        assert!(validate_repo_settings(&long, "land", &empty, &empty, &empty).is_err());
        assert!(
            validate_repo_settings("main", "squash", &empty, &empty, &empty).is_err()
        );
        assert!(
            validate_repo_settings(
                "main",
                "land",
                &empty,
                &["/absolute/path".to_string()],
                &empty
            )
            .is_err()
        );
        let many: Vec<String> = (0..MAX_PATHS + 1).map(|i| format!("dir{i}")).collect();
        assert!(validate_repo_settings("main", "land", &empty, &many, &empty).is_err());
        assert!(
            validate_repo_settings("main", "land", &empty, &empty, &["".to_string()]).is_err()
        );
    }

    #[test]
    fn notify_url_validation() {
        assert!(validate_notify_url("https://ntfy.sh/kongchi").is_ok());
        assert!(validate_notify_url("http://127.0.0.1:2586/kongchi").is_ok());
        assert!(validate_notify_url("ntfy://ntfy.sh/kongchi").is_err());
        assert!(validate_notify_url("https://").is_err());
    }

    #[test]
    fn repo_chat_locks_are_per_key() {
        let locks = RepoChatLocks::new();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        runtime.block_on(async {
            let a = locks.mutex_for("repo-a").await;
            let a2 = locks.mutex_for("repo-a").await;
            let b = locks.mutex_for("repo-b").await;
            assert!(Arc::ptr_eq(&a, &a2));
            assert!(!Arc::ptr_eq(&a, &b));
            let guard = a.lock().await;
            assert!(a2.try_lock().is_err());
            assert!(b.try_lock().is_ok());
            drop(guard);
            assert!(a2.try_lock().is_ok());
        });
    }

    #[test]
    fn transport_limits_registry_counts_peers() {
        let limits = TransportLimits {
            max_inflight_per_peer: 2,
            ..Default::default()
        };
        assert!(limits.acquire("10.0.0.1"));
        assert!(limits.acquire("10.0.0.1"));
        assert!(!limits.acquire("10.0.0.1"));
        assert!(limits.acquire("10.0.0.2"));
        limits.release("10.0.0.1");
        assert!(limits.acquire("10.0.0.1"));
    }
}
