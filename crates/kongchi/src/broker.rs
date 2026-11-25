//! Local credential broker: host-scoped HTTP proxy for provider APIs.
//!
//! Hosts point their provider `baseURL` at `/proxy/<provider>`. The broker
//! identifies the host from the bearer token OpenCode sends as its API key,
//! checks the host's provider/model policy, injects the real provider
//! credential or OAuth access token, and forwards the request. Responses,
//! including SSE streams, are streamed back unchanged.
//!
//! Legacy lease endpoints remain for `kongchi host config --broker-lease`.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context};
use axum::body::Body;
use axum::extract::{OriginalUri, Path as AxumPath, Request, State};
use axum::http::header::{
    ACCEPT_ENCODING, AUTHORIZATION, CONNECTION, CONTENT_LENGTH, HOST, TE, TRAILER,
    TRANSFER_ENCODING, UPGRADE,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post};
use axum::{Json, Router};
use chrono::Utc;
use kongchi_core::{BrokerConfig, Paths};
use kongchi_store::Store;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use uuid::Uuid;

const MAX_PROXY_BODY: usize = 32 * 1024 * 1024;

#[derive(Debug)]
pub struct BrokerError {
    status: StatusCode,
    message: String,
}

impl BrokerError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, message)
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, message)
    }

    fn unavailable(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_GATEWAY, message)
    }
}

impl IntoResponse for BrokerError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({ "error": { "message": self.message } })),
        )
            .into_response()
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct HostEntry {
    name: String,
    token: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    providers: Option<Vec<String>>,
    #[serde(default)]
    models: Option<Vec<String>>,
    #[serde(default)]
    admin: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct HostsFile {
    hosts: Vec<HostEntry>,
}

#[derive(Debug, Default)]
struct HostTable {
    entries: HashMap<String, HostEntry>,
    tokens: HashMap<String, String>,
    file: PathBuf,
}

impl HostTable {
    fn load(path: &Path) -> anyhow::Result<Self> {
        let file: HostsFile = serde_json::from_str(
            &std::fs::read_to_string(path)
                .with_context(|| format!("reading {}", path.display()))?,
        )
        .with_context(|| format!("parsing {}", path.display()))?;
        let mut entries = HashMap::new();
        let mut tokens = HashMap::new();
        for entry in file.hosts {
            if entry.name.trim().is_empty() || entry.token.trim().is_empty() {
                bail!("host entries need a non-empty name and token");
            }
            if entries.contains_key(&entry.name) {
                bail!("duplicate broker host name {}", entry.name);
            }
            if tokens.contains_key(&entry.token) {
                bail!("duplicate broker host token");
            }
            tokens.insert(entry.token.clone(), entry.name.clone());
            entries.insert(entry.name.clone(), entry);
        }
        if entries.is_empty() {
            bail!("{} contains no hosts", path.display());
        }
        Ok(Self {
            entries,
            tokens,
            file: path.to_path_buf(),
        })
    }

    fn authenticate(&self, token: &str) -> Option<HostEntry> {
        let name = self.tokens.get(token)?;
        self.entries
            .get(name)
            .filter(|entry| entry.enabled)
            .cloned()
    }

    fn admin_allowed(&self, admin_token: Option<&str>, token: Option<&str>) -> bool {
        if let (Some(expected), Some(provided)) = (admin_token, token) {
            if constant_time_eq(expected.as_bytes(), provided.as_bytes()) {
                return true;
            }
        }
        token
            .and_then(|token| self.authenticate(token))
            .is_some_and(|host| host.admin)
    }

    fn persist(&self) -> anyhow::Result<()> {
        let mut entries: Vec<_> = self.entries.values().cloned().collect();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let temp = self.file.with_extension("json.tmp");
        std::fs::write(
            &temp,
            serde_json::to_vec_pretty(&json!({ "hosts": entries }))?,
        )
        .with_context(|| format!("writing {}", temp.display()))?;
        set_private(&temp)?;
        std::fs::rename(&temp, &self.file)
            .with_context(|| format!("replacing {}", self.file.display()))?;
        Ok(())
    }

    fn set_enabled(&mut self, name: &str, enabled: bool) -> anyhow::Result<()> {
        let entry = self
            .entries
            .get_mut(name)
            .with_context(|| format!("host {name} not found"))?;
        entry.enabled = enabled;
        self.persist()
    }

    fn rotate(&mut self, name: &str) -> anyhow::Result<String> {
        let entry = self
            .entries
            .get_mut(name)
            .with_context(|| format!("host {name} not found"))?;
        let old = entry.token.clone();
        let token = Uuid::new_v4().simple().to_string();
        entry.token = token.clone();
        self.tokens.remove(&old);
        self.tokens.insert(token.clone(), name.to_owned());
        self.persist()?;
        Ok(token)
    }

    fn set_providers(&mut self, name: &str, providers: Vec<String>) -> anyhow::Result<()> {
        let entry = self
            .entries
            .get_mut(name)
            .with_context(|| format!("host {name} not found"))?;
        entry.providers = Some(providers);
        self.persist()
    }

    fn public_hosts(&self) -> Vec<Value> {
        let mut entries: Vec<_> = self.entries.values().collect();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        entries
            .into_iter()
            .map(|entry| {
                json!({
                    "name": entry.name,
                    "enabled": entry.enabled,
                    "providers": entry.providers,
                    "models": entry.models,
                    "admin": entry.admin,
                })
            })
            .collect()
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

#[derive(Debug, Clone, Deserialize)]
struct ProvidersFile {
    providers: HashMap<String, ProviderConfig>,
}

#[derive(Debug, Clone, Deserialize)]
struct ProviderConfig {
    upstream: String,
    #[serde(default = "default_auth_style")]
    auth: String,
    #[serde(default)]
    credential: Option<String>,
    #[serde(default)]
    oauth: Option<OAuthConfig>,
    #[serde(default)]
    models: Option<Vec<String>>,
}

fn default_auth_style() -> String {
    "bearer".into()
}

#[derive(Debug, Clone, Deserialize)]
struct OAuthConfig {
    token_url: String,
    client_id: String,
    client_secret: String,
    refresh_token: String,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    expires_at: Option<i64>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default = "default_oauth_style")]
    auth_style: String,
}

fn default_oauth_style() -> String {
    "body".into()
}

#[derive(Debug, Clone)]
struct CachedToken {
    access_token: String,
    expires_at: Instant,
}

#[derive(Debug, Default, serde::Deserialize)]
struct ProviderUpdate {
    #[serde(default)]
    providers: Vec<String>,
}

#[derive(Clone)]
pub struct BrokerState {
    inner: Arc<BrokerInner>,
}

struct BrokerInner {
    store: Arc<Store>,
    hosts: Mutex<HostTable>,
    providers: HashMap<String, ProviderConfig>,
    oauth: Mutex<HashMap<String, CachedToken>>,
    lease_credentials: Option<Value>,
    lease_secs: u64,
    admin_token: Option<String>,
    public_url: String,
    client: reqwest::Client,
}

/// Start the broker on the configured address and return the bound address.
pub async fn spawn(
    config: &BrokerConfig,
    paths: &Paths,
    store: Arc<Store>,
) -> anyhow::Result<SocketAddr> {
    let bind: SocketAddr = config
        .bind
        .parse()
        .with_context(|| format!("parsing broker bind {}", config.bind))?;
    if !bind.ip().is_loopback() && !config.allow_remote {
        bail!(
            "broker bind {} is not loopback; set broker.allow_remote = true to allow it",
            bind
        );
    }
    if !bind.ip().is_loopback() && config.public_url.is_none() {
        bail!("broker.public_url is required for a non-loopback bind");
    }

    let state = BrokerState::load(config, paths, store)?;
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("binding broker {bind}"))?;
    let local = listener.local_addr().context("reading broker address")?;
    tracing::info!(address = %local, "credential broker listening");
    tokio::spawn(async move {
        if let Err(error) = axum::serve(listener, app(state)).await {
            tracing::error!(error = %error, "credential broker stopped");
        }
    });
    Ok(local)
}

impl BrokerState {
    fn load(config: &BrokerConfig, paths: &Paths, store: Arc<Store>) -> anyhow::Result<Self> {
        let hosts_path = config
            .hosts_file
            .clone()
            .unwrap_or_else(|| paths.config_dir.join("broker-hosts.json"));
        ensure_private_file(&hosts_path, "broker hosts")?;
        let hosts = HostTable::load(&hosts_path)?;

        let providers_path = config
            .providers_file
            .clone()
            .unwrap_or_else(|| paths.config_dir.join("broker-providers.json"));
        let credentials_path = config
            .credentials_file
            .clone()
            .unwrap_or_else(|| paths.config_dir.join("broker-credentials.json"));

        let lease_credentials = if credentials_path.exists() {
            ensure_private_file(&credentials_path, "broker credentials")?;
            let value: Value = serde_json::from_str(
                &std::fs::read_to_string(&credentials_path)
                    .with_context(|| format!("reading {}", credentials_path.display()))?,
            )
            .with_context(|| format!("parsing {}", credentials_path.display()))?;
            Some(value)
        } else {
            None
        };

        let providers = if providers_path.exists() {
            ensure_private_file(&providers_path, "broker providers")?;
            let file: ProvidersFile = serde_json::from_str(
                &std::fs::read_to_string(&providers_path)
                    .with_context(|| format!("reading {}", providers_path.display()))?,
            )
            .with_context(|| format!("parsing {}", providers_path.display()))?;
            file.providers
        } else {
            synthesize_providers(lease_credentials.as_ref())?
        };
        if providers.is_empty() {
            bail!(
                "broker has no providers; configure {}",
                providers_path.display()
            );
        }
        for (name, provider) in &providers {
            match provider.auth.as_str() {
                "bearer" | "x-api-key" => {
                    if provider.credential.as_deref().unwrap_or("").is_empty() {
                        bail!("provider {name} needs a credential");
                    }
                }
                "oauth" => {
                    if provider.oauth.is_none() {
                        bail!("provider {name} uses auth=oauth but has no oauth block");
                    }
                }
                other => bail!("provider {name} has unknown auth style {other}"),
            }
        }

        let public_url = config
            .public_url
            .clone()
            .unwrap_or_else(|| format!("http://{}", config.bind))
            .trim_end_matches('/')
            .to_owned();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .build()
            .context("building broker HTTP client")?;

        Ok(Self {
            inner: Arc::new(BrokerInner {
                store,
                hosts: Mutex::new(hosts),
                providers,
                oauth: Mutex::new(HashMap::new()),
                lease_credentials,
                lease_secs: config.lease_secs.max(60),
                admin_token: config.admin_token.clone(),
                public_url,
                client,
            }),
        })
    }

    fn inner(&self) -> &BrokerInner {
        &self.inner
    }
}

fn synthesize_providers(
    credentials: Option<&Value>,
) -> anyhow::Result<HashMap<String, ProviderConfig>> {
    let Some(credentials) = credentials else {
        bail!("broker needs broker-providers.json or broker-credentials.json");
    };
    let entries = credentials
        .as_array()
        .context("broker credentials must be an array")?;
    let mut providers = HashMap::new();
    for entry in entries {
        let Some(id) = entry.get("integrationID").and_then(Value::as_str) else {
            continue;
        };
        let Some(key) = entry
            .get("value")
            .and_then(|value| value.get("key"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        let (upstream, auth): (&str, &str) = match id {
            "deepseek" => ("https://api.deepseek.com", "bearer"),
            "openai" => ("https://api.openai.com/v1", "bearer"),
            "anthropic" => ("https://api.anthropic.com/v1", "x-api-key"),
            _ => continue,
        };
        providers.insert(
            id.to_owned(),
            ProviderConfig {
                upstream: upstream.to_owned(),
                auth: auth.to_owned(),
                credential: Some(key.to_owned()),
                oauth: None,
                models: None,
            },
        );
    }
    if providers.is_empty() {
        bail!("no known providers in broker credentials; add broker-providers.json");
    }
    Ok(providers)
}

fn app(state: BrokerState) -> Router {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/lease", post(issue_lease))
        .route("/v1/leases", get(list_leases))
        .route("/v1/leases/{id}", delete(revoke_lease))
        .route("/v1/host", get(host_config))
        .route("/v1/hosts", get(list_hosts))
        .route("/v1/hosts/{name}/disable", post(disable_host))
        .route("/v1/hosts/{name}/enable", post(enable_host))
        .route("/v1/hosts/{name}/rotate", post(rotate_host))
        .route("/v1/hosts/{name}/providers", post(set_host_providers))
        .route("/v1/providers", get(list_providers))
        .route("/proxy/{provider}", any(proxy))
        .route("/proxy/{provider}/{*rest}", any(proxy))
        .with_state(state)
}

async fn health() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
}

fn request_token(headers: &HeaderMap) -> Option<&str> {
    bearer_token(headers)
        .or_else(|| {
            headers
                .get("x-api-key")
                .and_then(|value| value.to_str().ok())
        })
        .or_else(|| {
            headers
                .get("x-kongchi-host-token")
                .and_then(|value| value.to_str().ok())
        })
}

fn authenticate(state: &BrokerState, headers: &HeaderMap) -> Result<HostEntry, BrokerError> {
    let token =
        request_token(headers).ok_or_else(|| BrokerError::unauthorized("missing host token"))?;
    let table = state
        .inner()
        .hosts
        .lock()
        .map_err(|_| BrokerError::internal("broker host lock poisoned"))?;
    table
        .authenticate(token)
        .ok_or_else(|| BrokerError::unauthorized("unknown or disabled broker host"))
}

fn admin(state: &BrokerState, headers: &HeaderMap) -> Result<(), BrokerError> {
    let token = request_token(headers);
    let table = state
        .inner()
        .hosts
        .lock()
        .map_err(|_| BrokerError::internal("broker host lock poisoned"))?;
    if table.admin_allowed(state.inner().admin_token.as_deref(), token) {
        Ok(())
    } else {
        Err(BrokerError::forbidden("admin token required"))
    }
}

async fn issue_lease(
    State(state): State<BrokerState>,
    headers: HeaderMap,
    Json(body): Json<LeaseRequest>,
) -> Result<Json<Value>, BrokerError> {
    let host = authenticate(&state, &headers)?;
    let credentials = state
        .inner()
        .lease_credentials
        .as_ref()
        .ok_or_else(|| BrokerError::forbidden("lease mode is not configured; use the proxy"))?;
    let expires_at =
        (Utc::now() + chrono::Duration::seconds(state.inner().lease_secs as i64)).to_rfc3339();
    let lease = state
        .inner()
        .store
        .create_broker_lease(
            &host.name,
            body.run_id.as_deref(),
            body.task_id.as_deref(),
            &expires_at,
        )
        .map_err(|error| BrokerError::internal(error.to_string()))?;
    Ok(Json(json!({
        "lease_id": lease.id,
        "host": host.name,
        "issued_at": lease.issued_at,
        "expires_at": lease.expires_at,
        "credentials": credentials,
    })))
}

#[derive(Debug, Default, Deserialize)]
struct LeaseRequest {
    #[serde(default)]
    run_id: Option<String>,
    #[serde(default)]
    task_id: Option<String>,
}

async fn list_leases(
    State(state): State<BrokerState>,
    headers: HeaderMap,
) -> Result<Json<Value>, BrokerError> {
    let host = authenticate(&state, &headers)?;
    let leases: Vec<_> = state
        .inner()
        .store
        .list_broker_leases(200)
        .map_err(|error| BrokerError::internal(error.to_string()))?
        .into_iter()
        .filter(|lease| lease.host == host.name)
        .collect();
    Ok(Json(json!({ "leases": leases })))
}

async fn revoke_lease(
    State(state): State<BrokerState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, BrokerError> {
    let host = authenticate(&state, &headers)?;
    let changed = state
        .inner()
        .store
        .revoke_broker_lease(&id, &host.name)
        .map_err(|error| BrokerError::internal(error.to_string()))?;
    if !changed {
        return Err(BrokerError::new(
            StatusCode::NOT_FOUND,
            "lease not found or already revoked",
        ));
    }
    Ok(Json(json!({ "revoked": id })))
}

async fn host_config(
    State(state): State<BrokerState>,
    headers: HeaderMap,
) -> Result<Json<Value>, BrokerError> {
    let host = authenticate(&state, &headers)?;
    let allowed = host
        .providers
        .as_ref()
        .map(|providers| providers.iter().map(String::as_str).collect::<HashSet<_>>());
    let mut providers = Vec::new();
    let mut names: Vec<_> = state.inner().providers.keys().cloned().collect();
    names.sort();
    for name in names {
        if allowed
            .as_ref()
            .is_some_and(|allowed| !allowed.contains(name.as_str()))
        {
            continue;
        }
        let provider = &state.inner().providers[&name];
        providers.push(json!({
            "id": name,
            "base_url": format!("{}/proxy/{}", state.inner().public_url, name),
            "models": provider.models,
        }));
    }
    Ok(Json(json!({
        "host": host.name,
        "proxy_base": state.inner().public_url,
        "providers": providers,
    })))
}

async fn list_hosts(
    State(state): State<BrokerState>,
    headers: HeaderMap,
) -> Result<Json<Value>, BrokerError> {
    admin(&state, &headers)?;
    let table = state
        .inner()
        .hosts
        .lock()
        .map_err(|_| BrokerError::internal("broker host lock poisoned"))?;
    Ok(Json(json!({ "hosts": table.public_hosts() })))
}

async fn disable_host(
    State(state): State<BrokerState>,
    AxumPath(name): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, BrokerError> {
    admin(&state, &headers)?;
    let mut table = state
        .inner()
        .hosts
        .lock()
        .map_err(|_| BrokerError::internal("broker host lock poisoned"))?;
    table
        .set_enabled(&name, false)
        .map_err(|error| BrokerError::new(StatusCode::NOT_FOUND, error.to_string()))?;
    Ok(Json(json!({ "host": name, "enabled": false })))
}

async fn enable_host(
    State(state): State<BrokerState>,
    AxumPath(name): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, BrokerError> {
    admin(&state, &headers)?;
    let mut table = state
        .inner()
        .hosts
        .lock()
        .map_err(|_| BrokerError::internal("broker host lock poisoned"))?;
    table
        .set_enabled(&name, true)
        .map_err(|error| BrokerError::new(StatusCode::NOT_FOUND, error.to_string()))?;
    Ok(Json(json!({ "host": name, "enabled": true })))
}

async fn rotate_host(
    State(state): State<BrokerState>,
    AxumPath(name): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, BrokerError> {
    admin(&state, &headers)?;
    let mut table = state
        .inner()
        .hosts
        .lock()
        .map_err(|_| BrokerError::internal("broker host lock poisoned"))?;
    let token = table
        .rotate(&name)
        .map_err(|error| BrokerError::new(StatusCode::NOT_FOUND, error.to_string()))?;
    Ok(Json(json!({ "host": name, "token": token })))
}

async fn set_host_providers(
    State(state): State<BrokerState>,
    AxumPath(name): AxumPath<String>,
    headers: HeaderMap,
    Json(body): Json<ProviderUpdate>,
) -> Result<Json<Value>, BrokerError> {
    admin(&state, &headers)?;
    let mut table = state
        .inner()
        .hosts
        .lock()
        .map_err(|_| BrokerError::internal("broker host lock poisoned"))?;
    table
        .set_providers(&name, body.providers.clone())
        .map_err(|error| BrokerError::new(StatusCode::NOT_FOUND, error.to_string()))?;
    Ok(Json(json!({ "host": name, "providers": body.providers })))
}

async fn list_providers(
    State(state): State<BrokerState>,
    headers: HeaderMap,
) -> Result<Json<Value>, BrokerError> {
    admin(&state, &headers)?;
    let mut providers: Vec<_> = state
        .inner()
        .providers
        .iter()
        .map(|(name, provider)| {
            json!({
                "id": name,
                "upstream": provider.upstream,
                "auth": provider.auth,
                "models": provider.models,
            })
        })
        .collect();
    providers.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    Ok(Json(json!({ "providers": providers })))
}

async fn proxy(
    State(state): State<BrokerState>,
    OriginalUri(uri): OriginalUri,
    request: Request,
) -> Result<Response, BrokerError> {
    let path = uri
        .path()
        .strip_prefix("/proxy/")
        .ok_or_else(|| BrokerError::new(StatusCode::NOT_FOUND, "not a proxy path"))?;
    let (provider_name, tail) = path.split_once('/').unwrap_or((path, ""));
    let provider = state
        .inner()
        .providers
        .get(provider_name)
        .ok_or_else(|| BrokerError::new(StatusCode::NOT_FOUND, "unknown provider"))?;

    let host = authenticate(&state, request.headers())?;
    if let Some(allowed) = &host.providers {
        if !allowed.iter().any(|name| name == provider_name) {
            return Err(BrokerError::forbidden(
                "host is not allowed to use this provider",
            ));
        }
    }

    let (parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, MAX_PROXY_BODY)
        .await
        .map_err(|error| BrokerError::new(StatusCode::BAD_REQUEST, error.to_string()))?;

    if let Some(allowed) = &host.models {
        if let Some(model) = request_model(&body) {
            if !allowed.iter().any(|name| name.as_str() == model.as_str()) {
                return Err(BrokerError::forbidden(format!(
                    "host is not allowed to use model {model}"
                )));
            }
        }
    }
    if let Some(allowed) = &provider.models {
        if let Some(model) = request_model(&body) {
            if !allowed.iter().any(|name| name.as_str() == model.as_str()) {
                return Err(BrokerError::forbidden(format!(
                    "provider does not allow model {model}"
                )));
            }
        }
    }

    if tail.split('/').any(|segment| segment == "..") {
        return Err(BrokerError::bad_request("path traversal is not allowed"));
    }
    let mut url = provider.upstream.trim_end_matches('/').to_owned();
    if !tail.is_empty() {
        url.push('/');
        url.push_str(tail);
    }
    if let Some(query) = uri.query() {
        url.push('?');
        url.push_str(query);
    }

    let (auth_name, auth_value) = provider_auth(&state, provider_name, provider).await?;
    let mut headers = HeaderMap::new();
    for (name, value) in parts.headers.iter() {
        if hop_by_hop(name)
            || name == AUTHORIZATION
            || name == HOST
            || name == CONTENT_LENGTH
            || name == ACCEPT_ENCODING
            || name.as_str() == "x-api-key"
            || name.as_str() == "x-kongchi-host-token"
        {
            continue;
        }
        headers.insert(name.clone(), value.clone());
    }
    headers.insert(auth_name, auth_value);
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));

    let method = reqwest::Method::from_bytes(parts.method.as_str().as_bytes())
        .map_err(|error| BrokerError::bad_request(error.to_string()))?;
    let upstream = state
        .inner()
        .client
        .request(method, &url)
        .headers(headers)
        .body(body.to_vec())
        .send()
        .await
        .map_err(|error| BrokerError::unavailable(format!("upstream request failed: {error}")))?;

    let status = upstream.status();
    let mut response_headers = HeaderMap::new();
    for (name, value) in upstream.headers().iter() {
        if hop_by_hop(name) || name == CONTENT_LENGTH {
            continue;
        }
        response_headers.insert(name.clone(), value.clone());
    }
    let stream = upstream.bytes_stream();
    let mut response = Response::new(Body::from_stream(stream));
    *response.status_mut() = status;
    *response.headers_mut() = response_headers;
    Ok(response)
}

fn request_model(body: &[u8]) -> Option<String> {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("model")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
}

fn hop_by_hop(name: &HeaderName) -> bool {
    name == CONNECTION
        || name == TE
        || name == TRAILER
        || name == TRANSFER_ENCODING
        || name == UPGRADE
        || name.as_str() == "keep-alive"
        || name.as_str() == "proxy-authenticate"
        || name.as_str() == "proxy-authorization"
}

async fn provider_auth(
    state: &BrokerState,
    name: &str,
    provider: &ProviderConfig,
) -> Result<(HeaderName, HeaderValue), BrokerError> {
    let (header, value) = match provider.auth.as_str() {
        "bearer" => (
            AUTHORIZATION,
            format!(
                "Bearer {}",
                provider
                    .credential
                    .as_deref()
                    .ok_or_else(|| BrokerError::internal("provider has no credential"))?
            ),
        ),
        "x-api-key" => (
            HeaderName::from_static("x-api-key"),
            provider
                .credential
                .clone()
                .ok_or_else(|| BrokerError::internal("provider has no credential"))?,
        ),
        "oauth" => (
            AUTHORIZATION,
            format!(
                "Bearer {}",
                oauth_access_token(state, name, provider).await?
            ),
        ),
        _ => return Err(BrokerError::internal("unsupported provider auth style")),
    };
    let value = HeaderValue::from_str(&value)
        .map_err(|_| BrokerError::internal("provider credential has invalid header characters"))?;
    Ok((header, value))
}

async fn oauth_access_token(
    state: &BrokerState,
    name: &str,
    provider: &ProviderConfig,
) -> Result<String, BrokerError> {
    if let Ok(cache) = state.inner().oauth.lock() {
        if let Some(token) = cache.get(name) {
            if token.expires_at > Instant::now() {
                return Ok(token.access_token.clone());
            }
        }
    }
    let oauth = provider
        .oauth
        .as_ref()
        .ok_or_else(|| BrokerError::internal("provider has no oauth block"))?;
    if let Some(access) = &oauth.access_token {
        if oauth
            .expires_at
            .is_some_and(|expires| expires > Utc::now().timestamp())
        {
            return Ok(access.clone());
        }
    }

    let mut form = vec![
        ("grant_type".to_string(), "refresh_token".to_string()),
        ("refresh_token".to_string(), oauth.refresh_token.clone()),
    ];
    if oauth.auth_style != "basic" {
        form.push(("client_id".to_string(), oauth.client_id.clone()));
        form.push(("client_secret".to_string(), oauth.client_secret.clone()));
    }
    if let Some(scope) = &oauth.scope {
        form.push(("scope".to_string(), scope.clone()));
    }
    let mut request = state.inner().client.post(&oauth.token_url);
    if oauth.auth_style == "basic" {
        request = request.basic_auth(&oauth.client_id, Some(&oauth.client_secret));
    }
    let response = request
        .form(&form)
        .send()
        .await
        .map_err(|error| BrokerError::unavailable(format!("oauth refresh failed: {error}")))?;
    let status = response.status();
    let value: Value = response
        .json()
        .await
        .map_err(|error| BrokerError::unavailable(format!("oauth response: {error}")))?;
    if !status.is_success() {
        return Err(BrokerError::unavailable(format!(
            "oauth refresh returned {status}: {value}"
        )));
    }
    let access = value
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| BrokerError::unavailable("oauth response has no access_token"))?
        .to_owned();
    let expires_in = value
        .get("expires_in")
        .and_then(Value::as_u64)
        .unwrap_or(3600);
    if let Ok(mut cache) = state.inner().oauth.lock() {
        cache.insert(
            name.to_owned(),
            CachedToken {
                access_token: access.clone(),
                expires_at: Instant::now()
                    + Duration::from_secs(expires_in.saturating_sub(60).max(30)),
            },
        );
    }
    Ok(access)
}

fn ensure_private_file(path: &Path, label: &str) -> anyhow::Result<()> {
    let metadata =
        std::fs::metadata(path).with_context(|| format!("inspecting {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            bail!(
                "{label} {} must not be readable by group or other (expected 0600)",
                path.display()
            );
        }
    }
    Ok(())
}

#[cfg(unix)]
fn set_private(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("setting permissions on {}", path.display()))
}

#[cfg(not(unix))]
fn set_private(_path: &Path) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State as AxumState;
    use axum::Json as AxumJson;
    use kongchi_core::Paths;
    use kongchi_store::Store;

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<String>>);

    async fn mock_upstream(
        AxumState(captured): AxumState<Captured>,
        headers: HeaderMap,
    ) -> AxumJson<Value> {
        *captured.0.lock().expect("capture lock") = headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        AxumJson(json!({ "ok": true }))
    }

    fn write_private(path: &Path, value: &Value) {
        std::fs::write(path, serde_json::to_vec_pretty(value).expect("json")).expect("write");
        set_private(path).expect("chmod");
    }

    #[tokio::test]
    async fn proxy_injects_credentials_and_enforces_host_policy() {
        let dir = std::env::temp_dir().join(format!("kongchi-broker-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create dir");
        let hosts_path = dir.join("hosts.json");
        let providers_path = dir.join("providers.json");

        let captured = Captured::default();
        let upstream_app = Router::new()
            .route("/chat/completions", post(mock_upstream))
            .with_state(captured.clone());
        let upstream_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let upstream = upstream_listener.local_addr().expect("upstream addr");
        tokio::spawn(async move {
            let _ = axum::serve(upstream_listener, upstream_app).await;
        });

        write_private(
            &hosts_path,
            &json!({
                "hosts": [
                    {
                        "name": "host-a",
                        "token": "host-token",
                        "enabled": true,
                        "providers": ["deepseek"],
                        "models": ["deepseek-flash"]
                    },
                    { "name": "admin", "token": "admin-token", "admin": true }
                ]
            }),
        );
        write_private(
            &providers_path,
            &json!({
                "providers": {
                    "deepseek": {
                        "upstream": format!("http://{upstream}"),
                        "auth": "bearer",
                        "credential": "real-key",
                        "models": ["deepseek-flash"]
                    }
                }
            }),
        );

        let paths = Paths {
            config_dir: dir.join("config"),
            data_dir: dir.join("data"),
            cache_dir: dir.join("cache"),
            runtime_dir: dir.join("run"),
        };
        let config = BrokerConfig {
            enabled: true,
            bind: "127.0.0.1:0".into(),
            providers_file: Some(providers_path),
            hosts_file: Some(hosts_path),
            admin_token: Some("admin-token".into()),
            public_url: Some("http://127.0.0.1".into()),
            lease_secs: 60,
            ..BrokerConfig::default()
        };
        let store = Arc::new(Store::open_in_memory().expect("store"));
        let address = spawn(&config, &paths, store).await.expect("spawn broker");
        let client = reqwest::Client::new();
        let base = format!("http://{address}");

        let response = client
            .post(format!("{base}/proxy/deepseek/chat/completions"))
            .bearer_auth("host-token")
            .json(&json!({ "model": "deepseek-flash" }))
            .send()
            .await
            .expect("proxy request");
        assert!(response.status().is_success());
        assert_eq!(*captured.0.lock().expect("capture lock"), "Bearer real-key");

        let denied = client
            .post(format!("{base}/proxy/deepseek/chat/completions"))
            .bearer_auth("host-token")
            .json(&json!({ "model": "other-model" }))
            .send()
            .await
            .expect("model denial");
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);

        let disabled = client
            .post(format!("{base}/v1/hosts/host-a/disable"))
            .bearer_auth("admin-token")
            .send()
            .await
            .expect("disable host");
        assert!(disabled.status().is_success());

        let rejected = client
            .post(format!("{base}/proxy/deepseek/chat/completions"))
            .bearer_auth("host-token")
            .json(&json!({ "model": "deepseek-flash" }))
            .send()
            .await
            .expect("disabled host");
        assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);

        let _ = std::fs::remove_dir_all(dir);
    }
}
