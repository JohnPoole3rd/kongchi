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

use aes_gcm::aead::{rand_core::RngCore, Aead, OsRng};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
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
const ENC_MAGIC: &[u8] = b"KONGCHI-ENC1\n";
type SecretKey = [u8; 32];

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
    key: Option<SecretKey>,
}

impl HostTable {
    fn load(path: &Path, key: Option<SecretKey>) -> anyhow::Result<Self> {
        let value = read_secret_json(path, key.as_ref())?;
        let file: HostsFile =
            serde_json::from_value(value).with_context(|| format!("parsing {}", path.display()))?;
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
            key,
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
        write_secret_json(&self.file, &json!({ "hosts": entries }), self.key.as_ref())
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
    /// OpenAI Codex originator header. Defaults to `codex_cli_rs`.
    #[serde(default)]
    originator: Option<String>,
}

fn default_auth_style() -> String {
    "bearer".into()
}

#[derive(Debug, Clone, Deserialize)]
struct OAuthConfig {
    #[serde(default)]
    token_url: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    client_secret: String,
    #[serde(default)]
    refresh_token: String,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    expires_at: Option<i64>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default = "default_oauth_style")]
    auth_style: String,
    /// Optional account/tenant ID for providers that need it.
    #[serde(default)]
    account_id: Option<String>,
}

fn default_oauth_style() -> String {
    "body".into()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct TokenState {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    account_id: Option<String>,
    /// Unix epoch seconds.
    #[serde(default)]
    expires_at: Option<i64>,
}

#[derive(Debug, Clone)]
struct RateWindow {
    start: Instant,
    count: u32,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct OAuthCacheFile {
    #[serde(default)]
    tokens: HashMap<String, TokenState>,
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
    oauth: Mutex<HashMap<String, TokenState>>,
    oauth_file: PathBuf,
    rate: Mutex<HashMap<String, RateWindow>>,
    rate_limit: u32,
    provider_limits: HashMap<String, u32>,
    key: Option<SecretKey>,
    lease_credentials: Option<Value>,
    lease_secs: u64,
    admin_token: Option<String>,
    public_url: String,
    client: reqwest::Client,
}

/// Encrypt a broker JSON file with a 32-byte key file. The output is mode 0600.
pub fn encrypt_file(source: &Path, key_path: &Path, output: &Path) -> anyhow::Result<()> {
    let key = load_key(key_path)?;
    let value = read_secret_json(source, Some(&key))?;
    write_secret_json(output, &value, Some(&key))
}

/// Start the broker on the configured address and return the bound address.
pub async fn spawn(
    config: &BrokerConfig,
    paths: &Paths,
    store: Arc<Store>,
) -> anyhow::Result<SocketAddr> {
    if let Some(path) = config.bind.strip_prefix("unix:") {
        #[cfg(not(unix))]
        {
            let _ = (path, config, paths, store);
            bail!("Unix-socket broker transport requires Unix");
        }
        #[cfg(unix)]
        {
            if config.tls_cert_file.is_some() || config.tls_key_file.is_some() {
                bail!("TLS is not used with a Unix-socket broker");
            }
            if config.public_url.is_none() {
                bail!("broker.public_url is required for a Unix-socket broker");
            }
            use std::os::unix::fs::FileTypeExt;
            let path = PathBuf::from(path);
            if let Ok(metadata) = std::fs::symlink_metadata(&path) {
                if metadata.file_type().is_socket() {
                    let _ = std::fs::remove_file(&path);
                } else {
                    bail!("{} exists and is not a socket", path.display());
                }
            }
            let state = BrokerState::load(config, paths, store)?;
            let listener = tokio::net::UnixListener::bind(&path)
                .with_context(|| format!("binding broker Unix socket {}", path.display()))?;
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("setting permissions on {}", path.display()))?;
            tracing::info!(path = %path.display(), "credential broker listening (Unix socket)");
            tokio::spawn(async move {
                if let Err(error) = axum::serve(listener, app(state)).await {
                    tracing::error!(error = %error, "credential broker stopped");
                }
            });
            return Ok(SocketAddr::from(([0, 0, 0, 0], 0)));
        }
    }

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
    if config.tls_cert_file.is_some() && config.public_url.is_none() {
        bail!("broker.public_url is required when TLS is enabled");
    }
    if config.tls_cert_file.is_some() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }

    let state = BrokerState::load(config, paths, store)?;
    match (&config.tls_cert_file, &config.tls_key_file) {
        (Some(cert), Some(key)) => {
            let tls = build_tls(cert, key, config.tls_client_ca_file.as_deref())?;
            tracing::info!(address = %bind, "credential broker listening (TLS)");
            tokio::spawn(async move {
                if let Err(error) = axum_server::bind_rustls(bind, tls)
                    .serve(app(state).into_make_service())
                    .await
                {
                    tracing::error!(error = %error, "credential broker stopped");
                }
            });
            Ok(bind)
        }
        (None, None) => {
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
        _ => bail!("broker tls_cert_file and tls_key_file must be set together"),
    }
}

fn build_tls(
    cert: &Path,
    key: &Path,
    client_ca: Option<&Path>,
) -> anyhow::Result<axum_server::tls_rustls::RustlsConfig> {
    use std::fs::File;
    use std::io::BufReader;

    let certs = rustls_pemfile::certs(&mut BufReader::new(
        File::open(cert).with_context(|| format!("opening {}", cert.display()))?,
    ))
    .collect::<Result<Vec<_>, _>>()
    .with_context(|| format!("reading certificates from {}", cert.display()))?;
    if certs.is_empty() {
        bail!("{} contains no certificates", cert.display());
    }
    let key = rustls_pemfile::private_key(&mut BufReader::new(
        File::open(key).with_context(|| format!("opening {}", key.display()))?,
    ))
    .with_context(|| format!("reading private key from {}", key.display()))?
    .context("TLS private key file is empty")?;

    let builder = rustls::ServerConfig::builder();
    let server_config = if let Some(ca) = client_ca {
        let mut roots = rustls::RootCertStore::empty();
        let ca_certs = rustls_pemfile::certs(&mut BufReader::new(
            File::open(ca).with_context(|| format!("opening {}", ca.display()))?,
        ))
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("reading client CA from {}", ca.display()))?;
        for certificate in ca_certs {
            roots
                .add(certificate)
                .with_context(|| format!("adding client CA {}", ca.display()))?;
        }
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .context("building client certificate verifier")?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .context("building mutual TLS config")?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("building TLS config")?
    };
    Ok(axum_server::tls_rustls::RustlsConfig::from_config(
        Arc::new(server_config),
    ))
}

impl BrokerState {
    fn load(config: &BrokerConfig, paths: &Paths, store: Arc<Store>) -> anyhow::Result<Self> {
        let hosts_path = config
            .hosts_file
            .clone()
            .unwrap_or_else(|| paths.config_dir.join("broker-hosts.json"));
        ensure_private_file(&hosts_path, "broker hosts")?;
        let key = config
            .encryption_key_file
            .as_ref()
            .map(|path| load_key(path))
            .transpose()?;
        let hosts = HostTable::load(&hosts_path, key)?;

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

        let mut providers = if providers_path.exists() {
            ensure_private_file(&providers_path, "broker providers")?;
            let value = read_secret_json(&providers_path, key.as_ref())?;
            let file: ProvidersFile = serde_json::from_value(value)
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
        for (name, provider) in providers.iter_mut() {
            match provider.auth.as_str() {
                "bearer" | "x-api-key" => {
                    if provider.credential.as_deref().unwrap_or("").is_empty() {
                        bail!("provider {name} needs a credential");
                    }
                }
                "oauth" => {
                    let oauth = provider.oauth.as_mut().with_context(|| {
                        format!("provider {name} uses auth=oauth but has no oauth block")
                    })?;
                    if oauth.token_url.is_empty() || oauth.client_id.is_empty() {
                        bail!("provider {name} oauth needs token_url and client_id");
                    }
                    if oauth.refresh_token.is_empty() && oauth.access_token.is_none() {
                        bail!("provider {name} oauth needs a refresh_token or access_token");
                    }
                }
                "openai-oauth" => {
                    let oauth = provider.oauth.as_mut().with_context(|| {
                        format!("provider {name} uses auth=openai-oauth but has no oauth block")
                    })?;
                    if oauth.token_url.is_empty() {
                        oauth.token_url = "https://auth.openai.com/oauth/token".into();
                    }
                    if oauth.client_id.is_empty() {
                        oauth.client_id = "app_EMoamEEZ73f0CkXaXp7hrann".into();
                    }
                    if oauth.scope.is_none() {
                        oauth.scope = Some("openid profile email".into());
                    }
                    if oauth.refresh_token.is_empty() && oauth.access_token.is_none() {
                        bail!("provider {name} openai-oauth needs a refresh_token or access_token");
                    }
                }
                other => bail!("provider {name} has unknown auth style {other}"),
            }
        }

        let oauth_cache_path = config
            .oauth_cache_file
            .clone()
            .unwrap_or_else(|| paths.config_dir.join("broker-oauth-cache.json"));
        let oauth_tokens = if oauth_cache_path.exists() {
            ensure_private_file(&oauth_cache_path, "broker oauth cache")?;
            let value = read_secret_json(&oauth_cache_path, key.as_ref())?;
            let file: OAuthCacheFile = serde_json::from_value(value)
                .with_context(|| format!("parsing {}", oauth_cache_path.display()))?;
            file.tokens
        } else {
            HashMap::new()
        };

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
                oauth: Mutex::new(oauth_tokens),
                oauth_file: oauth_cache_path,
                rate: Mutex::new(HashMap::new()),
                rate_limit: config.rate_limit_per_minute,
                provider_limits: config.provider_rate_limits.clone(),
                key,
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
                originator: None,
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
        .route("/v1/requests", get(list_requests))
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

fn rate_limit(state: &BrokerState, host: &str, provider: &str) -> Result<(), BrokerError> {
    let host_limit = state.inner().rate_limit;
    let provider_limit = state
        .inner()
        .provider_limits
        .get(provider)
        .copied()
        .unwrap_or(0);
    if host_limit == 0 && provider_limit == 0 {
        return Ok(());
    }
    let mut windows = state
        .inner()
        .rate
        .lock()
        .map_err(|_| BrokerError::internal("broker rate lock poisoned"))?;
    let now = Instant::now();
    if host_limit > 0 {
        check_rate(&mut windows, host, host_limit, now)?;
    }
    if provider_limit > 0 {
        check_rate(
            &mut windows,
            &format!("{host}|{provider}"),
            provider_limit,
            now,
        )?;
    }
    Ok(())
}

fn check_rate(
    windows: &mut HashMap<String, RateWindow>,
    key: &str,
    limit: u32,
    now: Instant,
) -> Result<(), BrokerError> {
    let window = windows.entry(key.to_owned()).or_insert(RateWindow {
        start: now,
        count: 0,
    });
    if now.duration_since(window.start) >= Duration::from_secs(60) {
        window.start = now;
        window.count = 0;
    }
    window.count += 1;
    if window.count > limit {
        return Err(BrokerError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "broker rate limit exceeded",
        ));
    }
    Ok(())
}

fn audit(
    state: &BrokerState,
    host: &str,
    provider: &str,
    model: Option<&str>,
    status: StatusCode,
    started: Instant,
) {
    let _ = state.inner().store.create_broker_request(
        host,
        provider,
        model,
        status.as_u16() as i64,
        started.elapsed().as_millis() as i64,
    );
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

async fn list_requests(
    State(state): State<BrokerState>,
    headers: HeaderMap,
) -> Result<Json<Value>, BrokerError> {
    admin(&state, &headers)?;
    let requests = state
        .inner()
        .store
        .list_broker_requests(200)
        .map_err(|error| BrokerError::internal(error.to_string()))?;
    Ok(Json(json!({ "requests": requests })))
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
    let started = Instant::now();
    rate_limit(&state, &host.name, provider_name)?;
    if let Some(allowed) = &host.providers {
        if !allowed.iter().any(|name| name == provider_name) {
            audit(
                &state,
                &host.name,
                provider_name,
                None,
                StatusCode::FORBIDDEN,
                started,
            );
            return Err(BrokerError::forbidden(
                "host is not allowed to use this provider",
            ));
        }
    }

    let (parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, MAX_PROXY_BODY)
        .await
        .map_err(|error| BrokerError::new(StatusCode::BAD_REQUEST, error.to_string()))?;
    let model = request_model(&body);

    if let Some(allowed) = &host.models {
        if let Some(model) = &model {
            if !allowed.iter().any(|name| name == model) {
                audit(
                    &state,
                    &host.name,
                    provider_name,
                    Some(model),
                    StatusCode::FORBIDDEN,
                    started,
                );
                return Err(BrokerError::forbidden(format!(
                    "host is not allowed to use model {model}"
                )));
            }
        }
    }
    if let Some(allowed) = &provider.models {
        if let Some(model) = &model {
            if !allowed.iter().any(|name| name == model) {
                audit(
                    &state,
                    &host.name,
                    provider_name,
                    Some(model),
                    StatusCode::FORBIDDEN,
                    started,
                );
                return Err(BrokerError::forbidden(format!(
                    "provider does not allow model {model}"
                )));
            }
        }
    }

    if path_is_suspicious(tail) {
        audit(
            &state,
            &host.name,
            provider_name,
            model.as_deref(),
            StatusCode::BAD_REQUEST,
            started,
        );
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
    if let Err(error) = apply_provider_auth(&mut headers, &state, provider_name, provider).await {
        audit(
            &state,
            &host.name,
            provider_name,
            model.as_deref(),
            error.status,
            started,
        );
        return Err(error);
    }
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));

    let method = match reqwest::Method::from_bytes(parts.method.as_str().as_bytes()) {
        Ok(method) => method,
        Err(error) => {
            audit(
                &state,
                &host.name,
                provider_name,
                model.as_deref(),
                StatusCode::BAD_REQUEST,
                started,
            );
            return Err(BrokerError::bad_request(error.to_string()));
        }
    };
    let upstream = match state
        .inner()
        .client
        .request(method, &url)
        .headers(headers)
        .body(body.to_vec())
        .send()
        .await
    {
        Ok(upstream) => upstream,
        Err(error) => {
            audit(
                &state,
                &host.name,
                provider_name,
                model.as_deref(),
                StatusCode::BAD_GATEWAY,
                started,
            );
            return Err(BrokerError::unavailable(format!(
                "upstream request failed: {error}"
            )));
        }
    };

    let upstream_status = upstream.status();
    let status = StatusCode::from_u16(upstream_status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    audit(
        &state,
        &host.name,
        provider_name,
        model.as_deref(),
        status,
        started,
    );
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

fn path_is_suspicious(tail: &str) -> bool {
    let lower = tail.to_ascii_lowercase();
    tail.split('/').any(|segment| segment == "..")
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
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

async fn apply_provider_auth(
    headers: &mut HeaderMap,
    state: &BrokerState,
    name: &str,
    provider: &ProviderConfig,
) -> Result<(), BrokerError> {
    match provider.auth.as_str() {
        "bearer" => {
            insert_header(
                headers,
                AUTHORIZATION,
                format!(
                    "Bearer {}",
                    provider
                        .credential
                        .as_deref()
                        .ok_or_else(|| BrokerError::internal("provider has no credential"))?
                ),
            )?;
        }
        "x-api-key" => {
            insert_header(
                headers,
                HeaderName::from_static("x-api-key"),
                provider
                    .credential
                    .clone()
                    .ok_or_else(|| BrokerError::internal("provider has no credential"))?,
            )?;
        }
        "oauth" => {
            let token = oauth_access_token(state, name, provider).await?;
            insert_header(
                headers,
                AUTHORIZATION,
                format!(
                    "Bearer {}",
                    token
                        .access_token
                        .as_deref()
                        .ok_or_else(|| BrokerError::internal("oauth cache has no access token"))?
                ),
            )?;
        }
        "openai-oauth" => {
            let token = oauth_access_token(state, name, provider).await?;
            insert_header(
                headers,
                AUTHORIZATION,
                format!(
                    "Bearer {}",
                    token
                        .access_token
                        .as_deref()
                        .ok_or_else(|| BrokerError::internal("oauth cache has no access token"))?
                ),
            )?;
            let account_id = token.account_id.as_deref().ok_or_else(|| {
                BrokerError::unavailable(
                    "OpenAI OAuth token has no chatgpt_account_id; re-authenticate the provider",
                )
            })?;
            insert_header(
                headers,
                HeaderName::from_static("chatgpt-account-id"),
                account_id.to_owned(),
            )?;
            insert_header(
                headers,
                HeaderName::from_static("openai-beta"),
                "responses=experimental".into(),
            )?;
            if !headers.contains_key("originator") {
                insert_header(
                    headers,
                    HeaderName::from_static("originator"),
                    provider
                        .originator
                        .clone()
                        .unwrap_or_else(|| "codex_cli_rs".into()),
                )?;
            }
            if !headers.contains_key("session_id") {
                insert_header(
                    headers,
                    HeaderName::from_static("session_id"),
                    Uuid::new_v4().to_string(),
                )?;
            }
        }
        _ => return Err(BrokerError::internal("unsupported provider auth style")),
    }
    Ok(())
}

fn insert_header(
    headers: &mut HeaderMap,
    name: HeaderName,
    value: String,
) -> Result<(), BrokerError> {
    let value = HeaderValue::from_str(&value)
        .map_err(|_| BrokerError::internal("provider credential has invalid header characters"))?;
    headers.insert(name, value);
    Ok(())
}

async fn oauth_access_token(
    state: &BrokerState,
    name: &str,
    provider: &ProviderConfig,
) -> Result<TokenState, BrokerError> {
    let oauth = provider
        .oauth
        .as_ref()
        .ok_or_else(|| BrokerError::internal("provider has no oauth block"))?;

    let cached = state
        .inner()
        .oauth
        .lock()
        .ok()
        .and_then(|cache| cache.get(name).cloned());
    if let Some(token) = &cached {
        if token
            .expires_at
            .is_some_and(|expires| expires > Utc::now().timestamp() + 60)
        {
            let mut token = token.clone();
            if token.account_id.is_none() {
                token.account_id = token
                    .access_token
                    .as_deref()
                    .and_then(openai_account_id)
                    .or_else(|| token.id_token.as_deref().and_then(openai_account_id))
                    .or_else(|| oauth.account_id.clone());
            }
            return Ok(token);
        }
    }

    let access = cached
        .as_ref()
        .and_then(|token| token.access_token.clone())
        .or_else(|| oauth.access_token.clone());
    let expires = cached
        .as_ref()
        .and_then(|token| token.expires_at)
        .or(oauth.expires_at);
    if let (Some(access), Some(expires)) = (&access, expires) {
        if expires > Utc::now().timestamp() + 60 {
            return Ok(TokenState {
                access_token: Some(access.clone()),
                refresh_token: cached
                    .as_ref()
                    .and_then(|token| token.refresh_token.clone())
                    .or_else(|| {
                        (!oauth.refresh_token.is_empty()).then(|| oauth.refresh_token.clone())
                    }),
                account_id: cached
                    .as_ref()
                    .and_then(|token| token.account_id.clone())
                    .or_else(|| oauth.account_id.clone()),
                ..TokenState::default()
            });
        }
    }

    let refresh_token = cached
        .as_ref()
        .and_then(|token| token.refresh_token.clone())
        .or_else(|| (!oauth.refresh_token.is_empty()).then(|| oauth.refresh_token.clone()))
        .ok_or_else(|| BrokerError::unavailable("oauth refresh token is not available"))?;

    let value = if provider.auth == "openai-oauth" {
        refresh_openai(state, oauth, &refresh_token).await?
    } else {
        refresh_oauth2(state, oauth, &refresh_token).await?
    };
    let access = value
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| BrokerError::unavailable("oauth response has no access_token"))?
        .to_owned();
    let new_refresh = value
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or(Some(refresh_token));
    let id_token = value
        .get("id_token")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let account_id = value
        .get("account_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| openai_account_id(&access))
        .or_else(|| id_token.as_deref().and_then(openai_account_id))
        .or_else(|| oauth.account_id.clone());
    let expires_in = value
        .get("expires_in")
        .and_then(Value::as_u64)
        .unwrap_or(3600);
    let token = TokenState {
        access_token: Some(access),
        refresh_token: new_refresh,
        id_token,
        account_id,
        expires_at: Some(Utc::now().timestamp() + expires_in as i64),
    };
    if let Ok(mut cache) = state.inner().oauth.lock() {
        cache.insert(name.to_owned(), token.clone());
    }
    persist_oauth_cache(state)?;
    Ok(token)
}

async fn refresh_openai(
    state: &BrokerState,
    oauth: &OAuthConfig,
    refresh_token: &str,
) -> Result<Value, BrokerError> {
    let scope = oauth
        .scope
        .as_deref()
        .unwrap_or("openid profile email")
        .to_owned();
    let body = json!({
        "client_id": oauth.client_id,
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "scope": scope,
    });
    let response = state
        .inner()
        .client
        .post(&oauth.token_url)
        .json(&body)
        .send()
        .await
        .map_err(|error| {
            BrokerError::unavailable(format!("openai oauth refresh failed: {error}"))
        })?;
    let status = response.status();
    if status.is_success() {
        return response
            .json()
            .await
            .map_err(|error| BrokerError::unavailable(format!("openai oauth response: {error}")));
    }
    // Some deployments expect a form body. Retry once on a client/schema error.
    if status == StatusCode::BAD_REQUEST || status == StatusCode::UNSUPPORTED_MEDIA_TYPE {
        let form = [
            ("client_id", oauth.client_id.as_str()),
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("scope", scope.as_str()),
        ];
        let response = state
            .inner()
            .client
            .post(&oauth.token_url)
            .form(&form)
            .send()
            .await
            .map_err(|error| {
                BrokerError::unavailable(format!("openai oauth form refresh failed: {error}"))
            })?;
        let retry_status = response.status();
        if retry_status.is_success() {
            return response.json().await.map_err(|error| {
                BrokerError::unavailable(format!("openai oauth form response: {error}"))
            });
        }
        let body = response.text().await.unwrap_or_default();
        return Err(BrokerError::unavailable(format!(
            "openai oauth refresh returned {retry_status}: {body}"
        )));
    }
    let body = response.text().await.unwrap_or_default();
    Err(BrokerError::unavailable(format!(
        "openai oauth refresh returned {status}: {body}"
    )))
}

async fn refresh_oauth2(
    state: &BrokerState,
    oauth: &OAuthConfig,
    refresh_token: &str,
) -> Result<Value, BrokerError> {
    let mut form = vec![
        ("grant_type".to_string(), "refresh_token".to_string()),
        ("refresh_token".to_string(), refresh_token.to_owned()),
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
    Ok(value)
}

fn openai_account_id(token: &str) -> Option<String> {
    use base64::Engine;
    let payload = token.split('.').nth(1)?.trim_end_matches('=');
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let claims: Value = serde_json::from_slice(&bytes).ok()?;
    claims
        .get("https://api.openai.com/auth")
        .and_then(|auth| auth.get("chatgpt_account_id"))
        .and_then(Value::as_str)
        .or_else(|| claims.get("chatgpt_account_id").and_then(Value::as_str))
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn persist_oauth_cache(state: &BrokerState) -> Result<(), BrokerError> {
    let tokens = state
        .inner()
        .oauth
        .lock()
        .map_err(|_| BrokerError::internal("oauth cache lock poisoned"))?
        .clone();
    write_secret_json(
        &state.inner().oauth_file,
        &serde_json::to_value(OAuthCacheFile { tokens })
            .map_err(|error| BrokerError::internal(error.to_string()))?,
        state.inner().key.as_ref(),
    )
    .map_err(|error| BrokerError::internal(error.to_string()))?;
    Ok(())
}

fn load_key(path: &Path) -> anyhow::Result<SecretKey> {
    ensure_private_file(path, "broker encryption key")?;
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))?
        .trim()
        .to_owned();
    let bytes = if text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        (0..64)
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16))
            .collect::<Result<Vec<_>, _>>()?
    } else {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(&text)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&text))
            .context("broker encryption key must be hex or base64")?
    };
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("broker encryption key must be 32 bytes"))
}

fn read_secret_json(path: &Path, key: Option<&SecretKey>) -> anyhow::Result<Value> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let json = if bytes.starts_with(ENC_MAGIC) {
        let key = key.ok_or_else(|| {
            anyhow::anyhow!(
                "{} is encrypted but broker.encryption_key_file is not set",
                path.display()
            )
        })?;
        decrypt(&bytes[ENC_MAGIC.len()..], key)?
    } else {
        bytes
    };
    serde_json::from_slice(&json).with_context(|| format!("parsing {}", path.display()))
}

fn write_secret_json(path: &Path, value: &Value, key: Option<&SecretKey>) -> anyhow::Result<()> {
    let json = serde_json::to_vec_pretty(value)?;
    let bytes = match key {
        Some(key) => encrypt(&json, key)?,
        None => json,
    };
    let temp = path.with_extension("json.tmp");
    std::fs::write(&temp, bytes).with_context(|| format!("writing {}", temp.display()))?;
    set_private(&temp)?;
    std::fs::rename(&temp, path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

fn encrypt(data: &[u8], key: &SecretKey) -> anyhow::Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid key"))?;
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), data)
        .map_err(|_| anyhow::anyhow!("encrypting broker secret"))?;
    let mut output = ENC_MAGIC.to_vec();
    output.extend_from_slice(&nonce);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

fn decrypt(data: &[u8], key: &SecretKey) -> anyhow::Result<Vec<u8>> {
    if data.len() < 12 {
        bail!("encrypted broker secret is truncated");
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid key"))?;
    cipher
        .decrypt(Nonce::from_slice(&data[..12]), &data[12..])
        .map_err(|_| anyhow::anyhow!("decrypting broker secret"))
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
    struct Captured {
        authorization: Arc<Mutex<String>>,
        account_id: Arc<Mutex<String>>,
        openai_beta: Arc<Mutex<String>>,
        originator: Arc<Mutex<String>>,
        refreshes: Arc<Mutex<u32>>,
    }

    #[derive(Clone)]
    struct MockState {
        captured: Captured,
        jwt: String,
    }

    fn capture(headers: &HeaderMap, name: &'static str) -> String {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    }

    async fn mock_chat(
        AxumState(state): AxumState<MockState>,
        headers: HeaderMap,
    ) -> AxumJson<Value> {
        *state.captured.authorization.lock().expect("capture lock") =
            capture(&headers, AUTHORIZATION.as_str());
        AxumJson(json!({ "ok": true }))
    }

    async fn mock_responses(
        AxumState(state): AxumState<MockState>,
        headers: HeaderMap,
    ) -> AxumJson<Value> {
        *state.captured.authorization.lock().expect("capture lock") =
            capture(&headers, AUTHORIZATION.as_str());
        *state.captured.account_id.lock().expect("capture lock") =
            capture(&headers, "chatgpt-account-id");
        *state.captured.openai_beta.lock().expect("capture lock") =
            capture(&headers, "openai-beta");
        *state.captured.originator.lock().expect("capture lock") = capture(&headers, "originator");
        AxumJson(json!({ "ok": true }))
    }

    async fn mock_token(AxumState(state): AxumState<MockState>) -> AxumJson<Value> {
        *state.captured.refreshes.lock().expect("capture lock") += 1;
        AxumJson(json!({
            "access_token": state.jwt,
            "refresh_token": "rotated-refresh",
            "id_token": state.jwt,
            "expires_in": 3600,
        }))
    }

    fn test_jwt() -> String {
        use base64::Engine;
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "https://api.openai.com/auth": { "chatgpt_account_id": "acct-123" }
            }))
            .expect("claims"),
        );
        format!("{header}.{payload}.sig")
    }

    fn write_private(path: &Path, value: &Value) {
        std::fs::write(path, serde_json::to_vec_pretty(value).expect("json")).expect("write");
        set_private(path).expect("chmod");
    }

    #[tokio::test]
    async fn proxy_injects_credentials_openai_oauth_and_enforces_policy() {
        let dir = std::env::temp_dir().join(format!("kongchi-broker-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create dir");
        let hosts_path = dir.join("hosts.json");
        let providers_path = dir.join("providers.json");
        let oauth_cache_path = dir.join("oauth-cache.json");

        let jwt = test_jwt();
        let mock_state = MockState {
            captured: Captured::default(),
            jwt: jwt.clone(),
        };
        let captured = mock_state.captured.clone();
        let upstream_app = Router::new()
            .route("/chat/completions", post(mock_chat))
            .route("/responses", post(mock_responses))
            .route("/oauth/token", post(mock_token))
            .with_state(mock_state);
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
                        "providers": ["deepseek", "openai"],
                        "models": ["deepseek-flash", "gpt-5-codex"]
                    },
                    {
                        "name": "host-b",
                        "token": "host-b-token",
                        "enabled": true,
                        "providers": ["deepseek"]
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
                    },
                    "openai": {
                        "upstream": format!("http://{upstream}"),
                        "auth": "openai-oauth",
                        "models": ["gpt-5-codex"],
                        "oauth": {
                            "token_url": format!("http://{upstream}/oauth/token"),
                            "client_id": "test-client",
                            "refresh_token": "initial-refresh"
                        }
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
            oauth_cache_file: Some(oauth_cache_path.clone()),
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
        assert_eq!(
            *captured.authorization.lock().expect("capture lock"),
            "Bearer real-key"
        );

        let openai = client
            .post(format!("{base}/proxy/openai/responses"))
            .bearer_auth("host-token")
            .json(&json!({ "model": "gpt-5-codex", "input": [] }))
            .send()
            .await
            .expect("openai oauth request");
        assert!(openai.status().is_success());
        assert_eq!(
            *captured.authorization.lock().expect("capture lock"),
            format!("Bearer {jwt}")
        );
        assert_eq!(
            *captured.account_id.lock().expect("capture lock"),
            "acct-123"
        );
        assert_eq!(
            *captured.openai_beta.lock().expect("capture lock"),
            "responses=experimental"
        );
        assert_eq!(
            *captured.originator.lock().expect("capture lock"),
            "codex_cli_rs"
        );
        assert_eq!(*captured.refreshes.lock().expect("capture lock"), 1);

        let cache: OAuthCacheFile =
            serde_json::from_str(&std::fs::read_to_string(&oauth_cache_path).expect("oauth cache"))
                .expect("parse cache");
        let token = cache.tokens.get("openai").expect("openai token");
        assert_eq!(token.refresh_token.as_deref(), Some("rotated-refresh"));
        assert_eq!(token.account_id.as_deref(), Some("acct-123"));

        let _ = client
            .post(format!("{base}/proxy/openai/responses"))
            .bearer_auth("host-token")
            .json(&json!({ "model": "gpt-5-codex", "input": [] }))
            .send()
            .await
            .expect("second openai request");
        assert_eq!(*captured.refreshes.lock().expect("capture lock"), 1);

        let bad_token = client
            .post(format!("{base}/proxy/deepseek/chat/completions"))
            .bearer_auth("bad-token")
            .json(&json!({ "model": "deepseek-flash" }))
            .send()
            .await
            .expect("bad token");
        assert_eq!(bad_token.status(), StatusCode::UNAUTHORIZED);

        let non_admin = client
            .post(format!("{base}/v1/hosts/host-a/disable"))
            .bearer_auth("host-token")
            .send()
            .await
            .expect("non-admin");
        assert_eq!(non_admin.status(), StatusCode::FORBIDDEN);

        let provider_denied = client
            .post(format!("{base}/proxy/openai/responses"))
            .bearer_auth("host-b-token")
            .json(&json!({ "model": "gpt-5-codex" }))
            .send()
            .await
            .expect("provider denial");
        assert_eq!(provider_denied.status(), StatusCode::FORBIDDEN);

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

        let audit = client
            .get(format!("{base}/v1/requests"))
            .bearer_auth("admin-token")
            .send()
            .await
            .expect("audit");
        assert!(audit.status().is_success());
        let audit: Value = audit.json().await.expect("audit json");
        assert!(audit["requests"]
            .as_array()
            .is_some_and(|requests| !requests.is_empty()));

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_path_tricks() {
        assert!(path_is_suspicious("../admin"));
        assert!(path_is_suspicious("%2e%2e/admin"));
        assert!(path_is_suspicious("%2Fadmin"));
        assert!(path_is_suspicious("%5cadmin"));
        assert!(!path_is_suspicious("v1/responses"));
        assert!(!path_is_suspicious("chat/completions"));
    }

    #[test]
    fn rate_limits_enforce_per_window() {
        let mut windows = HashMap::new();
        let now = Instant::now();
        check_rate(&mut windows, "host|provider", 2, now).expect("first");
        check_rate(&mut windows, "host|provider", 2, now).expect("second");
        assert!(check_rate(&mut windows, "host|provider", 2, now).is_err());
        check_rate(
            &mut windows,
            "host|provider",
            2,
            now + Duration::from_secs(61),
        )
        .expect("new window");
    }

    #[test]
    fn encrypts_broker_json() {
        let dir = std::env::temp_dir().join(format!("kongchi-broker-enc-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create dir");
        let key_path = dir.join("key");
        std::fs::write(&key_path, "11".repeat(32)).expect("key");
        set_private(&key_path).expect("chmod key");
        let source = dir.join("providers.json");
        let output = dir.join("providers.json.enc");
        let value = json!({ "providers": { "deepseek": { "upstream": "https://example" } } });
        std::fs::write(&source, serde_json::to_vec(&value).unwrap()).expect("source");
        encrypt_file(&source, &key_path, &output).expect("encrypt");
        let bytes = std::fs::read(&output).expect("read encrypted");
        assert!(bytes.starts_with(ENC_MAGIC));
        let key = load_key(&key_path).expect("load key");
        let decrypted = read_secret_json(&output, Some(&key)).expect("decrypt");
        assert_eq!(decrypted, value);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
