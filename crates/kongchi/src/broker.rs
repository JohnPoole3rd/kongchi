//! Local credential broker: host-scoped HTTP proxy for provider APIs.
//!
//! Hosts point their provider `baseURL` at `/proxy/<provider>`. The broker
//! identifies the host from the bearer token OpenCode sends as its API key,
//! checks the host's provider/model policy, injects the real provider
//! credential or OAuth access token, and forwards the request. Responses,
//! including SSE streams, are streamed back unchanged.
//!
//! This is the only supported path for hosts to reach a model provider. There
//! is no token-vending lease mode; the sole exception is the developer-only
//! `kongchi host config --auth-from-default` fallback.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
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
use axum::routing::{any, get, post};
use axum::{Json, Router};
use chrono::Utc;
use kongchi_core::{BrokerConfig, Paths};
use kongchi_store::Store;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use uuid::Uuid;

const MAX_PROXY_BODY: usize = 32 * 1024 * 1024;
const MAX_MODEL_LEN: usize = 200;
/// Maximum number of broker requests kept for the console history.
pub const MAX_REQUEST_HISTORY: usize = 200;
const ALLOWED_METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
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
    /// Optional repository binding used to attribute proxied requests when the
    /// caller cannot send `x-kongchi-repo` (for example a per-repo host).
    #[serde(default)]
    repo: Option<String>,
}

fn default_true() -> bool {
    true
}

fn validate_host_name(name: &str) -> anyhow::Result<&str> {
    let name = name.trim();
    if name.is_empty() || name.len() > 64 {
        bail!("host name must be 1-64 characters");
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("host name may only contain letters, digits, '.', '_', and '-'");
    }
    Ok(name)
}

#[derive(Debug, Deserialize)]
struct HostsFile {
    #[serde(default)]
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
            validate_host_name(&entry.name)?;
            if entry.token.trim().is_empty() {
                bail!("host entries need a non-empty token");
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

    fn persist_entries(&self, entries: &HashMap<String, HostEntry>) -> anyhow::Result<()> {
        let mut values: Vec<_> = entries.values().cloned().collect();
        values.sort_by(|a, b| a.name.cmp(&b.name));
        write_secret_json(&self.file, &json!({ "hosts": values }), self.key.as_ref())
    }

    fn commit(&mut self, next: HashMap<String, HostEntry>) -> anyhow::Result<()> {
        self.persist_entries(&next)?;
        self.tokens = next
            .iter()
            .map(|(name, entry)| (entry.token.clone(), name.clone()))
            .collect();
        self.entries = next;
        Ok(())
    }

    fn set_enabled(&mut self, name: &str, enabled: bool) -> anyhow::Result<()> {
        let mut next = self.entries.clone();
        let entry = next
            .get_mut(name)
            .with_context(|| format!("host {name} not found"))?;
        entry.enabled = enabled;
        self.commit(next)
    }

    fn rotate(&mut self, name: &str) -> anyhow::Result<String> {
        let mut next = self.entries.clone();
        let entry = next
            .get_mut(name)
            .with_context(|| format!("host {name} not found"))?;
        let token = Uuid::new_v4().simple().to_string();
        entry.token = token.clone();
        self.commit(next)?;
        Ok(token)
    }

    fn set_providers(&mut self, name: &str, providers: Vec<String>) -> anyhow::Result<()> {
        let mut next = self.entries.clone();
        let entry = next
            .get_mut(name)
            .with_context(|| format!("host {name} not found"))?;
        entry.providers = Some(providers);
        self.commit(next)
    }

    fn create(
        &mut self,
        name: &str,
        providers: Option<Vec<String>>,
        models: Option<Vec<String>>,
        repo: Option<&str>,
    ) -> anyhow::Result<String> {
        let name = validate_host_name(name)?;
        if self.entries.contains_key(name) {
            bail!("host {name} already exists");
        }
        let mut next = self.entries.clone();
        let token = Uuid::new_v4().simple().to_string();
        next.insert(
            name.to_owned(),
            HostEntry {
                name: name.to_owned(),
                token: token.clone(),
                enabled: true,
                providers,
                models,
                admin: false,
                repo: repo.map(str::to_owned),
            },
        );
        self.commit(next)?;
        Ok(token)
    }

    fn remove(&mut self, name: &str) -> anyhow::Result<()> {
        let mut next = self.entries.clone();
        next.remove(name)
            .with_context(|| format!("host {name} not found"))?;
        self.commit(next)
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
                    "repo": entry.repo,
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
    #[serde(default)]
    providers: HashMap<String, ProviderConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderConfig {
    pub upstream: String,
    #[serde(default = "default_auth_style")]
    pub auth: String,
    #[serde(default)]
    pub credential: Option<String>,
    #[serde(default)]
    pub oauth: Option<OAuthConfig>,
    #[serde(default)]
    pub models: Option<Vec<String>>,
    /// OpenAI Codex originator header. Defaults to `codex_cli_rs`.
    #[serde(default)]
    pub originator: Option<String>,
}

fn default_auth_style() -> String {
    "bearer".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthConfig {
    #[serde(default)]
    pub token_url: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default)]
    pub refresh_token: String,
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default = "default_oauth_style")]
    pub auth_style: String,
    /// Optional account/tenant ID for providers that need it.
    #[serde(default)]
    pub account_id: Option<String>,
}

fn default_oauth_style() -> String {
    "body".into()
}

impl Default for OAuthConfig {
    fn default() -> Self {
        Self {
            token_url: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            refresh_token: String::new(),
            access_token: None,
            expires_at: None,
            scope: None,
            auth_style: "body".into(),
            account_id: None,
        }
    }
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
    /// Fingerprint of the provider config this token was refreshed for.
    #[serde(default)]
    fingerprint: Option<String>,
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

#[derive(Debug, Default, serde::Deserialize)]
struct HostRepoUpdate {
    #[serde(default)]
    repo: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BrokerRequestRecord {
    /// Random correlation id; never the caller credential or host token.
    pub id: String,
    /// RFC 3339 timestamp, newest records first. The alias `created_at` stays
    /// for older console clients.
    pub timestamp: String,
    pub method: String,
    /// Path only: query strings are excluded because they can carry secrets.
    pub route: String,
    pub status: i64,
    pub duration_ms: i64,
    /// Repository attributed from a validated caller header, a bound host's
    /// generated proxy path, or the single registered repository. Absent when
    /// the request cannot be attributed without guessing.
    pub repo: Option<String>,
    // Compatibility fields retained for the broker `/v1/requests` API.
    pub host: String,
    pub provider: String,
    pub model: Option<String>,
    pub latency_ms: i64,
    pub created_at: String,
}

#[derive(Clone)]
pub struct BrokerState {
    inner: Arc<BrokerInner>,
}

struct BrokerInner {
    store: Arc<Store>,
    hosts: Mutex<HostTable>,
    providers: RwLock<HashMap<String, ProviderConfig>>,
    providers_file: PathBuf,
    providers_write: Mutex<()>,
    oauth: Mutex<HashMap<String, TokenState>>,
    oauth_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    oauth_persist: Mutex<()>,
    oauth_file: PathBuf,
    rate: Mutex<HashMap<String, RateWindow>>,
    history: Mutex<VecDeque<BrokerRequestRecord>>,
    rate_limit: u32,
    provider_limits: HashMap<String, u32>,
    key: Option<SecretKey>,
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
) -> anyhow::Result<(SocketAddr, BrokerState)> {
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
            let serve_state = state.clone();
            tokio::spawn(async move {
                if let Err(error) = axum::serve(listener, app(serve_state)).await {
                    tracing::error!(error = %error, "credential broker stopped");
                }
            });
            return Ok((SocketAddr::from(([0, 0, 0, 0], 0)), state));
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

    let mut state = BrokerState::load(config, paths, store)?;
    match (&config.tls_cert_file, &config.tls_key_file) {
        (Some(cert), Some(key)) => {
            let tls = build_tls(cert, key, config.tls_client_ca_file.as_deref())?;
            tracing::info!(address = %bind, "credential broker listening (TLS)");
            let serve_state = state.clone();
            tokio::spawn(async move {
                if let Err(error) = axum_server::bind_rustls(bind, tls)
                    .serve(app(serve_state).into_make_service())
                    .await
                {
                    tracing::error!(error = %error, "credential broker stopped");
                }
            });
            Ok((bind, state))
        }
        (None, None) => {
            let listener = TcpListener::bind(bind)
                .await
                .with_context(|| format!("binding broker {bind}"))?;
            let local = listener.local_addr().context("reading broker address")?;
            // A dynamic bind (`:0`) is common for disposable daemons. The
            // generated host profile must point at the actual port, not :0.
            if config.public_url.is_none() {
                state.set_public_url(format!("http://{local}"));
            }
            tracing::info!(address = %local, "credential broker listening");
            let serve_state = state.clone();
            tokio::spawn(async move {
                if let Err(error) = axum::serve(listener, app(serve_state)).await {
                    tracing::error!(error = %error, "credential broker stopped");
                }
            });
            Ok((local, state))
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
        if roots.is_empty() {
            bail!("{} contains no client CA certificates", ca.display());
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
    pub(crate) fn load(
        config: &BrokerConfig,
        paths: &Paths,
        store: Arc<Store>,
    ) -> anyhow::Result<Self> {
        let hosts_path = config
            .hosts_file
            .clone()
            .unwrap_or_else(|| paths.config_dir.join("broker-hosts.json"));
        let key = config
            .encryption_key_file
            .as_ref()
            .map(|path| load_key(path))
            .transpose()?;
        if !hosts_path.exists() {
            // The broker is always on; start with an empty host table so a
            // fresh install can boot and manage hosts from the console.
            write_secret_json(&hosts_path, &json!({ "hosts": [] }), key.as_ref())?;
        }
        ensure_private_file(&hosts_path, "broker hosts")?;
        let hosts = HostTable::load(&hosts_path, key)?;

        let providers_path = config
            .providers_file
            .clone()
            .unwrap_or_else(|| paths.config_dir.join("broker-providers.json"));

        let mut providers = if providers_path.exists() {
            ensure_private_file(&providers_path, "broker providers")?;
            let value = read_secret_json(&providers_path, key.as_ref())?;
            let file: ProvidersFile = serde_json::from_value(value)
                .with_context(|| format!("parsing {}", providers_path.display()))?;
            file.providers
        } else {
            HashMap::new()
        };
        for (name, provider) in providers.iter_mut() {
            normalize_provider(name, provider)?;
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
                providers: RwLock::new(providers),
                providers_file: providers_path.clone(),
                providers_write: Mutex::new(()),
                oauth: Mutex::new(oauth_tokens),
                oauth_locks: Mutex::new(HashMap::new()),
                oauth_persist: Mutex::new(()),
                oauth_file: oauth_cache_path,
                rate: Mutex::new(HashMap::new()),
                history: Mutex::new(VecDeque::new()),
                rate_limit: config.rate_limit_per_minute,
                provider_limits: config.provider_rate_limits.clone(),
                key,
                admin_token: config.admin_token.clone(),
                public_url,
                client,
            }),
        })
    }

    fn inner(&self) -> &BrokerInner {
        &self.inner
    }

    pub fn public_hosts(&self) -> anyhow::Result<Vec<Value>> {
        let table = self
            .inner
            .hosts
            .lock()
            .map_err(|_| anyhow::anyhow!("broker host lock poisoned"))?;
        Ok(table.public_hosts())
    }

    /// Newest-first bounded request history for the console. Metadata only.
    pub fn request_history(&self, limit: usize) -> anyhow::Result<Vec<BrokerRequestRecord>> {
        let history = self
            .inner
            .history
            .lock()
            .map_err(|_| anyhow::anyhow!("broker history lock poisoned"))?;
        Ok(history
            .iter()
            .take(limit.clamp(1, MAX_REQUEST_HISTORY))
            .cloned()
            .collect())
    }

    /// Drop in-memory history and return how many records were removed. With a
    /// repo scope only records attributed to that repo are removed; records
    /// without attribution are left alone so another repo's data is not lost.
    pub fn clear_request_history_scoped(&self, repo: Option<&str>) -> anyhow::Result<usize> {
        let mut history = self
            .inner
            .history
            .lock()
            .map_err(|_| anyhow::anyhow!("broker history lock poisoned"))?;
        let before = history.len();
        match repo {
            Some(repo) => history.retain(|record| record.repo.as_deref() != Some(repo)),
            None => history.clear(),
        }
        Ok(before - history.len())
    }

    /// Drop all in-memory history and return how many records were removed.
    pub fn clear_request_history(&self) -> anyhow::Result<usize> {
        self.clear_request_history_scoped(None)
    }

    /// Number of configured proxy providers, used by the diagnostics probe.
    /// The return value is a count only; provider names and credentials stay
    /// inside the broker.
    pub fn provider_count(&self) -> usize {
        self.inner
            .providers
            .read()
            .map(|providers| providers.len())
            .unwrap_or(0)
    }

    pub fn create_host(
        &self,
        name: &str,
        providers: Option<Vec<String>>,
        models: Option<Vec<String>>,
    ) -> anyhow::Result<String> {
        self.create_host_scoped(name, providers, models, None)
    }

    /// Create a host with an optional repository binding. The binding is
    /// validated against repositories the daemon knows about; a host config
    /// generated from a bound host embeds the attribution in the proxy base URL
    /// so the broker can record it even when the client cannot send a header.
    pub fn create_host_scoped(
        &self,
        name: &str,
        providers: Option<Vec<String>>,
        models: Option<Vec<String>>,
        repo: Option<&str>,
    ) -> anyhow::Result<String> {
        let repo = validate_repo_binding(self.inner.store.as_ref(), repo)?;
        if let Some(providers) = &providers {
            let known = self
                .inner
                .providers
                .read()
                .map_err(|_| anyhow::anyhow!("broker provider lock poisoned"))?;
            if let Some(unknown) = providers
                .iter()
                .find(|provider| !known.contains_key(provider.as_str()))
            {
                bail!("unknown provider {unknown}");
            }
        }
        let mut table = self
            .inner
            .hosts
            .lock()
            .map_err(|_| anyhow::anyhow!("broker host lock poisoned"))?;
        table.create(name, providers, models, repo.as_deref())
    }

    /// Rebind a host to a known repository; `None` clears the binding.
    pub fn set_host_repo(&self, name: &str, repo: Option<&str>) -> anyhow::Result<()> {
        let repo = validate_repo_binding(self.inner.store.as_ref(), repo)?;
        let mut table = self
            .inner
            .hosts
            .lock()
            .map_err(|_| anyhow::anyhow!("broker host lock poisoned"))?;
        let mut next = table.entries.clone();
        let entry = next
            .get_mut(name)
            .with_context(|| format!("host {name} not found"))?;
        entry.repo = repo;
        table.commit(next)
    }

    /// Replace the advertised public URL when the broker bound a dynamic port.
    /// This is only valid before the state is cloned into a server task.
    pub fn set_public_url(&mut self, public_url: String) {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.public_url = public_url;
        }
    }

    /// Return the token for a host, creating an unrestricted host if missing.
    /// Used by the daemon's managed OpenCode host.
    pub fn ensure_host(&self, name: &str) -> anyhow::Result<String> {
        let mut table = self
            .inner
            .hosts
            .lock()
            .map_err(|_| anyhow::anyhow!("broker host lock poisoned"))?;
        if let Some(entry) = table.entries.get(name) {
            return Ok(entry.token.clone());
        }
        table.create(name, None, None, None)
    }

    pub fn set_host_enabled(&self, name: &str, enabled: bool) -> anyhow::Result<()> {
        let mut table = self
            .inner
            .hosts
            .lock()
            .map_err(|_| anyhow::anyhow!("broker host lock poisoned"))?;
        table.set_enabled(name, enabled)
    }

    pub fn rotate_host(&self, name: &str) -> anyhow::Result<String> {
        let mut table = self
            .inner
            .hosts
            .lock()
            .map_err(|_| anyhow::anyhow!("broker host lock poisoned"))?;
        table.rotate(name)
    }

    pub fn set_host_providers(&self, name: &str, providers: Vec<String>) -> anyhow::Result<()> {
        let known = self
            .inner
            .providers
            .read()
            .map_err(|_| anyhow::anyhow!("broker provider lock poisoned"))?;
        if let Some(unknown) = providers
            .iter()
            .find(|provider| !known.contains_key(provider.as_str()))
        {
            bail!("unknown provider {unknown}");
        }
        drop(known);
        let mut table = self
            .inner
            .hosts
            .lock()
            .map_err(|_| anyhow::anyhow!("broker host lock poisoned"))?;
        table.set_providers(name, providers)
    }

    pub fn delete_host(&self, name: &str) -> anyhow::Result<()> {
        let mut table = self
            .inner
            .hosts
            .lock()
            .map_err(|_| anyhow::anyhow!("broker host lock poisoned"))?;
        table.remove(name)
    }

    pub fn public_providers(&self) -> anyhow::Result<Vec<Value>> {
        let providers = self
            .inner
            .providers
            .read()
            .map_err(|_| anyhow::anyhow!("broker provider lock poisoned"))?;
        let mut items: Vec<Value> = providers
            .iter()
            .map(|(name, provider)| {
                let oauth = provider.oauth.as_ref().map(|oauth| {
                    json!({
                        "token_url": oauth.token_url,
                        "client_id": oauth.client_id,
                        "has_client_secret": !oauth.client_secret.is_empty(),
                        "has_refresh_token": !oauth.refresh_token.is_empty(),
                        "has_access_token": oauth.access_token.as_deref().is_some_and(|v| !v.is_empty()),
                        "scope": oauth.scope,
                        "auth_style": oauth.auth_style,
                        "account_id": oauth.account_id,
                        "expires_at": oauth.expires_at,
                    })
                });
                json!({
                    "id": name,
                    "upstream": provider.upstream,
                    "auth": provider.auth,
                    "models": provider.models,
                    "originator": provider.originator,
                    "has_credential": provider.credential.as_deref().is_some_and(|v| !v.is_empty()),
                    "oauth": oauth,
                })
            })
            .collect();
        items.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        Ok(items)
    }

    pub fn provider(&self, name: &str) -> Option<ProviderConfig> {
        self.inner
            .providers
            .read()
            .ok()
            .and_then(|providers| providers.get(name).cloned())
    }

    pub fn providers_file(&self) -> &Path {
        &self.inner.providers_file
    }

    pub fn providers_encrypted(&self) -> bool {
        self.inner.key.is_some()
    }

    pub fn host_config_json(&self, name: &str) -> anyhow::Result<Value> {
        let table = self
            .inner
            .hosts
            .lock()
            .map_err(|_| anyhow::anyhow!("broker host lock poisoned"))?;
        let host = table
            .entries
            .get(name)
            .with_context(|| format!("host {name} not found"))?;
        self.host_config_value(host)
    }

    fn host_config_value(&self, host: &HostEntry) -> anyhow::Result<Value> {
        let allowed = host
            .providers
            .as_ref()
            .map(|providers| providers.iter().map(String::as_str).collect::<HashSet<_>>());
        let mut providers = Vec::new();
        let known_repos = known_repo_paths(self.inner.store.as_ref());
        let bound_repo = host
            .repo
            .as_deref()
            .and_then(|repo| match_known_repo(repo, &known_repos));
        let provider_map = self
            .inner
            .providers
            .read()
            .map_err(|_| anyhow::anyhow!("broker provider lock poisoned"))?;
        let mut names: Vec<_> = provider_map.keys().cloned().collect();
        names.sort();
        for name in names {
            if allowed
                .as_ref()
                .is_some_and(|allowed| !allowed.contains(name.as_str()))
            {
                continue;
            }
            let provider = &provider_map[&name];
            let models = match (&provider.models, &host.models) {
                (Some(provider_models), Some(host_models)) => {
                    let allowed: Vec<String> = provider_models
                        .iter()
                        .filter(|model| host_models.contains(model))
                        .cloned()
                        .collect();
                    if allowed.is_empty() {
                        continue;
                    }
                    Some(allowed)
                }
                (provider_models, _) => provider_models.clone(),
            };
            providers.push(json!({
                "id": name,
                "base_url": match &bound_repo {
                    Some(repo) => format!(
                        "{}/proxy/{}/_repo/{}",
                        self.inner.public_url,
                        name,
                        encode_repo_segment(repo)
                    ),
                    None => format!("{}/proxy/{}", self.inner.public_url, name),
                },
                "models": models,
                "repo": bound_repo.clone(),
            }));
        }
        Ok(json!({
            "host": host.name,
            "proxy_base": self.inner.public_url,
            "repo": bound_repo,
            "providers": providers,
        }))
    }

    fn evict_oauth(&self, name: &str) -> anyhow::Result<()> {
        let removed = self
            .inner
            .oauth
            .lock()
            .map_err(|_| anyhow::anyhow!("broker oauth cache lock poisoned"))?
            .remove(name)
            .is_some();
        if let Ok(mut locks) = self.inner.oauth_locks.lock() {
            locks.remove(name);
        }
        if removed {
            persist_oauth_cache(self).map_err(|error| anyhow::anyhow!(error.message))?;
        }
        Ok(())
    }

    pub fn upsert_provider(&self, name: &str, mut provider: ProviderConfig) -> anyhow::Result<()> {
        if name.trim().is_empty() || name.contains('/') {
            bail!("provider name must be a simple identifier");
        }
        normalize_provider(name, &mut provider)?;
        let _guard = self
            .inner
            .providers_write
            .lock()
            .map_err(|_| anyhow::anyhow!("broker provider write lock poisoned"))?;
        let mut next = self
            .inner
            .providers
            .read()
            .map_err(|_| anyhow::anyhow!("broker provider lock poisoned"))?
            .clone();
        next.insert(name.to_owned(), provider);
        write_secret_json(
            &self.inner.providers_file,
            &json!({ "providers": next }),
            self.inner.key.as_ref(),
        )?;
        *self
            .inner
            .providers
            .write()
            .map_err(|_| anyhow::anyhow!("broker provider lock poisoned"))? = next;
        self.evict_oauth(name)?;
        Ok(())
    }

    pub fn remove_provider(&self, name: &str) -> anyhow::Result<bool> {
        let _guard = self
            .inner
            .providers_write
            .lock()
            .map_err(|_| anyhow::anyhow!("broker provider write lock poisoned"))?;
        let mut next = self
            .inner
            .providers
            .read()
            .map_err(|_| anyhow::anyhow!("broker provider lock poisoned"))?
            .clone();
        let removed = next.remove(name).is_some();
        if removed {
            write_secret_json(
                &self.inner.providers_file,
                &json!({ "providers": next }),
                self.inner.key.as_ref(),
            )?;
            *self
                .inner
                .providers
                .write()
                .map_err(|_| anyhow::anyhow!("broker provider lock poisoned"))? = next;
            self.evict_oauth(name)?;
        }
        Ok(removed)
    }
}

fn normalize_provider(name: &str, provider: &mut ProviderConfig) -> anyhow::Result<()> {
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
    validate_provider(name, provider)
}

fn validate_provider(name: &str, provider: &ProviderConfig) -> anyhow::Result<()> {
    let upstream = url::Url::parse(&provider.upstream)
        .with_context(|| format!("provider {name} has an invalid upstream URL"))?;
    validate_remote_url(name, "upstream", &upstream)?;
    if let Some(oauth) = &provider.oauth {
        let token = url::Url::parse(&oauth.token_url)
            .with_context(|| format!("provider {name} has an invalid oauth token_url"))?;
        validate_remote_url(name, "oauth token_url", &token)?;
    }
    if let Some(originator) = &provider.originator {
        HeaderValue::from_str(originator)
            .with_context(|| format!("provider {name} originator has invalid header characters"))?;
    }
    if let Some(credential) = &provider.credential {
        if credential.bytes().any(|byte| byte.is_ascii_control()) {
            bail!("provider {name} credential contains control characters");
        }
    }
    Ok(())
}

fn validate_remote_url(name: &str, field: &str, url: &url::Url) -> anyhow::Result<()> {
    if !url.username().is_empty() || url.password().is_some() {
        bail!("provider {name} {field} must not contain credentials");
    }
    if url.host_str().is_none() {
        bail!("provider {name} {field} needs a host");
    }
    match url.scheme() {
        "https" => Ok(()),
        "http" if is_loopback_host(url) => Ok(()),
        "http" => {
            bail!("provider {name} {field} must use https unless it targets a loopback address")
        }
        other => bail!("provider {name} {field} has unsupported scheme {other}"),
    }
}

fn is_loopback_host(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

fn app(state: BrokerState) -> Router {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/host", get(host_config))
        .route("/v1/hosts", get(list_hosts))
        .route("/v1/hosts/{name}/disable", post(disable_host))
        .route("/v1/hosts/{name}/enable", post(enable_host))
        .route("/v1/hosts/{name}/rotate", post(rotate_host))
        .route("/v1/hosts/{name}/providers", post(set_host_providers))
        .route("/v1/hosts/{name}/repo", post(set_host_repo_endpoint))
        .route("/v1/providers", get(list_providers))
        .route("/v1/requests", get(list_requests).delete(clear_requests))
        .route("/proxy/{provider}", any(proxy))
        .route("/proxy/{provider}/{*rest}", any(proxy))
        .with_state(state)
}

async fn health() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    (!token.is_empty()).then_some(token)
}

fn request_token(headers: &HeaderMap) -> Option<&str> {
    bearer_token(headers)
        .or_else(|| {
            headers
                .get("x-api-key")
                .and_then(|value| value.to_str().ok())
                .map(str::trim)
                .filter(|value| !value.is_empty())
        })
        .or_else(|| {
            headers
                .get("x-kongchi-host-token")
                .and_then(|value| value.to_str().ok())
                .map(str::trim)
                .filter(|value| !value.is_empty())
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
        check_rate(&mut windows, &format!("host:{host}"), host_limit, now)?;
    }
    if provider_limit > 0 {
        check_rate(
            &mut windows,
            &format!("host-provider:{host}|{provider}"),
            provider_limit,
            now,
        )?;
    }
    if windows.len() > 8192 {
        windows.retain(|_, window| now.duration_since(window.start) < Duration::from_secs(120));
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

#[allow(clippy::too_many_arguments)]
fn audit(
    state: &BrokerState,
    host: &str,
    provider: &str,
    model: Option<&str>,
    status: StatusCode,
    started: Instant,
    method: &str,
    route: &str,
    repo: Option<&str>,
) {
    let latency_ms = started.elapsed().as_millis() as i64;
    record_history(
        state, host, provider, model, status, latency_ms, method, route, repo,
    );
    let _ = state.inner().store.create_broker_request(
        host,
        provider,
        model,
        status.as_u16() as i64,
        latency_ms,
    );
}

#[allow(clippy::too_many_arguments)]
fn record_history(
    state: &BrokerState,
    host: &str,
    provider: &str,
    model: Option<&str>,
    status: StatusCode,
    latency_ms: i64,
    method: &str,
    route: &str,
    repo: Option<&str>,
) {
    let created_at = Utc::now().to_rfc3339();
    let entry = BrokerRequestRecord {
        id: format!("evt_{}", Uuid::new_v4().simple()),
        timestamp: created_at.clone(),
        method: method.to_owned(),
        route: route.to_owned(),
        status: status.as_u16() as i64,
        duration_ms: latency_ms,
        repo: repo.map(str::to_owned),
        host: host.to_owned(),
        provider: provider.to_owned(),
        model: model.map(str::to_owned),
        latency_ms,
        created_at,
    };
    if let Ok(mut history) = state.inner().history.lock() {
        history.push_front(entry);
        history.truncate(MAX_REQUEST_HISTORY);
    }
}

#[cfg(test)]
pub(crate) fn record_history_for_test(state: &BrokerState, repo: Option<&str>) {
    record_history(
        state,
        "host-a",
        "deepseek",
        Some("deepseek-flash"),
        StatusCode::OK,
        1,
        "POST",
        "/proxy/deepseek/chat/completions",
        repo,
    );
}

/// Repositories the daemon can attribute a request to: registered repos plus
/// repos referenced by runs. Empty means attribution is not possible.
fn known_repo_paths(store: &Store) -> Vec<String> {
    let mut known = Vec::new();
    if let Ok(repos) = store.list_repos() {
        for repo in repos {
            push_known_repo(&mut known, repo.path);
        }
    }
    if let Ok(runs) = store.list_runs() {
        for run in runs {
            push_known_repo(&mut known, run.repo);
        }
    }
    known.sort();
    known
}

fn push_known_repo(known: &mut Vec<String>, repo: String) {
    if !repo.is_empty() && !known.iter().any(|existing| existing == &repo) {
        known.push(repo);
    }
}

/// Match caller attribution against a known repository. Arbitrary text,
/// control characters, `..` segments, and unknown paths are rejected so a
/// client cannot spoof attribution or persist attacker-chosen labels.
fn match_known_repo(raw: &str, known: &[String]) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 4096 || raw.chars().any(char::is_control) {
        return None;
    }
    if raw.split('/').any(|segment| matches!(segment, "." | "..")) {
        return None;
    }
    if let Some(found) = known.iter().find(|path| path.as_str() == raw) {
        return Some(found.to_string());
    }
    let trimmed = raw.trim_end_matches('/');
    if let Some(found) = known
        .iter()
        .find(|path| path.trim_end_matches('/') == trimmed)
    {
        return Some(found.to_string());
    }
    if let Ok(canonical) = std::fs::canonicalize(raw) {
        let canonical = canonical.to_string_lossy();
        if let Some(found) = known.iter().find(|path| path.as_str() == &*canonical) {
            return Some(found.to_string());
        }
    }
    None
}

fn validate_repo_binding(store: &Store, repo: Option<&str>) -> anyhow::Result<Option<String>> {
    match repo {
        None => Ok(None),
        Some(raw) => {
            let known = known_repo_paths(store);
            match_known_repo(raw, &known)
                .map(Some)
                .ok_or_else(|| anyhow::anyhow!("unknown repository"))
        }
    }
}

fn encode_repo_segment(repo: &str) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::with_capacity(repo.len() * 2);
    for &byte in repo.as_bytes() {
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
}

fn decode_repo_segment(segment: &str) -> Option<String> {
    if segment.is_empty() || segment.len() % 2 != 0 || segment.len() > 8192 {
        return None;
    }
    let mut bytes = Vec::with_capacity(segment.len() / 2);
    for chunk in segment.as_bytes().chunks(2) {
        let text = std::str::from_utf8(chunk).ok()?;
        bytes.push(u8::from_str_radix(text, 16).ok()?);
    }
    let repo = String::from_utf8(bytes).ok()?;
    if repo.chars().any(char::is_control) {
        return None;
    }
    Some(repo)
}

/// A bound host's generated base URL reserves `/_repo/<hex>/` after the
/// provider name. Strip it from the forwarded path and return the raw repo.
fn strip_repo_prefix(tail: &str) -> Result<(Option<String>, &str), BrokerError> {
    let Some(rest) = tail.strip_prefix("_repo/") else {
        return Ok((None, tail));
    };
    let (segment, rest) = rest.split_once('/').unwrap_or((rest, ""));
    let repo = decode_repo_segment(segment)
        .ok_or_else(|| BrokerError::bad_request("invalid repo attribution"))?;
    Ok((Some(repo), rest))
}

fn resolve_proxy_repo(
    state: &BrokerState,
    path_repo: Option<&str>,
    header: Option<Result<String, ()>>,
    host: &HostEntry,
) -> Result<Option<String>, BrokerError> {
    let known = known_repo_paths(state.inner.store.as_ref());
    let header = match header {
        Some(Ok(value)) => Some(value),
        Some(Err(())) => {
            return Err(BrokerError::bad_request("invalid repo attribution"));
        }
        None => None,
    };

    let mut selected: Option<String> = None;
    for candidate in [path_repo.map(str::to_owned), header].into_iter().flatten() {
        let Some(canonical) = match_known_repo(&candidate, &known) else {
            return Err(BrokerError::bad_request("invalid repo attribution"));
        };
        if let Some(existing) = &selected {
            if existing != &canonical {
                return Err(BrokerError::bad_request("conflicting repo attribution"));
            }
        } else {
            selected = Some(canonical);
        }
    }
    if let Some(bound) = host
        .repo
        .as_deref()
        .and_then(|repo| match_known_repo(repo, &known))
    {
        if let Some(existing) = &selected {
            if existing != &bound {
                return Err(BrokerError::bad_request("conflicting repo attribution"));
            }
        } else {
            selected = Some(bound);
        }
    }
    if selected.is_none() && known.len() == 1 {
        selected = known.into_iter().next();
    }
    Ok(selected)
}

fn cleaned_route(provider: &str, tail: &str) -> String {
    if tail.is_empty() {
        format!("/proxy/{provider}")
    } else {
        format!("/proxy/{provider}/{tail}")
    }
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

async fn host_config(
    State(state): State<BrokerState>,
    headers: HeaderMap,
) -> Result<Json<Value>, BrokerError> {
    let host = authenticate(&state, &headers)?;
    let value = state
        .host_config_value(&host)
        .map_err(|error| BrokerError::internal(error.to_string()))?;
    Ok(Json(value))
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
    {
        let providers = state
            .inner()
            .providers
            .read()
            .map_err(|_| BrokerError::internal("broker provider lock poisoned"))?;
        if let Some(unknown) = body
            .providers
            .iter()
            .find(|provider| !providers.contains_key(provider.as_str()))
        {
            return Err(BrokerError::bad_request(format!(
                "unknown provider {unknown}"
            )));
        }
    }
    let mut providers = body.providers.clone();
    providers.sort();
    providers.dedup();
    let mut table = state
        .inner()
        .hosts
        .lock()
        .map_err(|_| BrokerError::internal("broker host lock poisoned"))?;
    table
        .set_providers(&name, providers.clone())
        .map_err(|error| BrokerError::new(StatusCode::NOT_FOUND, error.to_string()))?;
    Ok(Json(json!({ "host": name, "providers": providers })))
}

async fn set_host_repo_endpoint(
    State(state): State<BrokerState>,
    AxumPath(name): AxumPath<String>,
    headers: HeaderMap,
    Json(body): Json<HostRepoUpdate>,
) -> Result<Json<Value>, BrokerError> {
    admin(&state, &headers)?;
    state
        .set_host_repo(&name, body.repo.as_deref())
        .map_err(|error| BrokerError::bad_request(error.to_string()))?;
    Ok(Json(json!({ "host": name, "repo": body.repo })))
}

async fn list_providers(
    State(state): State<BrokerState>,
    headers: HeaderMap,
) -> Result<Json<Value>, BrokerError> {
    admin(&state, &headers)?;
    let provider_map = state
        .inner()
        .providers
        .read()
        .map_err(|_| BrokerError::internal("broker provider lock poisoned"))?;
    let mut providers: Vec<_> = provider_map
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
        .request_history(MAX_REQUEST_HISTORY)
        .map_err(|error| BrokerError::internal(error.to_string()))?;
    Ok(Json(json!({
        "requests": requests,
        "cap": MAX_REQUEST_HISTORY,
        "redacted": true,
    })))
}

async fn clear_requests(
    State(state): State<BrokerState>,
    headers: HeaderMap,
) -> Result<Json<Value>, BrokerError> {
    admin(&state, &headers)?;
    let cleared = state
        .clear_request_history()
        .map_err(|error| BrokerError::internal(error.to_string()))?;
    Ok(Json(json!({ "cleared": cleared })))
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
    // Capture metadata before the request is consumed. `route` is the path
    // only; the query is forwarded upstream but may carry secrets, so it never
    // enters history. Attribution comes from the caller header, a validated
    // path segment in a generated host config, or a host/single-repo binding.
    let request_method = request.method().as_str().to_owned();
    let repo_header = request
        .headers()
        .get("x-kongchi-repo")
        .map(|value| value.to_str().map(str::to_owned).map_err(|_| ()));

    // Authenticate before looking up the provider or resolving attribution so
    // an unauthenticated caller cannot enumerate provider or repository names.
    let host = authenticate(&state, request.headers())?;
    let started = Instant::now();

    let attribution_error_route = format!("/proxy/{provider_name}");
    let (path_repo, tail) = match strip_repo_prefix(tail) {
        Ok(value) => value,
        Err(error) => {
            audit(
                &state,
                &host.name,
                provider_name,
                None,
                error.status,
                started,
                &request_method,
                &attribution_error_route,
                None,
            );
            return Err(error);
        }
    };
    let repo = match resolve_proxy_repo(&state, path_repo.as_deref(), repo_header, &host) {
        Ok(repo) => repo,
        Err(error) => {
            audit(
                &state,
                &host.name,
                provider_name,
                None,
                error.status,
                started,
                &request_method,
                &attribution_error_route,
                None,
            );
            return Err(error);
        }
    };
    let route = if path_repo.is_some() {
        cleaned_route(provider_name, tail)
    } else {
        uri.path().to_owned()
    };

    if let Err(error) = rate_limit(&state, &host.name, provider_name) {
        audit(
            &state,
            &host.name,
            provider_name,
            None,
            error.status,
            started,
            &request_method,
            &route,
            repo.as_deref(),
        );
        return Err(error);
    }

    let provider = {
        let providers = state
            .inner()
            .providers
            .read()
            .map_err(|_| BrokerError::internal("broker provider lock poisoned"))?;
        providers.get(provider_name).cloned()
    };
    let Some(provider) = provider else {
        audit(
            &state,
            &host.name,
            provider_name,
            None,
            StatusCode::NOT_FOUND,
            started,
            &request_method,
            &route,
            repo.as_deref(),
        );
        return Err(BrokerError::new(StatusCode::NOT_FOUND, "unknown provider"));
    };

    if let Some(allowed) = &host.providers {
        if !allowed.iter().any(|name| name == provider_name) {
            audit(
                &state,
                &host.name,
                provider_name,
                None,
                StatusCode::FORBIDDEN,
                started,
                &request_method,
                &route,
                repo.as_deref(),
            );
            return Err(BrokerError::forbidden(
                "host is not allowed to use this provider",
            ));
        }
    }

    if !ALLOWED_METHODS.contains(&request.method().as_str()) {
        audit(
            &state,
            &host.name,
            provider_name,
            None,
            StatusCode::METHOD_NOT_ALLOWED,
            started,
            &request_method,
            &route,
            repo.as_deref(),
        );
        return Err(BrokerError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "method is not allowed through the broker",
        ));
    }

    if path_is_suspicious(tail) {
        audit(
            &state,
            &host.name,
            provider_name,
            None,
            StatusCode::BAD_REQUEST,
            started,
            &request_method,
            &route,
            repo.as_deref(),
        );
        return Err(BrokerError::bad_request("path traversal is not allowed"));
    }
    if let Some(query) = uri.query() {
        if encoded_control(query) {
            audit(
                &state,
                &host.name,
                provider_name,
                None,
                StatusCode::BAD_REQUEST,
                started,
                &request_method,
                &route,
                repo.as_deref(),
            );
            return Err(BrokerError::bad_request(
                "encoded control characters are not allowed in the query",
            ));
        }
    }

    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, MAX_PROXY_BODY).await {
        Ok(body) => body,
        Err(error) => {
            let status = if error.to_string().contains("length limit") {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            };
            audit(
                &state,
                &host.name,
                provider_name,
                None,
                status,
                started,
                &request_method,
                &route,
                repo.as_deref(),
            );

            return Err(BrokerError::new(
                status,
                format!("reading request body: {error}"),
            ));
        }
    };
    let observed = body_model(&body);
    let model = match check_model_policy(&host, &provider, &observed) {
        Ok(model) => model,
        Err(error) => {
            audit(
                &state,
                &host.name,
                provider_name,
                observed.model(),
                error.status,
                started,
                &request_method,
                &route,
                repo.as_deref(),
            );
            return Err(error);
        }
    };

    let mut url = provider.upstream.trim_end_matches('/').to_owned();
    if !tail.is_empty() {
        url.push('/');
        url.push_str(tail);
    }
    if let Some(query) = uri.query() {
        url.push('?');
        url.push_str(query);
    }

    let connection_tokens = connection_tokens(&parts.headers);
    let mut headers = HeaderMap::new();
    for (name, value) in parts.headers.iter() {
        if hop_by_hop(name)
            || connection_tokens.contains(name)
            || name == AUTHORIZATION
            || name == HOST
            || name == CONTENT_LENGTH
            || name == ACCEPT_ENCODING
            || name.as_str() == "x-api-key"
            || name.as_str() == "x-kongchi-host-token"
            || name.as_str().starts_with("x-kongchi-")
        {
            continue;
        }
        headers.insert(name.clone(), value.clone());
    }
    if let Err(error) = apply_provider_auth(&mut headers, &state, provider_name, &provider).await {
        audit(
            &state,
            &host.name,
            provider_name,
            model.as_deref(),
            error.status,
            started,
            &request_method,
            &route,
            repo.as_deref(),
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
                &request_method,
                &route,
                repo.as_deref(),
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
                &request_method,
                &route,
                repo.as_deref(),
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
        &request_method,
        &route,
        repo.as_deref(),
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

/// Headers named by the client's `Connection` header are hop-by-hop and must
/// not be forwarded, even when their names are not on the static list.
fn connection_tokens(headers: &HeaderMap) -> HashSet<HeaderName> {
    let mut tokens = HashSet::new();
    for header in [CONNECTION, HeaderName::from_static("proxy-connection")] {
        for value in headers.get_all(header) {
            let Ok(value) = value.to_str() else { continue };
            for token in value.split(',') {
                let token = token.trim();
                if token.is_empty() {
                    continue;
                }
                if let Ok(name) = HeaderName::from_bytes(token.as_bytes()) {
                    tokens.insert(name);
                }
            }
        }
    }
    tokens
}

#[derive(Debug, PartialEq, Eq)]
enum BodyModel {
    /// No body at all, for example a `GET /models`.
    Empty,
    /// A JSON object without a `model` field.
    Absent,
    /// Exactly one non-empty string `model` field.
    Model(String),
    /// Not a JSON object, a non-string model, an empty/oversized model, or a
    /// body with duplicate/trailing JSON.
    Invalid,
}

impl BodyModel {
    fn model(&self) -> Option<&str> {
        match self {
            BodyModel::Model(model) => Some(model),
            _ => None,
        }
    }
}

impl<'de> Deserialize<'de> for BodyModel {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ModelVisitor;

        impl<'de> serde::de::Visitor<'de> for ModelVisitor {
            type Value = BodyModel;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a JSON object with an optional string model field")
            }

            fn visit_map<A>(self, mut map: A) -> Result<BodyModel, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut seen = false;
                let mut model = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key != "model" {
                        let _: serde::de::IgnoredAny = map.next_value()?;
                        continue;
                    }
                    if seen {
                        return Err(serde::de::Error::custom("duplicate model field"));
                    }
                    seen = true;
                    match map.next_value::<Value>()? {
                        Value::String(text) if !text.is_empty() && text.len() <= MAX_MODEL_LEN => {
                            model = Some(text);
                        }
                        _ => {
                            return Err(serde::de::Error::custom(
                                "model must be a non-empty string",
                            ))
                        }
                    }
                }
                Ok(match model {
                    Some(model) => BodyModel::Model(model),
                    None => BodyModel::Absent,
                })
            }
        }

        deserializer.deserialize_map(ModelVisitor)
    }
}

fn body_model(body: &[u8]) -> BodyModel {
    if body.is_empty() {
        return BodyModel::Empty;
    }
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    match BodyModel::deserialize(&mut deserializer) {
        Ok(model) if deserializer.end().is_ok() => model,
        _ => BodyModel::Invalid,
    }
}

/// Enforce the host and provider model allowlists.
///
/// When any allowlist is configured, the request must carry an unambiguous
/// JSON `model` string. Anything else is denied rather than forwarded, so a
/// request cannot bypass the policy with a non-string, duplicate, or trailing
/// model field that an upstream parser might interpret differently.
fn check_model_policy(
    host: &HostEntry,
    provider: &ProviderConfig,
    observed: &BodyModel,
) -> Result<Option<String>, BrokerError> {
    let policy = host.models.is_some() || provider.models.is_some();
    let model = match observed {
        BodyModel::Empty => None,
        BodyModel::Model(model) => Some(model.clone()),
        BodyModel::Absent | BodyModel::Invalid if policy => {
            return Err(BrokerError::bad_request(
                "a JSON model policy is configured, so the request body must be a JSON object with a single non-empty string model field",
            ))
        }
        BodyModel::Absent | BodyModel::Invalid => None,
    };
    for (label, allowed) in [
        ("host", host.models.as_ref()),
        ("provider", provider.models.as_ref()),
    ] {
        if let (Some(model), Some(allowed)) = (&model, allowed) {
            if !allowed.iter().any(|name| name == model) {
                return Err(BrokerError::forbidden(format!(
                    "{label} does not allow model {model}"
                )));
            }
        }
    }
    Ok(model)
}

fn path_is_suspicious(tail: &str) -> bool {
    tail.split('/').any(|segment| segment == "..")
        || tail.contains('\\')
        || encoded_control(tail)
        || {
            let lower = tail.to_ascii_lowercase();
            lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c")
        }
}

fn encoded_control(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    ["%00", "%0a", "%0d", "%09"]
        .iter()
        .any(|pattern| lower.contains(pattern))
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

fn provider_fingerprint(provider: &ProviderConfig) -> String {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    provider.upstream.hash(&mut hasher);
    provider.auth.hash(&mut hasher);
    if let Some(oauth) = &provider.oauth {
        oauth.token_url.hash(&mut hasher);
        oauth.client_id.hash(&mut hasher);
        oauth.refresh_token.hash(&mut hasher);
        oauth.account_id.hash(&mut hasher);
    }
    format!("{:016x}", hasher.finish())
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

    if let Some(token) = cached_oauth_token(state, name, provider)? {
        return Ok(token);
    }

    // Serialize refreshes per provider. Without this, a burst of agents that
    // all see an expired token refresh concurrently; with rotating refresh
    // tokens all but one fail, and a late writer can persist a stale token.
    let lock = refresh_lock(state, name)?;
    let _guard = lock.lock().await;

    if let Some(token) = cached_oauth_token(state, name, provider)? {
        return Ok(token);
    }

    let refresh_token = current_refresh_token(state, name, provider)?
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
    // Clamp a hostile or broken expiry so a token is never usable for more
    // than a day and never refreshes on literally every request.
    let expires_in = value
        .get("expires_in")
        .and_then(Value::as_u64)
        .unwrap_or(3600)
        .clamp(120, 86_400);
    let token = TokenState {
        access_token: Some(access),
        refresh_token: new_refresh,
        id_token,
        account_id,
        expires_at: Some(Utc::now().timestamp() + expires_in as i64),
        fingerprint: Some(provider_fingerprint(provider)),
    };
    if let Ok(mut cache) = state.inner().oauth.lock() {
        cache.insert(name.to_owned(), token.clone());
    }
    persist_oauth_cache(state)?;
    Ok(token)
}

/// Return a cached token when it is still valid for at least a minute.
fn cached_oauth_token(
    state: &BrokerState,
    name: &str,
    provider: &ProviderConfig,
) -> Result<Option<TokenState>, BrokerError> {
    let oauth = provider
        .oauth
        .as_ref()
        .ok_or_else(|| BrokerError::internal("provider has no oauth block"))?;
    let fingerprint = provider_fingerprint(provider);
    let cached = state
        .inner()
        .oauth
        .lock()
        .map_err(|_| BrokerError::internal("oauth cache lock poisoned"))?
        .get(name)
        .cloned();
    let now = Utc::now().timestamp();

    if let Some(token) = &cached {
        if token.fingerprint.as_deref() != Some(fingerprint.as_str()) {
            return Ok(None);
        }
        if token.expires_at.is_some_and(|expires| expires > now + 60) {
            let mut token = token.clone();
            if token.account_id.is_none() {
                token.account_id = token
                    .access_token
                    .as_deref()
                    .and_then(openai_account_id)
                    .or_else(|| token.id_token.as_deref().and_then(openai_account_id))
                    .or_else(|| oauth.account_id.clone());
            }
            return Ok(Some(token));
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
    if let (Some(access), Some(expires)) = (access, expires) {
        if expires > now + 60 {
            return Ok(Some(TokenState {
                access_token: Some(access),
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
            }));
        }
    }
    Ok(None)
}

fn current_refresh_token(
    state: &BrokerState,
    name: &str,
    provider: &ProviderConfig,
) -> Result<Option<String>, BrokerError> {
    let oauth = provider
        .oauth
        .as_ref()
        .ok_or_else(|| BrokerError::internal("provider has no oauth block"))?;
    let fingerprint = provider_fingerprint(provider);
    let cached = state
        .inner()
        .oauth
        .lock()
        .map_err(|_| BrokerError::internal("oauth cache lock poisoned"))?
        .get(name)
        .filter(|token| token.fingerprint.as_deref() == Some(fingerprint.as_str()))
        .cloned();
    Ok(cached
        .and_then(|token| token.refresh_token)
        .or_else(|| (!oauth.refresh_token.is_empty()).then(|| oauth.refresh_token.clone())))
}

fn refresh_lock(
    state: &BrokerState,
    name: &str,
) -> Result<Arc<tokio::sync::Mutex<()>>, BrokerError> {
    let mut locks = state
        .inner()
        .oauth_locks
        .lock()
        .map_err(|_| BrokerError::internal("oauth lock table poisoned"))?;
    Ok(locks
        .entry(name.to_owned())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone())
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
    // Serialize the clone-then-write so a slower writer cannot persist an older
    // snapshot after a newer token was cached.
    let _persist = state
        .inner()
        .oauth_persist
        .lock()
        .map_err(|_| BrokerError::internal("oauth persist lock poisoned"))?;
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
    if json.iter().all(u8::is_ascii_whitespace) {
        return Ok(Value::Object(Default::default()));
    }
    serde_json::from_slice(&json).with_context(|| format!("parsing {}", path.display()))
}

fn write_secret_json(path: &Path, value: &Value, key: Option<&SecretKey>) -> anyhow::Result<()> {
    use std::io::Write;

    let json = serde_json::to_vec_pretty(value)?;
    let bytes = match key {
        Some(key) => encrypt(&json, key)?,
        None => json,
    };
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("broker-secret");
    let temp = path.with_file_name(format!(".{file_name}.{}.tmp", Uuid::new_v4().simple()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let write_result = (|| -> anyhow::Result<()> {
        let mut file = options
            .open(&temp)
            .with_context(|| format!("writing {}", temp.display()))?;
        file.write_all(&bytes)
            .with_context(|| format!("writing {}", temp.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing {}", temp.display()))?;
        drop(file);
        set_private(&temp)?;
        std::fs::rename(&temp, path).with_context(|| format!("replacing {}", path.display()))?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    write_result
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
    async fn hosts_and_providers_can_be_managed_live() {
        let dir = std::env::temp_dir().join(format!("kongchi-broker-live-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create dir");
        let paths = Paths {
            config_dir: dir.join("config"),
            data_dir: dir.join("data"),
            cache_dir: dir.join("cache"),
            runtime_dir: dir.join("run"),
        };
        let config = BrokerConfig {
            bind: "127.0.0.1:0".into(),
            providers_file: Some(dir.join("providers.json")),
            oauth_cache_file: Some(dir.join("oauth.json")),
            hosts_file: Some(dir.join("hosts.json")),
            ..BrokerConfig::default()
        };
        let store = Arc::new(Store::open_in_memory().expect("store"));
        let (_address, broker) = spawn(&config, &paths, store).await.expect("spawn broker");

        assert!(broker.public_hosts().expect("hosts").is_empty());
        assert!(broker.public_providers().expect("providers").is_empty());

        broker
            .upsert_provider(
                "p1",
                ProviderConfig {
                    upstream: "https://api.example.com".into(),
                    auth: "bearer".into(),
                    credential: Some("secret".into()),
                    oauth: None,
                    models: None,
                    originator: None,
                },
            )
            .expect("upsert provider");
        let providers = broker.public_providers().expect("providers");
        assert_eq!(providers.len(), 1);
        assert_eq!(providers[0]["has_credential"], true);
        assert!(providers[0].get("credential").is_none());

        let token = broker
            .create_host("host-a", Some(vec!["p1".into()]), None)
            .expect("create host");
        assert!(!token.is_empty());
        assert!(broker.create_host("bad/name", None, None).is_err());
        let hosts = broker.public_hosts().expect("hosts");
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0]["name"], "host-a");
        assert!(hosts[0].get("token").is_none());

        let rotated = broker.rotate_host("host-a").expect("rotate");
        assert_ne!(rotated, token);
        broker.set_host_enabled("host-a", false).expect("disable");
        assert_eq!(
            broker.public_hosts().expect("hosts")[0]["enabled"].as_bool(),
            Some(false)
        );
        broker.delete_host("host-a").expect("delete");
        assert!(broker.public_hosts().expect("hosts").is_empty());
        assert!(broker.remove_provider("p1").expect("remove"));
        assert!(broker.public_providers().expect("providers").is_empty());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn empty_and_missing_broker_files_are_accepted() {
        let dir = std::env::temp_dir().join(format!("kongchi-broker-empty-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create dir");

        for contents in ["", "{}", "{\"hosts\":[]}"] {
            let path = dir.join("hosts.json");
            std::fs::write(&path, contents).expect("write hosts");
            set_private(&path).expect("chmod");
            let table = HostTable::load(&path, None).expect("load hosts");
            assert!(table.entries.is_empty(), "contents {contents:?}");
        }

        for contents in ["", "{}", "{\"providers\":{}}"] {
            let path = dir.join("providers.json");
            std::fs::write(&path, contents).expect("write providers");
            set_private(&path).expect("chmod");
            let value = read_secret_json(&path, None).expect("read providers");
            let file: ProvidersFile = serde_json::from_value(value).expect("parse providers");
            assert!(file.providers.is_empty(), "contents {contents:?}");
        }

        let _ = std::fs::remove_dir_all(dir);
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
            bind: "127.0.0.1:0".into(),
            providers_file: Some(providers_path),
            oauth_cache_file: Some(oauth_cache_path.clone()),
            hosts_file: Some(hosts_path),
            admin_token: Some("admin-token".into()),
            public_url: Some("http://127.0.0.1".into()),
            ..BrokerConfig::default()
        };
        let store = Arc::new(Store::open_in_memory().expect("store"));
        let (address, _) = spawn(&config, &paths, store).await.expect("spawn broker");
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

    #[test]
    fn broker_history_is_bounded_ordered_and_clearable() {
        let dir = std::env::temp_dir().join(format!("kongchi-broker-history-{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("config")).expect("config dir");
        let paths = Paths {
            config_dir: dir.join("config"),
            data_dir: dir.join("data"),
            cache_dir: dir.join("cache"),
            runtime_dir: dir.join("run"),
        };
        let store = Arc::new(Store::open_in_memory().expect("store"));
        let config = BrokerConfig::default();
        let state = BrokerState::load(&config, &paths, store).expect("broker state");

        for index in 0..MAX_REQUEST_HISTORY + 25 {
            let model = format!("model-{index}");
            audit(
                &state,
                "host-a",
                "deepseek",
                Some(&model),
                StatusCode::OK,
                Instant::now(),
                "POST",
                "/proxy/deepseek/chat/completions",
                Some("/repo-a"),
            );
        }

        let history = state.request_history(MAX_REQUEST_HISTORY).expect("history");
        assert_eq!(history.len(), MAX_REQUEST_HISTORY);
        let newest = format!("model-{}", MAX_REQUEST_HISTORY + 24);
        assert_eq!(history[0].model.as_deref(), Some(newest.as_str()));
        assert_eq!(history[0].status, 200);
        assert_eq!(history[0].method, "POST");
        assert_eq!(history[0].route, "/proxy/deepseek/chat/completions");
        assert_eq!(history[0].duration_ms, history[0].latency_ms);
        assert_eq!(history[0].timestamp, history[0].created_at);
        assert_eq!(history[0].repo.as_deref(), Some("/repo-a"));
        let serialized = serde_json::to_string(&history).expect("serialize");
        for secret in ["host-token", "real-key", "admin-token"] {
            assert!(!serialized.contains(secret));
        }

        assert_eq!(
            state
                .clear_request_history_scoped(Some("/repo-b"))
                .expect("scoped clear"),
            0
        );
        assert_eq!(state.request_history(10).expect("still there").len(), 10);
        assert_eq!(
            state.clear_request_history().expect("clear"),
            MAX_REQUEST_HISTORY
        );
        assert!(state.request_history(10).expect("empty").is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod redteam {
    use super::*;
    use axum::extract::State as AxumState;
    use axum::Json as AxumJson;
    use kongchi_core::Paths;
    use kongchi_store::{NewRun, Store};
    use std::time::Duration;

    #[derive(Clone, Default)]
    struct Capture {
        authorization: Arc<Mutex<String>>,
        account_id: Arc<Mutex<String>>,
        x_secret: Arc<Mutex<String>>,
        x_kongchi: Arc<Mutex<String>>,
        refreshes: Arc<Mutex<u32>>,
    }

    #[derive(Clone)]
    struct Mock {
        capture: Capture,
        jwt: String,
        expires_in: u64,
        delay_ms: u64,
    }

    fn header(headers: &HeaderMap, name: &str) -> String {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    }

    async fn capture_chat(AxumState(mock): AxumState<Mock>, headers: HeaderMap) -> AxumJson<Value> {
        *mock.capture.authorization.lock().expect("lock") = header(&headers, "authorization");
        *mock.capture.x_secret.lock().expect("lock") = header(&headers, "x-secret");
        *mock.capture.x_kongchi.lock().expect("lock") = header(&headers, "x-kongchi-token");
        AxumJson(json!({ "ok": true }))
    }

    async fn capture_responses(
        AxumState(mock): AxumState<Mock>,
        headers: HeaderMap,
    ) -> AxumJson<Value> {
        *mock.capture.authorization.lock().expect("lock") = header(&headers, "authorization");
        *mock.capture.account_id.lock().expect("lock") = header(&headers, "chatgpt-account-id");
        AxumJson(json!({ "ok": true }))
    }

    async fn mock_token(AxumState(mock): AxumState<Mock>) -> AxumJson<Value> {
        if mock.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(mock.delay_ms)).await;
        }
        *mock.capture.refreshes.lock().expect("lock") += 1;
        AxumJson(json!({
            "access_token": mock.jwt,
            "refresh_token": "rotated-refresh",
            "id_token": mock.jwt,
            "expires_in": mock.expires_in,
        }))
    }

    fn jwt() -> String {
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

    async fn start_mock(expires_in: u64, delay_ms: u64) -> (SocketAddr, Capture) {
        let mock = Mock {
            capture: Capture::default(),
            jwt: jwt(),
            expires_in,
            delay_ms,
        };
        let capture = mock.capture.clone();
        let app = Router::new()
            .route("/chat/completions", post(capture_chat))
            .route("/responses", post(capture_responses))
            .route("/oauth/token", post(mock_token))
            .with_state(mock);
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let address = listener.local_addr().expect("upstream address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (address, capture)
    }

    fn providers_for(upstream: SocketAddr) -> Value {
        json!({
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
                },
                "anthropic": {
                    "upstream": format!("http://{upstream}"),
                    "auth": "x-api-key",
                    "credential": "anthropic-key"
                }
            }
        })
    }

    fn default_hosts() -> Value {
        json!({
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
        })
    }

    struct Fixture {
        dir: PathBuf,
        base: String,
        capture: Capture,
        oauth_cache: PathBuf,
        state: BrokerState,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    async fn fixture_with(
        hosts: Value,
        mock: (u64, u64),
        configure: impl FnOnce(&mut BrokerConfig),
    ) -> Fixture {
        fixture_with_seed(hosts, mock, configure, |_| {}).await
    }

    async fn fixture_with_seed(
        hosts: Value,
        mock: (u64, u64),
        configure: impl FnOnce(&mut BrokerConfig),
        seed: impl FnOnce(&Store),
    ) -> Fixture {
        let dir = std::env::temp_dir().join(format!("kongchi-broker-rt-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create dir");
        let (upstream, capture) = start_mock(mock.0, mock.1).await;
        let hosts_path = dir.join("hosts.json");
        let providers_path = dir.join("providers.json");
        let oauth_cache = dir.join("oauth-cache.json");
        write_private(&hosts_path, &hosts);
        write_private(&providers_path, &providers_for(upstream));
        let paths = Paths {
            config_dir: dir.join("config"),
            data_dir: dir.join("data"),
            cache_dir: dir.join("cache"),
            runtime_dir: dir.join("run"),
        };
        let mut config = BrokerConfig {
            bind: "127.0.0.1:0".into(),
            providers_file: Some(providers_path),
            oauth_cache_file: Some(oauth_cache.clone()),
            hosts_file: Some(hosts_path),
            admin_token: Some("admin-token".into()),
            public_url: Some("http://127.0.0.1".into()),
            ..BrokerConfig::default()
        };
        configure(&mut config);
        let store = Arc::new(Store::open_in_memory().expect("store"));
        seed(store.as_ref());
        let (address, state) = spawn(&config, &paths, store).await.expect("spawn broker");
        Fixture {
            dir,
            base: format!("http://{address}"),
            capture,
            oauth_cache,
            state,
        }
    }

    async fn fixture(hosts: Value, mock: (u64, u64)) -> Fixture {
        fixture_with(hosts, mock, |_| {}).await
    }

    #[tokio::test]
    async fn dynamic_bind_uses_the_actual_port_in_host_config() {
        let fixture = fixture_with(default_hosts(), (3600, 0), |config| {
            config.public_url = None;
        })
        .await;
        let host = fixture
            .state
            .host_config_json("host-a")
            .expect("host config");
        let provider = host["providers"]
            .as_array()
            .expect("providers")
            .iter()
            .find(|provider| provider["id"] == "deepseek")
            .expect("deepseek provider");
        let base = provider["base_url"].as_str().expect("base url");
        assert!(
            base.starts_with(&fixture.base),
            "dynamic bind public_url did not use the actual port: {base} vs {}",
            fixture.base
        );
        assert!(!base.contains(":0/"), "dynamic bind leaked port 0: {base}");
    }

    async fn fixture_with_repo(repo: &str) -> Fixture {
        fixture_with_seed(
            default_hosts(),
            (3600, 0),
            |_| {},
            |store| {
                store
                    .create_run(NewRun::new("repo attribution", repo))
                    .expect("seed run");
            },
        )
        .await
    }

    fn chat_url(fixture: &Fixture) -> String {
        format!("{}/proxy/deepseek/chat/completions", fixture.base)
    }

    fn responses_url(fixture: &Fixture) -> String {
        format!("{}/proxy/openai/responses", fixture.base)
    }

    #[tokio::test]
    async fn unauthenticated_caller_cannot_enumerate_providers() {
        let fixture = fixture(default_hosts(), (3600, 0)).await;
        let client = reqwest::Client::new();

        let no_auth = client
            .post(format!("{}/proxy/nope/x", fixture.base))
            .send()
            .await
            .expect("no auth");
        assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);

        let known = client
            .post(format!("{}/proxy/deepseek/x", fixture.base))
            .send()
            .await
            .expect("known provider without auth");
        assert_eq!(known.status(), StatusCode::UNAUTHORIZED);

        let authenticated = client
            .post(format!("{}/proxy/nope/x", fixture.base))
            .bearer_auth("host-token")
            .send()
            .await
            .expect("auth unknown provider");
        assert_eq!(authenticated.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn model_policy_rejects_ambiguous_bodies() {
        let fixture = fixture(default_hosts(), (3600, 0)).await;
        let client = reqwest::Client::new();

        for body in [
            r#"{"model":123}"#,
            r#"{"model":["deepseek-flash"]}"#,
            r#"{"model":""}"#,
            r#"{"model":"deepseek-flash","model":"other-model"}"#,
            r#"{"model":"deepseek-flash"} {"model":"other-model"}"#,
            r#"["deepseek-flash"]"#,
            r#"{}"#,
            r#"{"prompt":"no model here"}"#,
        ] {
            let response = client
                .post(chat_url(&fixture))
                .bearer_auth("host-token")
                .header("content-type", "application/json")
                .body(body)
                .send()
                .await
                .expect("ambiguous body");
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "body should be rejected: {body}"
            );
        }

        let oversized = format!(r#"{{"model":"{}"}}"#, "a".repeat(MAX_MODEL_LEN + 1));
        let response = client
            .post(chat_url(&fixture))
            .bearer_auth("host-token")
            .header("content-type", "application/json")
            .body(oversized)
            .send()
            .await
            .expect("oversized model");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        // A matching unambiguous body still works, and the upstream sees the
        // injected credential rather than the host token.
        let ok = client
            .post(chat_url(&fixture))
            .bearer_auth("host-token")
            .json(&json!({ "model": "deepseek-flash" }))
            .send()
            .await
            .expect("valid body");
        assert!(ok.status().is_success());
        assert_eq!(
            *fixture.capture.authorization.lock().expect("capture lock"),
            "Bearer real-key"
        );
    }

    #[tokio::test]
    async fn connection_named_and_internal_headers_are_stripped() {
        let fixture = fixture(default_hosts(), (3600, 0)).await;
        let client = reqwest::Client::new();
        let response = client
            .post(chat_url(&fixture))
            .bearer_auth("host-token")
            .header("connection", "x-secret")
            .header("x-secret", "leak-me")
            .header("x-kongchi-token", "leak-me-too")
            .header("x-api-key", "must-not-reach-upstream")
            .json(&json!({ "model": "deepseek-flash" }))
            .send()
            .await
            .expect("header smuggling request");
        assert!(response.status().is_success());
        assert_eq!(*fixture.capture.x_secret.lock().expect("capture lock"), "");
        assert_eq!(*fixture.capture.x_kongchi.lock().expect("capture lock"), "");
        assert_eq!(
            *fixture.capture.authorization.lock().expect("capture lock"),
            "Bearer real-key"
        );
    }

    #[tokio::test]
    async fn rejects_bad_methods_and_encoded_paths() {
        let fixture = fixture(default_hosts(), (3600, 0)).await;
        let client = reqwest::Client::new();

        let trace = client
            .request(
                reqwest::Method::from_bytes(b"TRACE").expect("trace"),
                chat_url(&fixture),
            )
            .bearer_auth("host-token")
            .send()
            .await
            .expect("trace request");
        assert_eq!(trace.status(), StatusCode::METHOD_NOT_ALLOWED);

        for path in [
            "/proxy/deepseek/%2e%2e/hosts",
            "/proxy/deepseek/a%2fb",
            "/proxy/deepseek/a%5cb",
        ] {
            let response = client
                .post(format!("{}{path}", fixture.base))
                .bearer_auth("host-token")
                .json(&json!({ "model": "deepseek-flash" }))
                .send()
                .await
                .expect("encoded path");
            assert!(
                matches!(
                    response.status(),
                    StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND
                ),
                "path {path} returned {}",
                response.status()
            );
        }

        // The URL layer may normalize `%2e` before the request reaches the
        // broker, so also check the broker's raw-path guard directly.
        assert!(path_is_suspicious("%2e%2e/admin"));
        assert!(path_is_suspicious("a\\b"));
        assert!(path_is_suspicious("a%00b"));
        assert!(path_is_suspicious("a%0db"));
        assert!(path_is_suspicious("a%0ab"));
        assert!(!path_is_suspicious("v1/responses"));

        let query = client
            .post(format!("{}?x=%0d%0aInjected:1", chat_url(&fixture)))
            .bearer_auth("host-token")
            .json(&json!({ "model": "deepseek-flash" }))
            .send()
            .await
            .expect("encoded query");
        assert_eq!(query.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn bearer_scheme_is_case_insensitive() {
        let fixture = fixture(default_hosts(), (3600, 0)).await;
        let response = reqwest::Client::new()
            .post(chat_url(&fixture))
            .header("authorization", "bearer host-token")
            .json(&json!({ "model": "deepseek-flash" }))
            .send()
            .await
            .expect("lowercase bearer");
        assert!(response.status().is_success());
    }

    #[tokio::test]
    async fn rate_limit_blocks_and_is_audited() {
        let fixture = fixture_with(default_hosts(), (3600, 0), |config| {
            config.rate_limit_per_minute = 1;
        })
        .await;
        let client = reqwest::Client::new();

        let first = client
            .post(chat_url(&fixture))
            .bearer_auth("host-token")
            .json(&json!({ "model": "deepseek-flash" }))
            .send()
            .await
            .expect("first request");
        assert!(first.status().is_success());

        let second = client
            .post(chat_url(&fixture))
            .bearer_auth("host-token")
            .json(&json!({ "model": "deepseek-flash" }))
            .send()
            .await
            .expect("second request");
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);

        let audit: Value = client
            .get(format!("{}/v1/requests", fixture.base))
            .bearer_auth("admin-token")
            .send()
            .await
            .expect("audit")
            .json()
            .await
            .expect("audit json");
        let statuses: Vec<i64> = audit["requests"]
            .as_array()
            .expect("requests")
            .iter()
            .filter_map(|request| request["status"].as_i64())
            .collect();
        assert!(statuses.contains(&429), "audit statuses: {statuses:?}");
    }

    #[tokio::test]
    async fn lease_routes_are_gone() {
        let fixture = fixture(default_hosts(), (3600, 0)).await;
        let response = reqwest::Client::new()
            .post(format!("{}/v1/lease", fixture.base))
            .bearer_auth("host-token")
            .json(&json!({}))
            .send()
            .await
            .expect("lease request");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn admin_rejects_unknown_provider_assignment() {
        let fixture = fixture(default_hosts(), (3600, 0)).await;
        let response = reqwest::Client::new()
            .post(format!("{}/v1/hosts/host-a/providers", fixture.base))
            .bearer_auth("admin-token")
            .json(&json!({ "providers": ["not-a-real-provider"] }))
            .send()
            .await
            .expect("set providers");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn concurrent_oauth_refresh_is_single_flight() {
        let fixture = fixture_with(default_hosts(), (3600, 150), |_| {}).await;
        let client = reqwest::Client::new();
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let client = client.clone();
            let url = responses_url(&fixture);
            tasks.push(tokio::spawn(async move {
                client
                    .post(url)
                    .bearer_auth("host-token")
                    .json(&json!({ "model": "gpt-5-codex", "input": [] }))
                    .send()
                    .await
                    .expect("concurrent request")
                    .status()
            }));
        }
        for task in tasks {
            assert!(task.await.expect("join").is_success());
        }
        assert_eq!(
            *fixture.capture.refreshes.lock().expect("refresh lock"),
            1,
            "a concurrent burst must produce one refresh"
        );
        let cache: Value =
            serde_json::from_str(&std::fs::read_to_string(&fixture.oauth_cache).expect("cache"))
                .expect("cache json");
        assert_eq!(
            cache["tokens"]["openai"]["refresh_token"],
            "rotated-refresh"
        );
    }

    #[tokio::test]
    async fn zero_expiry_is_clamped() {
        let fixture = fixture_with(default_hosts(), (0, 0), |_| {}).await;
        let client = reqwest::Client::new();
        for _ in 0..2 {
            let response = client
                .post(responses_url(&fixture))
                .bearer_auth("host-token")
                .json(&json!({ "model": "gpt-5-codex", "input": [] }))
                .send()
                .await
                .expect("openai request");
            assert!(response.status().is_success());
        }
        assert_eq!(*fixture.capture.refreshes.lock().expect("refresh lock"), 1);
    }

    #[test]
    fn body_model_is_strict() {
        assert_eq!(body_model(b""), BodyModel::Empty);
        assert_eq!(
            body_model(br#"{"model":"allowed"}"#),
            BodyModel::Model("allowed".into())
        );
        assert_eq!(body_model(br#"{"input":[]}"#), BodyModel::Absent);
        assert_eq!(body_model(br#"{"model":1}"#), BodyModel::Invalid);
        assert_eq!(body_model(br#"{"model":[]}"#), BodyModel::Invalid);
        assert_eq!(body_model(br#"{"model":""}"#), BodyModel::Invalid);
        assert_eq!(
            body_model(br#"{"model":"a","model":"b"}"#),
            BodyModel::Invalid
        );
        assert_eq!(
            body_model(br#"{"model":"a"}{"model":"b"}"#),
            BodyModel::Invalid
        );
        assert_eq!(
            body_model(br#"{"model":"a"}"#),
            BodyModel::Model("a".into())
        );
        assert_eq!(body_model(br#"[{"model":"a"}]"#), BodyModel::Invalid);
        assert_eq!(body_model(b"not json"), BodyModel::Invalid);
    }

    #[test]
    fn model_policy_is_fail_closed() {
        let host = HostEntry {
            name: "h".into(),
            token: "t".into(),
            enabled: true,
            providers: None,
            models: Some(vec!["allowed".into()]),
            admin: false,
            repo: None,
        };
        let provider = ProviderConfig {
            upstream: "https://example.invalid".into(),
            auth: "bearer".into(),
            credential: Some("key".into()),
            oauth: None,
            models: None,
            originator: None,
        };
        assert_eq!(
            check_model_policy(&host, &provider, &BodyModel::Model("allowed".into()))
                .expect("allowed model"),
            Some("allowed".to_owned())
        );
        assert!(check_model_policy(&host, &provider, &BodyModel::Model("other".into())).is_err());
        assert!(check_model_policy(&host, &provider, &BodyModel::Absent).is_err());
        assert!(check_model_policy(&host, &provider, &BodyModel::Invalid).is_err());
        assert_eq!(
            check_model_policy(&host, &provider, &BodyModel::Empty).expect("empty body"),
            None
        );

        let unrestricted = HostEntry {
            models: None,
            ..host
        };
        assert_eq!(
            check_model_policy(&unrestricted, &provider, &BodyModel::Invalid)
                .expect("unrestricted"),
            None
        );
    }

    #[test]
    fn provider_urls_are_validated() {
        let check = |raw: &str| {
            validate_remote_url("p", "upstream", &url::Url::parse(raw).expect("url")).is_ok()
        };
        assert!(check("https://api.example.com"));
        assert!(check("http://127.0.0.1:8080"));
        assert!(check("http://[::1]:8080"));
        assert!(check("http://localhost:8080"));
        assert!(!check("http://api.example.com"));
        assert!(!check("file:///etc/passwd"));
        assert!(!check("ftp://api.example.com"));
        assert!(!check("https://user:pass@api.example.com"));
        assert!(!check("https://user@api.example.com"));
    }

    #[test]
    fn connection_tokens_are_parsed() {
        let mut headers = HeaderMap::new();
        headers.insert(CONNECTION, HeaderValue::from_static("x-a, x-b"));
        headers.insert(
            HeaderName::from_static("proxy-connection"),
            HeaderValue::from_static("x-c"),
        );
        let tokens = connection_tokens(&headers);
        assert!(tokens.contains(&HeaderName::from_static("x-a")));
        assert!(tokens.contains(&HeaderName::from_static("x-b")));
        assert!(tokens.contains(&HeaderName::from_static("x-c")));
        assert!(!tokens.contains(&HeaderName::from_static("x-d")));
    }

    #[test]
    fn secret_writes_ignore_legacy_temp_symlink() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            use std::os::unix::fs::PermissionsExt;

            let dir = std::env::temp_dir().join(format!("kongchi-broker-tmp-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).expect("create dir");
            let victim = dir.join("victim");
            std::fs::write(&victim, b"keep").expect("victim");
            let legacy = dir.join("hosts.json.tmp");
            symlink(&victim, &legacy).expect("symlink");
            let target = dir.join("hosts.json");
            write_secret_json(&target, &json!({ "hosts": [] }), None).expect("write");
            assert_eq!(std::fs::read(&victim).expect("victim read"), b"keep");
            assert!(std::fs::symlink_metadata(&legacy)
                .expect("legacy")
                .file_type()
                .is_symlink());
            let mode = std::fs::metadata(&target)
                .expect("target")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[tokio::test]
    async fn admin_and_policy_negative_matrix() {
        let fixture = fixture(default_hosts(), (3600, 0)).await;
        let client = reqwest::Client::new();
        let good = || json!({ "model": "deepseek-flash" });

        // A provider-scoped model outside that provider's list is denied even
        // when the host is allowed to use the model elsewhere.
        let cross_provider = client
            .post(chat_url(&fixture))
            .bearer_auth("host-token")
            .json(&json!({ "model": "gpt-5-codex" }))
            .send()
            .await
            .expect("cross provider model");
        assert_eq!(cross_provider.status(), StatusCode::FORBIDDEN);

        // Non-admin hosts cannot read the admin API.
        for path in ["/v1/hosts", "/v1/providers", "/v1/requests"] {
            let response = client
                .get(format!("{}{path}", fixture.base))
                .bearer_auth("host-token")
                .send()
                .await
                .expect("non-admin read");
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
        }
        let rotate_denied = client
            .post(format!("{}/v1/hosts/host-a/rotate", fixture.base))
            .bearer_auth("host-token")
            .send()
            .await
            .expect("non-admin rotate");
        assert_eq!(rotate_denied.status(), StatusCode::FORBIDDEN);

        // Rotation invalidates the old token immediately.
        let rotated: Value = client
            .post(format!("{}/v1/hosts/host-a/rotate", fixture.base))
            .bearer_auth("admin-token")
            .send()
            .await
            .expect("rotate")
            .json()
            .await
            .expect("rotate json");
        let new_token = rotated["token"].as_str().expect("new token").to_owned();
        let old = client
            .post(chat_url(&fixture))
            .bearer_auth("host-token")
            .json(&good())
            .send()
            .await
            .expect("old token");
        assert_eq!(old.status(), StatusCode::UNAUTHORIZED);
        let fresh = client
            .post(chat_url(&fixture))
            .bearer_auth(&new_token)
            .json(&good())
            .send()
            .await
            .expect("new token");
        assert!(fresh.status().is_success());

        // The host config only advertises providers the host may use.
        let host_config: Value = client
            .get(format!("{}/v1/host", fixture.base))
            .bearer_auth("host-b-token")
            .send()
            .await
            .expect("host config")
            .json()
            .await
            .expect("host config json");
        let ids: Vec<&str> = host_config["providers"]
            .as_array()
            .expect("providers")
            .iter()
            .filter_map(|provider| provider["id"].as_str())
            .collect();
        assert_eq!(ids, vec!["deepseek"]);

        // Audit records never contain credentials or host tokens.
        let audit = client
            .get(format!("{}/v1/requests", fixture.base))
            .bearer_auth("admin-token")
            .send()
            .await
            .expect("audit")
            .text()
            .await
            .expect("audit text");
        for secret in ["real-key", "anthropic-key", "host-token", "initial-refresh"] {
            assert!(!audit.contains(secret), "audit leaked {secret}");
        }

        let cleared: Value = client
            .delete(format!("{}/v1/requests", fixture.base))
            .bearer_auth("admin-token")
            .send()
            .await
            .expect("clear audit")
            .json()
            .await
            .expect("clear audit json");
        assert!(
            cleared["cleared"].as_u64().unwrap_or(0) > 0,
            "expected audit records to be cleared"
        );
        let empty: Value = client
            .get(format!("{}/v1/requests", fixture.base))
            .bearer_auth("admin-token")
            .send()
            .await
            .expect("audit after clear")
            .json()
            .await
            .expect("audit after clear json");
        assert_eq!(empty["requests"], json!([]));
    }

    #[tokio::test]
    async fn proxy_repo_attribution_is_recorded_and_validated() {
        let fixture = fixture_with_repo("/repo-int").await;
        let client = reqwest::Client::new();

        // A bound host gets attribution embedded in its generated provider
        // base URL, so the existing OpenCode host needs no custom header.
        let bound = client
            .post(format!("{}/v1/hosts/host-a/repo", fixture.base))
            .bearer_auth("admin-token")
            .json(&json!({ "repo": "/repo-int" }))
            .send()
            .await
            .expect("bind host repo");
        assert_eq!(bound.status(), StatusCode::OK);
        let config = fixture
            .state
            .host_config_json("host-a")
            .expect("host config");
        let provider = config["providers"]
            .as_array()
            .expect("providers")
            .iter()
            .find(|provider| provider["id"] == "deepseek")
            .expect("deepseek provider");
        let base = provider["base_url"].as_str().expect("base url");
        assert!(base.contains("/_repo/"), "missing attribution: {config}");
        let path = base
            .strip_prefix("http://127.0.0.1")
            .expect("public url prefix");
        let response = client
            .post(format!("{}{path}/chat/completions", fixture.base))
            .bearer_auth("host-token")
            .header("content-type", "application/json")
            .body(r#"{"model":"deepseek-flash"}"#)
            .send()
            .await
            .expect("proxied request");
        assert_eq!(response.status(), StatusCode::OK);
        let history = fixture
            .state
            .request_history(MAX_REQUEST_HISTORY)
            .expect("history");
        assert_eq!(history[0].repo.as_deref(), Some("/repo-int"));
        assert_eq!(history[0].route, "/proxy/deepseek/chat/completions");

        // A single-repository deployment attributes even when the client sends
        // neither a binding nor a header.
        let response = client
            .post(chat_url(&fixture))
            .bearer_auth("host-b-token")
            .header("content-type", "application/json")
            .body(r#"{"model":"deepseek-flash"}"#)
            .send()
            .await
            .expect("fallback request");
        assert_eq!(response.status(), StatusCode::OK);
        let history = fixture.state.request_history(10).expect("history");
        assert_eq!(history[0].repo.as_deref(), Some("/repo-int"));

        // A validated explicit header is recorded through the proxy path too.
        let response = client
            .post(chat_url(&fixture))
            .bearer_auth("host-token")
            .header("content-type", "application/json")
            .header("x-kongchi-repo", "/repo-int")
            .body(r#"{"model":"deepseek-flash"}"#)
            .send()
            .await
            .expect("header request");
        assert_eq!(response.status(), StatusCode::OK);
        let history = fixture.state.request_history(10).expect("history");
        assert_eq!(history[0].repo.as_deref(), Some("/repo-int"));

        // A caller cannot spoof attribution with arbitrary text.
        let before = fixture
            .state
            .request_history(MAX_REQUEST_HISTORY)
            .expect("history")
            .len();
        let response = client
            .post(chat_url(&fixture))
            .bearer_auth("host-token")
            .header("content-type", "application/json")
            .header("x-kongchi-repo", "sk-live-secret-token")
            .body(r#"{"model":"deepseek-flash"}"#)
            .send()
            .await
            .expect("spoofed request");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let history = fixture
            .state
            .request_history(MAX_REQUEST_HISTORY)
            .expect("history");
        assert_eq!(history.len(), before + 1);
        assert!(
            history
                .iter()
                .all(|record| record.repo.as_deref() != Some("sk-live-secret-token")),
            "spoofed attribution was stored: {history:?}"
        );
        let serialized = serde_json::to_string(&history).expect("serialize history");
        assert!(
            !serialized.contains("sk-live-secret-token"),
            "spoofed attribution leaked into history: {serialized}"
        );
    }
}
