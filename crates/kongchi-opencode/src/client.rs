use std::path::Path;
use std::time::Duration;

use reqwest::{Client, RequestBuilder, StatusCode};
use serde::de::DeserializeOwned;
use url::Url;

use crate::discovery::Endpoint;
use crate::types::{ConfigEntry, ServerInfo};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("failed to build HTTP client: {0}")]
    Build(#[source] reqwest::Error),
    #[error("invalid request URL: {0}")]
    Url(#[from] url::ParseError),
    #[error("request to OpenCode failed: {0}")]
    Request(#[source] reqwest::Error),
    #[error("OpenCode returned HTTP {status}: {body}")]
    Status { status: StatusCode, body: String },
    #[error("failed to decode OpenCode response: {0}")]
    Decode(#[source] reqwest::Error),
}

/// Typed client for the subset of the OpenCode API Kongchi uses.
#[derive(Debug, Clone)]
pub struct OpencodeClient {
    base: Url,
    http: Client,
    password: Option<String>,
}

impl OpencodeClient {
    pub fn new(endpoint: &Endpoint) -> Result<Self, ClientError> {
        let http = Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent(concat!("kongchi/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(ClientError::Build)?;
        Ok(Self {
            base: endpoint.url.clone(),
            http,
            password: endpoint.password.clone(),
        })
    }

    pub fn base_url(&self) -> &Url {
        &self.base
    }

    pub fn has_password(&self) -> bool {
        self.password.is_some()
    }

    pub async fn info(&self) -> Result<ServerInfo, ClientError> {
        self.get_json("/api/info").await
    }

    /// Read the ordered configuration documents for a location.
    pub async fn config(&self, location: &Path) -> Result<Vec<ConfigEntry>, ClientError> {
        let url = self.base.join("/api/config")?;
        let request = self
            .http
            .get(url)
            .query(&[("location[directory]", location.to_string_lossy().as_ref())]);
        self.send_json(self.with_auth(request)).await
    }

    async fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, ClientError> {
        let url = self.base.join(path)?;
        self.send_json(self.with_auth(self.http.get(url))).await
    }

    fn with_auth(&self, mut request: RequestBuilder) -> RequestBuilder {
        if let Some(password) = &self.password {
            request = request.basic_auth("opencode", Some(password.as_str()));
        }
        request
    }

    async fn send_json<T: DeserializeOwned>(
        &self,
        request: RequestBuilder,
    ) -> Result<T, ClientError> {
        let response = request.send().await.map_err(ClientError::Request)?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(ClientError::Status {
                status,
                body: body.chars().take(500).collect(),
            });
        }

        response.json().await.map_err(ClientError::Decode)
    }
}
