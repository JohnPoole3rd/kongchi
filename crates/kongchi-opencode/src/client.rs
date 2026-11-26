use std::path::Path;
use std::time::Duration;

use reqwest::{Client, RequestBuilder, StatusCode};
use serde::de::DeserializeOwned;
use serde_json::Value;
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

    pub async fn create_session(&self, body: &Value) -> Result<Value, ClientError> {
        let url = self.base.join("/api/session")?;
        self.send_json(
            self.with_auth(
                self.http
                    .post(url)
                    .json(body)
                    .timeout(Duration::from_secs(60)),
            ),
        )
        .await
    }

    pub async fn prompt(&self, session_id: &str, text: &str) -> Result<Value, ClientError> {
        self.prompt_with_images(session_id, text, &[]).await
    }

    /// Send a prompt with image attachments. Each entry must be a data URL.
    pub async fn prompt_with_images(
        &self,
        session_id: &str,
        text: &str,
        images: &[String],
    ) -> Result<Value, ClientError> {
        let url = self
            .base
            .join(&format!("/api/session/{session_id}/prompt"))?;
        let mut body = serde_json::json!({ "text": text, "delivery": "queue" });
        if !images.is_empty() {
            body["files"] = serde_json::Value::Array(
                images
                    .iter()
                    .map(|uri| serde_json::json!({ "uri": uri }))
                    .collect(),
            );
        }
        self.send_json(
            self.with_auth(
                self.http
                    .post(url)
                    .json(&body)
                    // A burst of fresh sessions can take longer than the
                    // client's default timeout before the host acknowledges.
                    .timeout(Duration::from_secs(120)),
            ),
        )
        .await
    }

    /// Wait until the session's agent stops running, or the timeout expires.
    pub async fn wait_session(
        &self,
        session_id: &str,
        timeout: Duration,
    ) -> Result<(), ClientError> {
        let url = self
            .base
            .join(&format!("/api/experimental/session/{session_id}/wait"))?;
        let response = self
            .with_auth(self.http.post(url).timeout(timeout))
            .send()
            .await
            .map_err(ClientError::Request)?;
        ensure_success(response).await?;
        Ok(())
    }

    pub async fn session(&self, session_id: &str) -> Result<Value, ClientError> {
        self.get_json(&format!("/api/session/{session_id}")).await
    }

    pub async fn messages(&self, session_id: &str) -> Result<Value, ClientError> {
        self.get_json(&format!("/api/session/{session_id}/message"))
            .await
    }

    pub async fn delete_session(&self, session_id: &str) -> Result<(), ClientError> {
        let url = self.base.join(&format!("/api/session/{session_id}"))?;
        let response = self
            .with_auth(self.http.delete(url))
            .send()
            .await
            .map_err(ClientError::Request)?;
        ensure_success(response).await?;
        Ok(())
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

async fn ensure_success(response: reqwest::Response) -> Result<(), ClientError> {
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    let body = response.text().await.unwrap_or_default();
    Err(ClientError::Status {
        status,
        body: body.chars().take(500).collect(),
    })
}
