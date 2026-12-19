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
    #[error("invalid OpenCode session id: {0}")]
    InvalidSession(String),
}

/// Percent-encode a value as a single URL path segment (RFC 3986
/// unreserved set). OpenCode session ids are opaque strings supplied by
/// the caller and are interpolated into API paths; without encoding, ids
/// like `../../admin` or `a/b?x=1` would inject path structure or query
/// syntax into the request URL.
pub fn encode_path_segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char);
            }
            _ => {
                encoded.push_str(&format!("%{byte:02X}"));
            }
        }
    }
    encoded
}

/// Validate a session id and percent-encode it for use as one URL path
/// segment, so caller-supplied ids cannot inject path structure into
/// OpenCode API URLs.
pub fn session_path_segment(session_id: &str) -> Result<String, ClientError> {
    let session_id = session_id.trim();
    if session_id.is_empty() {
        return Err(ClientError::InvalidSession("must not be empty".to_owned()));
    }
    if session_id.len() > 256 {
        return Err(ClientError::InvalidSession(
            "must be 256 bytes or fewer".to_owned(),
        ));
    }
    Ok(encode_path_segment(session_id))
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
        let segment = session_path_segment(session_id)?;
        let url = self.base.join(&format!("/api/session/{segment}/prompt"))?;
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
        let segment = session_path_segment(session_id)?;
        let url = self
            .base
            .join(&format!("/api/experimental/session/{segment}/wait"))?;
        let response = self
            .with_auth(self.http.post(url).timeout(timeout))
            .send()
            .await
            .map_err(ClientError::Request)?;
        ensure_success(response).await?;
        Ok(())
    }

    pub async fn session(&self, session_id: &str) -> Result<Value, ClientError> {
        let segment = session_path_segment(session_id)?;
        self.get_json(&format!("/api/session/{segment}")).await
    }

    pub async fn messages(&self, session_id: &str) -> Result<Value, ClientError> {
        let segment = session_path_segment(session_id)?;
        self.get_json(&format!("/api/session/{segment}/message"))
            .await
    }

    pub async fn delete_session(&self, session_id: &str) -> Result<(), ClientError> {
        let segment = session_path_segment(session_id)?;
        let url = self.base.join(&format!("/api/session/{segment}"))?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_segment_encoding_keeps_structure_out_of_session_ids() {
        // Integration hardening: session ids are interpolated into API
        // paths; encoding keeps path/query structure out of them.
        assert_eq!(encode_path_segment("ses_1"), "ses_1");
        assert_eq!(encode_path_segment("ses-1.2~3"), "ses-1.2~3");
        assert_eq!(encode_path_segment("../../admin"), "..%2F..%2Fadmin");
        assert_eq!(encode_path_segment("a b/c?d=e#f"), "a%20b%2Fc%3Fd%3De%23f");
        // UTF-8 ids encode byte-wise.
        assert_eq!(encode_path_segment("é"), "%C3%A9");
    }

    #[test]
    fn session_segment_validates_and_encodes() {
        assert_eq!(session_path_segment("ses_42").unwrap(), "ses_42");
        assert_eq!(
            session_path_segment("../../admin").unwrap(),
            "..%2F..%2Fadmin"
        );
        // Surrounding whitespace is trimmed before validation.
        assert_eq!(session_path_segment("  ses_42\n").unwrap(), "ses_42");
        assert!(session_path_segment("").is_err());
        assert!(session_path_segment("   ").is_err());
        assert!(session_path_segment(&"x".repeat(257)).is_err());
    }

    #[test]
    fn encoded_session_id_stays_a_single_url_segment() {
        // A dot-segment-laden id must not escape /api/session/ when the
        // client builds request URLs.
        let base = Url::parse("http://127.0.0.1:4096").unwrap();
        let segment = session_path_segment("../../admin/prompt").unwrap();
        let url = base.join(&format!("/api/session/{segment}")).expect("join");
        assert!(url
            .as_str()
            .starts_with("http://127.0.0.1:4096/api/session/"));
        assert!(url.as_str().contains("..%2F..%2Fadmin%2Fprompt"), "{}", url);
    }
}
