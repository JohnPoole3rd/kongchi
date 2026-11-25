use std::path::PathBuf;
use std::process::Command;

use serde::Deserialize;
use url::Url;

/// A discovered OpenCode server and its Basic-auth password, if any.
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub url: Url,
    pub password: Option<String>,
}

impl Endpoint {
    pub fn new(url: Url, password: Option<String>) -> Self {
        Self { url, password }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    #[error("invalid OpenCode URL: {0}")]
    InvalidUrl(String),
    #[error("could not discover an OpenCode server: {0}")]
    Discovery(String),
    #[error("could not run `opencode service status`: {0}")]
    ServiceCommand(std::io::Error),
    #[error("could not read OpenCode service file {path}: {source}")]
    ServiceFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid OpenCode service file {path}: {source}")]
    ServiceFileJson {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
}

/// Discover the OpenCode endpoint.
///
/// Order: explicit argument, `OPENCODE_SERVER`, then `opencode service status`.
pub fn discover(explicit: Option<&str>) -> Result<Endpoint, DiscoveryError> {
    let url_text = match explicit.map(str::trim).filter(|s| !s.is_empty()) {
        Some(value) => value.to_owned(),
        None => match std::env::var("OPENCODE_SERVER") {
            Ok(value) if !value.trim().is_empty() => value,
            _ => service_status_url()?,
        },
    };

    let url = parse_http_url(&url_text)?;
    let password = password_from_env_or_service_file()?;
    Ok(Endpoint::new(url, password))
}

fn parse_http_url(value: &str) -> Result<Url, DiscoveryError> {
    let url = Url::parse(value.trim()).map_err(|_| DiscoveryError::InvalidUrl(value.to_owned()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(DiscoveryError::InvalidUrl(url.to_string()));
    }
    Ok(url)
}

/// Read the password used by OpenCode's HTTP Basic auth.
///
/// The installed service writes `{"password": "..."}` to the OpenCode config
/// directory. `OPENCODE_PASSWORD` takes precedence.
pub fn password_from_env_or_service_file() -> Result<Option<String>, DiscoveryError> {
    if let Ok(password) = std::env::var("OPENCODE_PASSWORD") {
        if !password.is_empty() {
            return Ok(Some(password));
        }
    }

    let Some(path) = service_file_path() else {
        return Ok(None);
    };
    if !path.exists() {
        return Ok(None);
    }

    let text = std::fs::read_to_string(&path).map_err(|source| DiscoveryError::ServiceFile {
        path: path.clone(),
        source,
    })?;
    parse_service_password(&text).map_err(|source| DiscoveryError::ServiceFileJson {
        path: path.clone(),
        source,
    })
}

fn service_status_url() -> Result<String, DiscoveryError> {
    let output = Command::new("opencode")
        .args(["service", "status"])
        .output()
        .map_err(DiscoveryError::ServiceCommand)?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    extract_http_url(&stdout)
        .or_else(|| extract_http_url(&stderr))
        .ok_or_else(|| {
            DiscoveryError::Discovery(format!(
                "`opencode service status` returned no URL (status {:?})",
                output.status.code()
            ))
        })
}

fn service_file_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(dirs::config_dir)?;
    Some(base.join("opencode").join("service.json"))
}

fn extract_http_url(text: &str) -> Option<String> {
    text.split_whitespace()
        .map(|token| {
            token.trim_matches(|c: char| {
                matches!(c, '"' | '\'' | '(' | ')' | '[' | ']' | ',' | ';' | '.')
            })
        })
        .find(|token| token.starts_with("http://") || token.starts_with("https://"))
        .map(str::to_owned)
}

#[derive(Debug, Deserialize)]
struct ServiceFile {
    #[serde(default)]
    password: Option<String>,
}

/// Test-only helper for parsing a password payload without touching the
/// process environment.
pub(crate) fn parse_service_password(text: &str) -> Result<Option<String>, serde_json::Error> {
    let parsed: ServiceFile = serde_json::from_str(text)?;
    Ok(parsed.password.filter(|p| !p.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_url_from_service_status() {
        let text = "http://127.0.0.1:49374\n";
        assert_eq!(
            extract_http_url(text),
            Some("http://127.0.0.1:49374".into())
        );
    }

    #[test]
    fn extracts_url_with_punctuation() {
        let text = "Running at (http://127.0.0.1:4096).";
        assert_eq!(extract_http_url(text), Some("http://127.0.0.1:4096".into()));
    }

    #[test]
    fn parses_password() {
        assert_eq!(
            parse_service_password(r#"{"password":"secret"}"#).unwrap(),
            Some("secret".into())
        );
        assert_eq!(parse_service_password(r#"{"password":""}"#).unwrap(), None);
    }

    #[test]
    fn rejects_non_http_urls() {
        let err = parse_http_url("ftp://example.com").unwrap_err();
        assert!(matches!(err, DiscoveryError::InvalidUrl(_)));
        assert!(parse_http_url("http://127.0.0.1:4096").is_ok());
    }
}
