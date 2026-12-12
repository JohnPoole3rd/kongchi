//! Pure external-host configuration generation and validation.
//!
//! The module never reads the environment, the clock, the filesystem, or the
//! network. URL splitting uses the workspace `url` parser, while the loopback
//! host check parses address literals itself without `std::net` and without
//! resolving names. It renders the same strict-mode OpenCode document that
//! `kongchi host config` writes, but credentials are always represented as
//! environment placeholders (`{env:NAME}`), never as literal secrets.
//!
//! The daemon route layer owns persistence, repo scoping, HTTP status mapping,
//! and the decision to expose a document. This module deliberately only
//! builds, validates, and redacts documents.

#![allow(dead_code)]

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use url::Url;

/// Schema URL opencode expects for its configuration document.
pub const HOST_CONFIG_SCHEMA: &str = "https://opencode.ai/config.json";
/// Metadata schema for the wrapper returned by [`build_host_config_document`].
pub const HOST_CONFIG_DOCUMENT_SCHEMA: &str = "kongchi.host-config/v1";
pub const DEFAULT_MCP_TOKEN_ENV: &str = "KONGCHI_MCP_TOKEN";
pub const DEFAULT_BROKER_TOKEN_ENV: &str = "KONGCHI_BROKER_TOKEN";
/// A generated config is expected to be tiny; bound it so a bug cannot make the
/// diagnostics endpoint return an unbounded document.
pub const MAX_HOST_CONFIG_BYTES: usize = 256 * 1024;

/// Stable error codes. The daemon route layer may map these to HTTP 4xx
/// responses without re-parsing messages.
pub mod codes {
    pub const MISSING_FIELD: &str = "missing_field";
    pub const INVALID_TYPE: &str = "invalid_type";
    pub const INVALID_URL: &str = "invalid_url";
    pub const INSECURE_URL: &str = "insecure_url";
    pub const CREDENTIALS_IN_URL: &str = "credentials_in_url";
    pub const INVALID_ENV_NAME: &str = "invalid_env_name";
    pub const INVALID_PROVIDER_ID: &str = "invalid_provider_id";
    pub const DUPLICATE_PROVIDER: &str = "duplicate_provider";
    pub const PROVIDER_OUTSIDE_BROKER: &str = "provider_outside_broker";
    pub const MISSING_BROKER_URL: &str = "missing_broker_url";
    pub const UNSUPPORTED_SCHEMA: &str = "unsupported_schema";
    pub const UNSAFE_SHELL: &str = "unsafe_shell";
    pub const UNSAFE_OPTION: &str = "unsafe_option";
    pub const UNEXPECTED_PLUGIN: &str = "unexpected_plugin";
    pub const EXTRA_MCP_SERVER: &str = "extra_mcp_server";
    pub const UNSAFE_CODEMODE: &str = "unsafe_codemode";
    pub const INVALID_PERMISSION: &str = "invalid_permission";
    pub const UNSAFE_PERMISSION: &str = "unsafe_permission";
    pub const MISSING_PERMISSION: &str = "missing_permission";
    pub const SECRET_IN_CONFIG: &str = "secret_in_config";
    pub const CONFIG_TOO_LARGE: &str = "config_too_large";
}

/// One field-level problem in a host-config request or document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostConfigError {
    /// Stable machine-readable code from [`codes`].
    pub code: String,
    /// JSON-path-ish field location, e.g. `providers[0].base_url`.
    pub field: String,
    pub message: String,
}

impl HostConfigError {
    pub fn new(code: &str, field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            field: field.into(),
            message: message.into(),
        }
    }
}

/// One broker-provided model gateway.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostProvider {
    pub id: String,
    /// Proxy base URL, normally `<broker>/proxy/<id>`.
    pub base_url: String,
    pub models: Vec<String>,
}

/// Inputs for rendering an external host configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostConfigSpec {
    /// Kongchi daemon base URL (the MCP server is derived as `<daemon>/mcp`).
    pub daemon_url: String,
    /// Optional repository path recorded in the wrapper document.
    pub repo: Option<String>,
    /// Optional logical host name recorded in the wrapper document.
    pub host_name: Option<String>,
    /// Environment variable that the host must set to its MCP token.
    pub mcp_token_env: String,
    /// Broker base URL. Required when [`Self::providers`] is non-empty: it is
    /// checked against every provider origin before the broker token is
    /// referenced.
    pub broker_url: Option<String>,
    /// Environment variable that the host must set to its broker token.
    pub broker_token_env: String,
    pub providers: Vec<HostProvider>,
}

impl Default for HostConfigSpec {
    fn default() -> Self {
        Self {
            daemon_url: "http://127.0.0.1:8787".into(),
            repo: None,
            host_name: None,
            mcp_token_env: DEFAULT_MCP_TOKEN_ENV.into(),
            broker_url: None,
            broker_token_env: DEFAULT_BROKER_TOKEN_ENV.into(),
            providers: Vec::new(),
        }
    }
}

impl HostConfigSpec {
    pub fn new(daemon_url: impl Into<String>) -> Self {
        Self {
            daemon_url: daemon_url.into(),
            ..Self::default()
        }
    }
}

/// Render a strict-mode OpenCode host document.
///
/// The result contains only environment placeholders. Provider `base_url`
/// values must share the broker origin; providers are rejected when
/// `broker_url` is absent, because otherwise the broker token placeholder
/// would be emitted for an origin that was never verified.
pub fn build_host_config(spec: &HostConfigSpec) -> Result<Value, Vec<HostConfigError>> {
    let mut errors = Vec::new();

    let daemon = match parse_secure_url(&spec.daemon_url, "daemon_url") {
        Ok(url) => Some(url),
        Err(error) => {
            errors.push(error);
            None
        }
    };
    let broker = match spec.broker_url.as_deref() {
        Some(raw) => match parse_secure_url(raw, "broker_url") {
            Ok(url) => Some(url),
            Err(error) => {
                errors.push(error);
                None
            }
        },
        None => None,
    };
    if spec.broker_url.is_none() && !spec.providers.is_empty() {
        errors.push(HostConfigError::new(
            codes::MISSING_BROKER_URL,
            "broker_url",
            "broker_url is required when providers are configured so their origin can be verified",
        ));
    }
    if let Err(error) = validate_env_name(&spec.mcp_token_env, "mcp_token_env") {
        errors.push(error);
    }
    if let Err(error) = validate_env_name(&spec.broker_token_env, "broker_token_env") {
        errors.push(error);
    }

    let daemon_base = daemon
        .as_ref()
        .map(|url| url.as_str().trim_end_matches('/').to_string())
        .unwrap_or_default();
    let mcp_url = if daemon_base.ends_with("/mcp") {
        daemon_base
    } else {
        format!("{daemon_base}/mcp")
    };

    let mut provider_map = Map::new();
    for (index, provider) in spec.providers.iter().enumerate() {
        let field = format!("providers[{index}]");
        if !valid_provider_id(&provider.id) {
            errors.push(HostConfigError::new(
                codes::INVALID_PROVIDER_ID,
                format!("{field}.id"),
                "provider id must be 1-64 characters of A-Z, a-z, 0-9, '.', '_' or '-'",
            ));
            continue;
        }
        if provider_map.contains_key(&provider.id) {
            errors.push(HostConfigError::new(
                codes::DUPLICATE_PROVIDER,
                format!("{field}.id"),
                format!("duplicate provider id {}", provider.id),
            ));
            continue;
        }
        let base_url = match parse_secure_url(&provider.base_url, &format!("{field}.base_url")) {
            Ok(url) => url,
            Err(error) => {
                errors.push(error);
                continue;
            }
        };
        if let Some(broker) = &broker {
            if !same_origin(broker, &base_url) {
                errors.push(HostConfigError::new(
                    codes::PROVIDER_OUTSIDE_BROKER,
                    format!("{field}.base_url"),
                    "provider base URL must use the same origin as the broker so the broker token is not sent elsewhere",
                ));
            }
        }
        let mut entry = json!({
            "options": {
                "baseURL": base_url.as_str(),
                "apiKey": env_placeholder(&spec.broker_token_env),
            }
        });
        if !provider.models.is_empty() {
            let mut models = Map::new();
            for model in &provider.models {
                let model = model.trim();
                if !model.is_empty() {
                    models.insert(model.to_string(), json!({ "name": model }));
                }
            }
            if !models.is_empty() {
                entry["models"] = Value::Object(models);
            }
        }
        provider_map.insert(provider.id.clone(), entry);
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let config = json!({
        "$schema": HOST_CONFIG_SCHEMA,
        "shell": "/bin/false",
        "plugins": [],
        "formatter": false,
        "snapshots": false,
        "permissions": [
            { "action": "*", "resource": "*", "effect": "deny" },
            { "action": "kongchi_*", "resource": "*", "effect": "allow" }
        ],
        "mcp": {
            "servers": {
                "kongchi": {
                    "type": "remote",
                    "url": mcp_url,
                    "oauth": false,
                    "headers": {
                        "Authorization": format!("Bearer {}", env_placeholder(&spec.mcp_token_env))
                    },
                    "codemode": false
                }
            }
        },
        "provider": Value::Object(provider_map)
    });

    match validate_host_config(&config) {
        Ok(()) => Ok(config),
        Err(mut validation) => {
            errors.append(&mut validation);
            Err(errors)
        }
    }
}

/// Render the wrapper document used by the daemon endpoint.
///
/// The wrapper names the credential environment variables but includes no
/// secret values. `config` validates under [`validate_host_config`].
pub fn build_host_config_document(spec: &HostConfigSpec) -> Result<Value, Vec<HostConfigError>> {
    let config = build_host_config(spec)?;
    let mut credential_env = Map::new();
    credential_env.insert("mcp_token".into(), json!(spec.mcp_token_env));
    // A provider apiKey always references the broker token, so the wrapper must
    // always name that variable whenever providers or a broker are configured.
    if spec.broker_url.is_some() || !spec.providers.is_empty() {
        credential_env.insert("broker_token".into(), json!(spec.broker_token_env));
    }
    Ok(json!({
        "schema": HOST_CONFIG_DOCUMENT_SCHEMA,
        "daemon_url": spec.daemon_url.trim_end_matches('/'),
        "repo": spec.repo,
        "host": spec.host_name,
        "credential_env": Value::Object(credential_env),
        "config": config
    }))
}

/// Validate a host configuration document.
///
/// Validation is fail-closed for the strict-mode shape: shell, plugins,
/// formatter/snapshots, permissions, MCP server isolation and codemode,
/// provider credentials, and literal secrets. It collects every problem it can
/// find so the UI can render field-level errors.
pub fn validate_host_config(value: &Value) -> Result<(), Vec<HostConfigError>> {
    let Some(root) = value.as_object() else {
        return Err(vec![HostConfigError::new(
            codes::INVALID_TYPE,
            "$",
            "host config must be a JSON object",
        )]);
    };

    let mut errors = Vec::new();
    if serde_json::to_vec(value)
        .map(|bytes| bytes.len())
        .unwrap_or(usize::MAX)
        > MAX_HOST_CONFIG_BYTES
    {
        errors.push(HostConfigError::new(
            codes::CONFIG_TOO_LARGE,
            "$",
            format!("host config exceeds {MAX_HOST_CONFIG_BYTES} bytes"),
        ));
    }

    match root.get("$schema").and_then(Value::as_str) {
        Some(HOST_CONFIG_SCHEMA) => {}
        Some(other) => errors.push(HostConfigError::new(
            codes::UNSUPPORTED_SCHEMA,
            "$.$schema",
            format!("expected {HOST_CONFIG_SCHEMA}, got {other}"),
        )),
        None => errors.push(HostConfigError::new(
            codes::MISSING_FIELD,
            "$.$schema",
            "host config needs a $schema string",
        )),
    }

    match root.get("shell").and_then(Value::as_str) {
        Some("/bin/false") => {}
        Some(_) => errors.push(HostConfigError::new(
            codes::UNSAFE_SHELL,
            "$.shell",
            "external hosts must disable shell execution with /bin/false",
        )),
        None => errors.push(HostConfigError::new(
            codes::MISSING_FIELD,
            "$.shell",
            "host config needs shell = /bin/false",
        )),
    }

    validate_strict_switches(root, &mut errors);
    validate_permissions(root.get("permissions"), &mut errors);
    validate_mcp(root.get("mcp"), &mut errors);
    if let Some(provider) = root.get("provider") {
        validate_providers(provider, &mut errors);
    }
    scan_secrets(value, "$", &mut errors);

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Replace literal values under sensitive keys with `[redacted]`.
///
/// Placeholders and empty string values are preserved so a redacted document
/// still explains how credentials should be supplied. Any non-string value
/// under a sensitive key is replaced as a whole: a secret nested in an array or
/// object must not survive redaction.
pub fn redact_host_config(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut redacted = Map::new();
            for (key, child) in map {
                let lower = key.to_ascii_lowercase();
                let value = if is_sensitive_key(&lower) {
                    match child.as_str() {
                        Some(text)
                            if text.trim().is_empty()
                                || is_credential_reference(text)
                                || is_authorization_reference(text) =>
                        {
                            child.clone()
                        }
                        Some(_) => Value::String("[redacted]".into()),
                        None => Value::String("[redacted]".into()),
                    }
                } else {
                    redact_host_config(child)
                };
                redacted.insert(key.clone(), value);
            }
            Value::Object(redacted)
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_host_config).collect()),
        Value::String(text) if looks_like_secret(text) => Value::String("[redacted]".into()),
        other => other.clone(),
    }
}

fn validate_strict_switches(root: &Map<String, Value>, errors: &mut Vec<HostConfigError>) {
    match root.get("plugins") {
        Some(Value::Array(items)) if items.is_empty() => {}
        Some(Value::Array(_)) => errors.push(HostConfigError::new(
            codes::UNEXPECTED_PLUGIN,
            "$.plugins",
            "strict mode does not allow plugins",
        )),
        Some(_) => errors.push(HostConfigError::new(
            codes::INVALID_TYPE,
            "$.plugins",
            "plugins must be an array",
        )),
        None => errors.push(HostConfigError::new(
            codes::MISSING_FIELD,
            "$.plugins",
            "host config needs an empty plugins array",
        )),
    }

    for field in ["formatter", "snapshots"] {
        match root.get(field) {
            Some(Value::Bool(false)) => {}
            Some(Value::Bool(true)) => errors.push(HostConfigError::new(
                codes::UNSAFE_OPTION,
                format!("$.{field}"),
                format!("strict mode requires {field} = false"),
            )),
            Some(_) => errors.push(HostConfigError::new(
                codes::INVALID_TYPE,
                format!("$.{field}"),
                format!("{field} must be a boolean"),
            )),
            None => errors.push(HostConfigError::new(
                codes::MISSING_FIELD,
                format!("$.{field}"),
                format!("host config needs {field} = false"),
            )),
        }
    }
}

fn validate_permissions(value: Option<&Value>, errors: &mut Vec<HostConfigError>) {
    let Some(Value::Array(entries)) = value else {
        errors.push(HostConfigError::new(
            codes::MISSING_FIELD,
            "$.permissions",
            "host config needs a permissions array",
        ));
        return;
    };
    let mut deny_all = false;
    let mut allow_kongchi = false;
    for (index, entry) in entries.iter().enumerate() {
        let field = format!("$.permissions[{index}]");
        let Some(entry) = entry.as_object() else {
            errors.push(HostConfigError::new(
                codes::INVALID_TYPE,
                field,
                "permission entry must be an object",
            ));
            continue;
        };
        for key in entry.keys() {
            if !matches!(key.as_str(), "action" | "resource" | "effect") {
                errors.push(HostConfigError::new(
                    codes::INVALID_PERMISSION,
                    format!("{field}.{key}"),
                    "permission entries may only set action, resource and effect",
                ));
            }
        }
        let action = entry.get("action").and_then(Value::as_str).unwrap_or("");
        let resource = entry.get("resource").and_then(Value::as_str).unwrap_or("");
        let effect = entry.get("effect").and_then(Value::as_str).unwrap_or("");
        if effect != "allow" && effect != "deny" {
            errors.push(HostConfigError::new(
                codes::INVALID_PERMISSION,
                format!("{field}.effect"),
                "permission effect must be allow or deny",
            ));
            continue;
        }
        let kongchi_allow = effect == "allow" && action == "kongchi_*" && resource == "*";
        if effect == "allow" && !kongchi_allow {
            errors.push(HostConfigError::new(
                codes::UNSAFE_PERMISSION,
                field,
                "strict mode permits only the exact kongchi_* allow rule",
            ));
            continue;
        }
        if effect == "deny" && action == "*" && resource == "*" {
            deny_all = true;
        }
        if kongchi_allow {
            allow_kongchi = true;
        }
    }
    if !deny_all {
        errors.push(HostConfigError::new(
            codes::MISSING_PERMISSION,
            "$.permissions",
            "strict mode requires an unrestricted deny entry",
        ));
    }
    if !allow_kongchi {
        errors.push(HostConfigError::new(
            codes::MISSING_PERMISSION,
            "$.permissions",
            "the host must allow kongchi_* tools",
        ));
    }
}

fn validate_mcp(value: Option<&Value>, errors: &mut Vec<HostConfigError>) {
    let Some(mcp) = value.and_then(Value::as_object) else {
        errors.push(HostConfigError::new(
            codes::MISSING_FIELD,
            "$.mcp",
            "host config needs an mcp object",
        ));
        return;
    };
    let Some(servers) = mcp.get("servers").and_then(Value::as_object) else {
        errors.push(HostConfigError::new(
            codes::MISSING_FIELD,
            "$.mcp.servers",
            "host config needs an mcp.servers object",
        ));
        return;
    };
    for key in servers.keys() {
        if key != "kongchi" {
            errors.push(HostConfigError::new(
                codes::EXTRA_MCP_SERVER,
                format!("$.mcp.servers.{key}"),
                "strict mode allows only the kongchi MCP server",
            ));
        }
    }
    let Some(server) = servers.get("kongchi").and_then(Value::as_object) else {
        errors.push(HostConfigError::new(
            codes::MISSING_FIELD,
            "$.mcp.servers.kongchi",
            "host config needs the kongchi MCP server",
        ));
        return;
    };

    if server.get("type").and_then(Value::as_str) != Some("remote") {
        errors.push(HostConfigError::new(
            codes::INVALID_TYPE,
            "$.mcp.servers.kongchi.type",
            "the kongchi MCP server must be remote",
        ));
    }
    match server.get("url").and_then(Value::as_str) {
        Some(raw) => {
            if let Err(error) = parse_secure_url(raw, "$.mcp.servers.kongchi.url") {
                errors.push(error);
            }
        }
        None => errors.push(HostConfigError::new(
            codes::MISSING_FIELD,
            "$.mcp.servers.kongchi.url",
            "the kongchi MCP server needs a URL",
        )),
    }
    if server.get("oauth").and_then(Value::as_bool) != Some(false) {
        errors.push(HostConfigError::new(
            codes::INVALID_TYPE,
            "$.mcp.servers.kongchi.oauth",
            "the kongchi MCP server must set oauth = false",
        ));
    }
    match server.get("codemode") {
        Some(Value::Bool(false)) => {}
        Some(Value::Bool(true)) => errors.push(HostConfigError::new(
            codes::UNSAFE_CODEMODE,
            "$.mcp.servers.kongchi.codemode",
            "the kongchi MCP server must set codemode = false",
        )),
        Some(_) => errors.push(HostConfigError::new(
            codes::INVALID_TYPE,
            "$.mcp.servers.kongchi.codemode",
            "codemode must be a boolean",
        )),
        None => errors.push(HostConfigError::new(
            codes::MISSING_FIELD,
            "$.mcp.servers.kongchi.codemode",
            "the kongchi MCP server must set codemode = false",
        )),
    }
    match header_value(server.get("headers"), "authorization") {
        Some(text) if is_authorization_reference(text) => {}
        Some(_) => errors.push(HostConfigError::new(
            codes::SECRET_IN_CONFIG,
            "$.mcp.servers.kongchi.headers.Authorization",
            "Authorization must be a Bearer env placeholder, not a literal token",
        )),
        None => errors.push(HostConfigError::new(
            codes::MISSING_FIELD,
            "$.mcp.servers.kongchi.headers.Authorization",
            "the kongchi MCP server needs an Authorization header",
        )),
    }
}

fn validate_providers(value: &Value, errors: &mut Vec<HostConfigError>) {
    let Some(providers) = value.as_object() else {
        errors.push(HostConfigError::new(
            codes::INVALID_TYPE,
            "$.provider",
            "provider must be an object",
        ));
        return;
    };
    for (id, entry) in providers {
        let field = format!("$.provider.{id}");
        if !valid_provider_id(id) {
            errors.push(HostConfigError::new(
                codes::INVALID_PROVIDER_ID,
                format!("{field}.id"),
                "provider id must be 1-64 characters of A-Z, a-z, 0-9, '.', '_' or '-'",
            ));
        }
        let Some(entry) = entry.as_object() else {
            errors.push(HostConfigError::new(
                codes::INVALID_TYPE,
                field,
                "provider entry must be an object",
            ));
            continue;
        };
        let Some(options) = entry.get("options").and_then(Value::as_object) else {
            errors.push(HostConfigError::new(
                codes::MISSING_FIELD,
                format!("{field}.options"),
                "provider needs an options object",
            ));
            continue;
        };
        match options.get("baseURL").and_then(Value::as_str) {
            Some(raw) => {
                if let Err(error) = parse_secure_url(raw, &format!("{field}.options.baseURL")) {
                    errors.push(error);
                }
            }
            None => errors.push(HostConfigError::new(
                codes::MISSING_FIELD,
                format!("{field}.options.baseURL"),
                "provider needs options.baseURL",
            )),
        }
        match options.get("apiKey").and_then(Value::as_str) {
            Some(text) if is_credential_reference(text) => {}
            Some(_) => errors.push(HostConfigError::new(
                codes::SECRET_IN_CONFIG,
                format!("{field}.options.apiKey"),
                "apiKey must be an env placeholder, not a literal credential",
            )),
            None => errors.push(HostConfigError::new(
                codes::MISSING_FIELD,
                format!("{field}.options.apiKey"),
                "provider needs options.apiKey (an env placeholder)",
            )),
        }
        if let Some(models) = entry.get("models") {
            if !models.is_object() {
                errors.push(HostConfigError::new(
                    codes::INVALID_TYPE,
                    format!("{field}.models"),
                    "provider models must be an object",
                ));
            }
        }
    }
}

fn scan_secrets(value: &Value, path: &str, errors: &mut Vec<HostConfigError>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let child_path = format!("{path}.{key}");
                let lower = key.to_ascii_lowercase();
                if is_sensitive_key(&lower) {
                    match child {
                        Value::String(text) => {
                            let allowed = if lower == "authorization" {
                                is_authorization_reference(text)
                            } else {
                                is_credential_reference(text)
                            };
                            if !allowed && !text.trim().is_empty() {
                                errors.push(HostConfigError::new(
                                    codes::SECRET_IN_CONFIG,
                                    &child_path,
                                    "sensitive values must be env placeholders",
                                ));
                            }
                            continue;
                        }
                        _ => {
                            // A collection under a sensitive key can hide a
                            // literal credential; strict mode only accepts
                            // string env references there.
                            errors.push(HostConfigError::new(
                                codes::SECRET_IN_CONFIG,
                                &child_path,
                                "sensitive values must be env placeholder strings",
                            ));
                            continue;
                        }
                    }
                }
                scan_secrets(child, &child_path, errors);
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                scan_secrets(child, &format!("{path}[{index}]"), errors);
            }
        }
        Value::String(text) if looks_like_secret(text) => {
            errors.push(HostConfigError::new(
                codes::SECRET_IN_CONFIG,
                path,
                "value looks like a literal credential",
            ));
        }
        _ => {}
    }
}

fn header_value<'a>(headers: Option<&'a Value>, name: &str) -> Option<&'a str> {
    headers
        .and_then(Value::as_object)
        .and_then(|headers| {
            headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value)
        })
        .and_then(Value::as_str)
}

fn parse_secure_url(raw: &str, field: &str) -> Result<Url, HostConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(HostConfigError::new(
            codes::MISSING_FIELD,
            field,
            "URL must not be empty",
        ));
    }
    let url = Url::parse(trimmed).map_err(|error| {
        HostConfigError::new(codes::INVALID_URL, field, format!("invalid URL: {error}"))
    })?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(HostConfigError::new(
            codes::CREDENTIALS_IN_URL,
            field,
            "URL must not embed credentials",
        ));
    }
    if url.host_str().is_none() {
        return Err(HostConfigError::new(
            codes::INVALID_URL,
            field,
            "URL needs a host",
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(HostConfigError::new(
            codes::INVALID_URL,
            field,
            "URL must not have a query or fragment",
        ));
    }
    match url.scheme() {
        "https" => Ok(url),
        "http" if is_loopback_host(&url) => Ok(url),
        "http" => Err(HostConfigError::new(
            codes::INSECURE_URL,
            field,
            "plain http is only allowed for loopback addresses",
        )),
        other => Err(HostConfigError::new(
            codes::INVALID_URL,
            field,
            format!("unsupported URL scheme {other}"),
        )),
    }
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host_str() {
        Some(host) if host.eq_ignore_ascii_case("localhost") => true,
        Some(host) => {
            let host = host.trim_start_matches('[').trim_end_matches(']');
            is_loopback_ipv4(host) || is_loopback_ipv6(host)
        }
        None => false,
    }
}

/// True only for an IPv4 literal in the 127.0.0.0/8 loopback block.
/// Parsing is local: no name resolution and no `std::net` dependency.
fn is_loopback_ipv4(host: &str) -> bool {
    let mut parts = host.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    if first.parse::<u8>().ok() != Some(127) {
        return false;
    }
    let mut octets = 1;
    for part in parts {
        if part.is_empty()
            || part.len() > 3
            || !part.chars().all(|ch| ch.is_ascii_digit())
            || part.parse::<u8>().is_err()
        {
            return false;
        }
        octets += 1;
    }
    octets == 4
}

/// True only for the IPv6 loopback literal. `url` normalizes bracketed hosts;
/// the common zero-compressed and fully expanded forms are both accepted.
fn is_loopback_ipv6(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    matches!(host.as_str(), "::1" | "0:0:0:0:0:0:0:1")
}

fn same_origin(left: &Url, right: &Url) -> bool {
    left.scheme() == right.scheme()
        && left.host_str().map(str::to_ascii_lowercase)
            == right.host_str().map(str::to_ascii_lowercase)
        && left.port_or_known_default() == right.port_or_known_default()
}

fn validate_env_name(name: &str, field: &str) -> Result<(), HostConfigError> {
    if is_env_name(name) {
        Ok(())
    } else {
        Err(HostConfigError::new(
            codes::INVALID_ENV_NAME,
            field,
            "environment variable names must be 1-128 characters of A-Z, 0-9 and _ and not start with a digit",
        ))
    }
}

fn is_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first == '_' || first.is_ascii_uppercase() => {}
        _ => return false,
    }
    !name.is_empty()
        && name.len() <= 128
        && chars.all(|ch| ch == '_' || ch.is_ascii_uppercase() || ch.is_ascii_digit())
}

fn valid_provider_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

fn env_placeholder(name: &str) -> String {
    format!("{{env:{name}}}")
}

fn is_placeholder(text: &str) -> bool {
    let text = text.trim();
    if let Some(inner) = text
        .strip_prefix("{env:")
        .and_then(|inner| inner.strip_suffix('}'))
    {
        return is_env_name(inner);
    }
    if let Some(inner) = text
        .strip_prefix("${")
        .and_then(|inner| inner.strip_suffix('}'))
    {
        return is_env_name(inner);
    }
    if let Some(inner) = text.strip_prefix("env:") {
        return is_env_name(inner);
    }
    false
}

fn is_credential_reference(text: &str) -> bool {
    is_placeholder(text) || is_env_name(text.trim())
}

fn is_authorization_reference(text: &str) -> bool {
    let text = text.trim();
    if is_credential_reference(text) {
        return true;
    }
    match text.get(..7) {
        Some(prefix) if prefix.eq_ignore_ascii_case("bearer ") => text
            .get(7..)
            .map(|rest| is_credential_reference(rest.trim()))
            .unwrap_or(false),
        _ => false,
    }
}

fn is_sensitive_key(key: &str) -> bool {
    // Normalize case and separators so "apiKey", "api-key", "API_KEY", and
    // "api key" all match (red-team F4). Substring matching catches variants
    // such as client_secret, secret_access_key, and refresh_token that an
    // exact-match list misses; over-redaction is the safer failure mode for
    // display output.
    let normalized = key
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|ch| match ch {
            '-' | '.' | ' ' | '/' => '_',
            other => other,
        })
        .collect::<String>();
    const NEEDLES: &[&str] = &[
        "apikey",
        "api_key",
        "authorization",
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "credential",
        "private_key",
        "encryption_key",
        "signing_key",
    ];
    // Substring needles above, plus a bare "auth" key matched exactly so
    // compound names like "oauth" stay non-sensitive.
    normalized == "auth" || NEEDLES.iter().any(|needle| normalized.contains(needle))
}

fn looks_like_secret(text: &str) -> bool {
    let text = text.trim();
    if text.is_empty() || is_placeholder(text) || text.starts_with("${") {
        return false;
    }
    // Well-known token prefixes (red-team F4: widened beyond the original
    // OpenAI/GitHub/Slack/AWS/JWT set). Each entry is (prefix, min length).
    const PREFIXES: &[(&str, usize)] = &[
        ("sk-", 10),    // OpenAI-style secret keys (sk-, sk-proj-, sk-ant-)
        ("sk_", 12),    // Stripe secret keys (sk_live_, sk_test_)
        ("ghp_", 12),   // GitHub classic PATs
        ("gho_", 12),   // GitHub OAuth tokens
        ("ghu_", 12),   // GitHub user-to-server tokens
        ("ghs_", 12),   // GitHub server-to-server tokens
        ("ghr_", 12),   // GitHub refresh tokens
        ("github_pat_", 12),
        ("xoxb-", 12), // Slack bot tokens
        ("xoxp-", 12), // Slack user tokens
        ("xoxa-", 12), // Slack legacy tokens
        ("xapp-", 12), // Slack app-level tokens
        ("AKIA", 20),   // AWS access key IDs
        ("AIza", 20),   // Google API keys
        ("ya29.", 20),  // Google OAuth access tokens
        ("glpat-", 20), // GitLab personal access tokens
        ("npm_", 20),   // npm tokens
        ("hf_", 12),    // HuggingFace tokens
        ("dop_", 12),   // DigitalOcean tokens
    ];
    if PREFIXES
        .iter()
        .any(|(prefix, min_len)| text.len() >= *min_len && text.starts_with(prefix))
    {
        return true;
    }
    if text.starts_with("eyJ") && text.len() > 40 && text.matches('.').count() == 2 {
        return true;
    }
    // PEM private key blocks.
    if text.starts_with("-----BEGIN") && text.contains("PRIVATE KEY") {
        return true;
    }
    if text.len() > 19 {
        if let Some(prefix) = text.get(..7) {
            if prefix.eq_ignore_ascii_case("bearer ") {
                let token = text.get(7..).unwrap_or("").trim();
                return !token.is_empty() && !is_credential_reference(token);
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example_spec() -> HostConfigSpec {
        HostConfigSpec {
            daemon_url: "http://127.0.0.1:8787".into(),
            repo: Some("/repo".into()),
            host_name: Some("host-a".into()),
            broker_url: Some("http://127.0.0.1:8788".into()),
            providers: vec![HostProvider {
                id: "deepseek".into(),
                base_url: "http://127.0.0.1:8788/proxy/deepseek".into(),
                models: vec!["deepseek-chat".into()],
            }],
            ..HostConfigSpec::default()
        }
    }

    #[test]
    fn generated_config_validates_and_uses_placeholders() {
        let config = build_host_config(&example_spec()).expect("config builds");
        validate_host_config(&config).expect("generated config validates");
        assert_eq!(
            config["mcp"]["servers"]["kongchi"]["url"].as_str(),
            Some("http://127.0.0.1:8787/mcp")
        );
        let text = config.to_string();
        assert!(text.contains("{env:KONGCHI_MCP_TOKEN}"), "{text}");
        assert!(text.contains("{env:KONGCHI_BROKER_TOKEN}"), "{text}");
        assert!(!text.contains("sk-"), "{text}");
        assert_eq!(
            config["provider"]["deepseek"]["options"]["baseURL"].as_str(),
            Some("http://127.0.0.1:8788/proxy/deepseek")
        );
    }

    #[test]
    fn wrapper_document_names_env_vars_without_values() {
        let document = build_host_config_document(&example_spec()).expect("document builds");
        assert_eq!(
            document["schema"].as_str(),
            Some(HOST_CONFIG_DOCUMENT_SCHEMA)
        );
        assert_eq!(document["repo"].as_str(), Some("/repo"));
        assert_eq!(
            document["credential_env"]["mcp_token"].as_str(),
            Some(DEFAULT_MCP_TOKEN_ENV)
        );
        assert_eq!(
            document["credential_env"]["broker_token"].as_str(),
            Some(DEFAULT_BROKER_TOKEN_ENV)
        );
        validate_host_config(&document["config"]).expect("nested config validates");
    }

    #[test]
    fn appends_mcp_once() {
        let spec = HostConfigSpec::new("http://127.0.0.1:8787/");
        let config = build_host_config(&spec).expect("config builds");
        assert_eq!(
            config["mcp"]["servers"]["kongchi"]["url"].as_str(),
            Some("http://127.0.0.1:8787/mcp")
        );

        let spec = HostConfigSpec::new("http://127.0.0.1:8787/mcp");
        let config = build_host_config(&spec).expect("config builds");
        assert_eq!(
            config["mcp"]["servers"]["kongchi"]["url"].as_str(),
            Some("http://127.0.0.1:8787/mcp")
        );
    }

    #[test]
    fn rejects_plain_http_off_loopback() {
        let spec = HostConfigSpec::new("http://example.com");
        let errors = build_host_config(&spec).expect_err("insecure URL must fail");
        assert!(errors.iter().any(|error| error.code == codes::INSECURE_URL));
    }

    #[test]
    fn loopback_check_rejects_lookalike_hosts() {
        for host in ["127.0.0.1.evil.com", "localhost.evil.com", "128.0.0.1"] {
            let spec = HostConfigSpec::new(format!("http://{host}"));
            let errors = build_host_config(&spec).expect_err("lookalike host must fail");
            assert!(
                errors.iter().any(|error| error.code == codes::INSECURE_URL),
                "{host}: {errors:?}"
            );
        }
    }

    #[test]
    fn loopback_check_accepts_ipv4_and_ipv6_literals() {
        for url in [
            "http://127.0.0.1:8787",
            "http://127.9.9.9",
            "http://[::1]:8787",
        ] {
            let spec = HostConfigSpec::new(url);
            assert!(build_host_config(&spec).is_ok(), "{url} should be loopback");
        }
    }

    #[test]
    fn loopback_check_rejects_non_loopback_and_malformed_literals() {
        for url in [
            "http://[::2]:8787",
            "http://127.0.0.1.1",
            "http://127.0.0.256",
            "http://010.0.0.1",
        ] {
            let spec = HostConfigSpec::new(url);
            let errors = build_host_config(&spec).expect_err("non-loopback must fail");
            assert!(
                errors.iter().any(|error| {
                    error.code == codes::INSECURE_URL || error.code == codes::INVALID_URL
                }),
                "{url}: {errors:?}"
            );
        }
    }

    #[test]
    fn rejects_url_embedded_credentials() {
        let spec = HostConfigSpec::new("https://user:pass@example.com");
        let errors = build_host_config(&spec).expect_err("URL credentials must fail");
        assert!(errors
            .iter()
            .any(|error| error.code == codes::CREDENTIALS_IN_URL));
    }

    #[test]
    fn rejects_provider_outside_broker_origin() {
        let mut spec = example_spec();
        spec.providers[0].base_url = "http://127.0.0.1:9999/proxy/deepseek".into();
        let errors = build_host_config(&spec).expect_err("foreign provider must fail");
        assert!(errors
            .iter()
            .any(|error| error.code == codes::PROVIDER_OUTSIDE_BROKER));
    }

    #[test]
    fn rejects_providers_without_broker_url() {
        let mut spec = example_spec();
        spec.broker_url = None;
        let errors = build_host_config(&spec).expect_err("providers need a broker origin");
        assert!(errors
            .iter()
            .any(|error| error.code == codes::MISSING_BROKER_URL));
        assert!(build_host_config_document(&spec).is_err());
    }

    #[test]
    fn document_without_broker_omits_broker_token_env() {
        let spec = HostConfigSpec::new("http://127.0.0.1:8787");
        let document = build_host_config_document(&spec).expect("document builds");
        assert!(document["credential_env"]
            .as_object()
            .expect("credential_env object")
            .get("broker_token")
            .is_none());
    }

    #[test]
    fn rejects_duplicate_provider_ids() {
        let mut spec = example_spec();
        spec.providers.push(spec.providers[0].clone());
        let errors = build_host_config(&spec).expect_err("duplicate provider must fail");
        assert!(errors
            .iter()
            .any(|error| error.code == codes::DUPLICATE_PROVIDER));
    }

    #[test]
    fn rejects_invalid_env_name() {
        let mut spec = example_spec();
        spec.mcp_token_env = "not-a-name".into();
        let errors = build_host_config(&spec).expect_err("invalid env name must fail");
        assert!(errors
            .iter()
            .any(|error| error.code == codes::INVALID_ENV_NAME));
    }

    #[test]
    fn validation_rejects_literal_authorization_token() {
        let mut config = build_host_config(&example_spec()).expect("config builds");
        config["mcp"]["servers"]["kongchi"]["headers"]["Authorization"] =
            json!("Bearer sk-live-1234567890");
        let errors = validate_host_config(&config).expect_err("literal token must fail");
        assert!(errors
            .iter()
            .any(|error| error.code == codes::SECRET_IN_CONFIG));
    }

    #[test]
    fn validation_accepts_bearer_env_references() {
        for value in [
            "Bearer {env:KONGCHI_MCP_TOKEN}",
            "Bearer ${KONGCHI_MCP_TOKEN}",
            "Bearer KONGCHI_MCP_TOKEN",
        ] {
            let mut config = build_host_config(&example_spec()).expect("config builds");
            config["mcp"]["servers"]["kongchi"]["headers"]["Authorization"] = json!(value);
            validate_host_config(&config).expect("env reference must validate");
        }
    }

    #[test]
    fn validation_rejects_literal_provider_api_key() {
        let mut config = build_host_config(&example_spec()).expect("config builds");
        config["provider"]["deepseek"]["options"]["apiKey"] = json!("sk-live-1234567890");
        let errors = validate_host_config(&config).expect_err("literal key must fail");
        assert!(errors
            .iter()
            .any(|error| error.code == codes::SECRET_IN_CONFIG));
    }

    #[test]
    fn validation_rejects_unsafe_permissions() {
        let mut config = build_host_config(&example_spec()).expect("config builds");
        config["permissions"] = json!([
            { "action": "*", "resource": "*", "effect": "deny" },
            { "action": "*", "resource": "*", "effect": "allow" }
        ]);
        let errors = validate_host_config(&config).expect_err("wildcard allow must fail");
        assert!(errors
            .iter()
            .any(|error| error.code == codes::UNSAFE_PERMISSION));
    }

    #[test]
    fn validation_rejects_extra_allow_entries() {
        let mut config = build_host_config(&example_spec()).expect("config builds");
        config["permissions"] = json!([
            { "action": "*", "resource": "*", "effect": "deny" },
            { "action": "kongchi_*", "resource": "*", "effect": "allow" },
            { "action": "bash", "resource": "*", "effect": "allow" }
        ]);
        let errors = validate_host_config(&config).expect_err("extra native allow must fail");
        assert!(errors
            .iter()
            .any(|error| error.code == codes::UNSAFE_PERMISSION));
    }

    #[test]
    fn validation_rejects_unknown_permission_keys() {
        let mut config = build_host_config(&example_spec()).expect("config builds");
        config["permissions"] = json!([
            { "action": "*", "resource": "*", "effect": "deny" },
            { "action": "kongchi_*", "resource": "*", "effect": "allow", "scope": "all" }
        ]);
        let errors = validate_host_config(&config).expect_err("unknown permission key must fail");
        assert!(errors
            .iter()
            .any(|error| error.code == codes::INVALID_PERMISSION));
    }

    #[test]
    fn validation_rejects_unsafe_shell() {
        let mut config = build_host_config(&example_spec()).expect("config builds");
        config["shell"] = json!("/bin/sh");
        let errors = validate_host_config(&config).expect_err("interactive shell must fail");
        assert!(errors.iter().any(|error| error.code == codes::UNSAFE_SHELL));
    }

    #[test]
    fn validation_rejects_plugin_entries() {
        let mut config = build_host_config(&example_spec()).expect("config builds");
        config["plugins"] = json!(["untrusted-plugin"]);
        let errors = validate_host_config(&config).expect_err("plugins must fail");
        assert!(errors
            .iter()
            .any(|error| error.code == codes::UNEXPECTED_PLUGIN));
    }

    #[test]
    fn validation_rejects_formatter_or_snapshots() {
        for field in ["formatter", "snapshots"] {
            let mut config = build_host_config(&example_spec()).expect("config builds");
            config[field] = json!(true);
            let errors = validate_host_config(&config).expect_err("strict switch must fail");
            assert!(
                errors
                    .iter()
                    .any(|error| error.code == codes::UNSAFE_OPTION),
                "{field}: {errors:?}"
            );
        }
    }

    #[test]
    fn validation_rejects_codemode() {
        let mut config = build_host_config(&example_spec()).expect("config builds");
        config["mcp"]["servers"]["kongchi"]["codemode"] = json!(true);
        let errors = validate_host_config(&config).expect_err("codemode must fail");
        assert!(errors
            .iter()
            .any(|error| error.code == codes::UNSAFE_CODEMODE));
    }

    #[test]
    fn validation_rejects_extra_mcp_servers() {
        let mut config = build_host_config(&example_spec()).expect("config builds");
        config["mcp"]["servers"]["other"] =
            json!({ "type": "remote", "url": "https://other.example/mcp" });
        let errors = validate_host_config(&config).expect_err("extra MCP server must fail");
        assert!(errors
            .iter()
            .any(|error| error.code == codes::EXTRA_MCP_SERVER));
    }

    #[test]
    fn redaction_preserves_placeholders_and_hides_secrets() {
        let value = json!({
            "provider": {
                "p": {
                    "options": {
                        "baseURL": "https://broker.example/proxy/p",
                        "apiKey": "sk-live-1234567890"
                    }
                }
            },
            "headers": { "Authorization": "Bearer {env:KONGCHI_MCP_TOKEN}" }
        });
        let redacted = redact_host_config(&value);
        assert_eq!(
            redacted["provider"]["p"]["options"]["apiKey"].as_str(),
            Some("[redacted]")
        );
        assert_eq!(
            redacted["headers"]["Authorization"].as_str(),
            Some("Bearer {env:KONGCHI_MCP_TOKEN}")
        );
        assert!(!redacted.to_string().contains("sk-live"));
    }

    #[test]
    fn redaction_hides_secret_under_generic_key() {
        let value = json!({ "data": { "value": "sk-live-1234567890" } });
        let redacted = redact_host_config(&value);
        assert_eq!(
            redacted["data"]["value"].as_str(),
            Some("[redacted]")
        );
    }

    #[test]
    fn redaction_replaces_collections_under_sensitive_keys() {
        let value = json!({
            "api_key": ["abc123secret"],
            "token": { "value": "abc123secret" }
        });
        let redacted = redact_host_config(&value);
        assert_eq!(redacted["api_key"], json!("[redacted]"));
        assert_eq!(redacted["token"], json!("[redacted]"));
        assert!(!redacted.to_string().contains("abc123secret"));
    }

    #[test]
    fn validation_rejects_collections_under_sensitive_keys() {
        let mut config = build_host_config(&example_spec()).expect("config builds");
        config["provider"]["deepseek"]["options"]["apiKey"] = json!(["abc123secret"]);
        let errors = validate_host_config(&config).expect_err("nested secret must fail");
        assert!(errors
            .iter()
            .any(|error| error.code == codes::SECRET_IN_CONFIG));
    }

    #[test]
    fn non_object_document_is_rejected() {
        let errors = validate_host_config(&json!([])).expect_err("array must fail");
        assert_eq!(errors[0].code, codes::INVALID_TYPE);
    }
}
