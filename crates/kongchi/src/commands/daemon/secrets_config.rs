//! Shared secrets & configuration hardening helpers.
//!
//! This module collects the reusable pieces for the v2 audit's secrets &
//! config lane (S-01 .. S-07, see `docs/security/audit-2026-12-15-v2/secrets/`):
//!
//! * private file / directory persistence with atomic temp+rename writes
//!   (S-02, S-05, S-06),
//! * high-entropy key generation, parsing, and validation for secret-key
//!   files (S-01),
//! * one unified redaction policy for config display, diagnostics, and logs
//!   (S-04, plus v1 D-05/D-06),
//! * a warning helper for relative in-repo state paths (S-03),
//! * private Unix-socket and reserved-port bind helpers (S-07).
//!
//! Wiring is left to the integrator; the exact call sites are documented in
//! `docs/security/remediation-2026-12-15-v2/secrets/fixes.md` §Wiring points.
//! Register the module with `mod secrets_config;` next to the other daemon
//! modules in `daemon.rs`.
//!
//! No new Cargo dependencies are required: everything here uses `anyhow`,
//! `serde`/`serde_json`, `tracing`, `url`, `uuid`, and `aes-gcm`'s re-exported
//! `OsRng`, all already present in `crates/kongchi/Cargo.toml`.

use std::net::{Ipv4Addr, TcpListener};
use std::path::Path;

use aes_gcm::aead::rand_core::RngCore;
use aes_gcm::aead::OsRng;
use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::{Map, Value};
use uuid::Uuid;

/// Mode for files that hold secrets or key material (owner read/write only).
#[cfg(unix)]
pub const SECRET_FILE_MODE: u32 = 0o600;
/// Mode for directories that hold secrets or key material.
#[cfg(unix)]
pub const PRIVATE_DIR_MODE: u32 = 0o700;
/// Length of a generated secret key, in bytes (AES-256 / SHA-256 sized).
pub const DEFAULT_SECRET_KEY_BYTES: usize = 32;

/// Recommended `.gitignore` patterns for secret-bearing files. The
/// supply-chain lane owns `.gitignore`; this list is the lane-6 contribution
/// (S-03). Keep repo-level files such as `.kongchi/repo.toml` committable.
pub const GITIGNORE_SECRET_PATTERNS: &[&str] = &[
    ".kongchi/config/",
    ".kongchi/data/",
    "*.db",
    "*.pem",
    "*.key",
    "*.crt",
    "vapid.json",
    "control.token",
];

// ---------------------------------------------------------------------------
// Private persistence primitives (S-02, S-05, S-06)
// ---------------------------------------------------------------------------

/// Create `dir` (and parents) with owner-only permissions, tightening an
/// existing directory to `0700` as well.
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("creating directory {}", dir.display()))?;
    #[cfg(unix)]
    {
        set_mode(dir, PRIVATE_DIR_MODE)
            .with_context(|| format!("setting mode {:o} on {}", PRIVATE_DIR_MODE, dir.display()))?;
    }
    Ok(())
}

/// Write `contents` to `path` atomically with owner-only permissions:
/// a fresh `0600` temp file next to the target, `sync_all`, then rename.
/// The parent directory is created private (`0700`) when missing.
/// Suitable for config files and secret-bearing files alike (S-02, S-05).
pub fn write_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    use std::io::Write;

    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)
            .with_context(|| format!("preparing parent directory for {}", path.display()))?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("kongchi-secret");
    let temp = path.with_file_name(format!(".{file_name}.{}.tmp", Uuid::new_v4().simple()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(SECRET_FILE_MODE);
    }
    let write_result = (|| -> Result<()> {
        let mut file = options
            .open(&temp)
            .with_context(|| format!("writing {}", temp.display()))?;
        file.write_all(contents)
            .with_context(|| format!("writing {}", temp.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing {}", temp.display()))?;
        drop(file);
        #[cfg(unix)]
        {
            // Defensive: the temp was created with SECRET_FILE_MODE, but a
            // hostile umask must not widen it before the rename.
            set_mode(&temp, SECRET_FILE_MODE)
                .with_context(|| format!("setting mode on {}", temp.display()))?;
        }
        std::fs::rename(&temp, path).with_context(|| format!("replacing {}", path.display()))?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    write_result
}

/// Convenience wrapper: serialize `value` as pretty JSON and persist it with
/// [`write_private_file`].
pub fn write_private_json<T: Serialize + ?Sized>(path: &Path, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value)
        .with_context(|| format!("serializing JSON for {}", path.display()))?;
    write_private_file(path, &bytes)
}

/// Enforce that `path` is a file not readable by group or other. Call this on
/// the *load* path so an existing file with loose permissions is caught even
/// when the write path is not exercised (S-05, v1 D-04).
pub fn ensure_private_file(path: &Path, label: &str) -> Result<()> {
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("inspecting {label} {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            anyhow::bail!(
                "{label} {} must not be readable by group or other (expected 0600)",
                path.display()
            );
        }
    }
    Ok(())
}

/// Harden a bind path for a Unix socket: private parent directory plus a
/// `0600` socket file (S-07). Call immediately after `bind`, before serving.
#[cfg(unix)]
pub fn harden_socket_path(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)
            .with_context(|| format!("preparing socket parent directory for {}", path.display()))?;
    }
    set_mode(path, SECRET_FILE_MODE)
        .with_context(|| format!("setting mode on socket {}", path.display()))?;
    Ok(())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("setting permissions on {}", path.display()))
}

// ---------------------------------------------------------------------------
// Key generation, parsing, and validation (S-01)
// ---------------------------------------------------------------------------

/// Generate a fresh 32-byte secret key from the OS RNG.
pub fn generate_secret_key() -> [u8; DEFAULT_SECRET_KEY_BYTES] {
    let mut key = [0u8; DEFAULT_SECRET_KEY_BYTES];
    OsRng.fill_bytes(&mut key);
    key
}

/// Encode a key as lower-case hex (64 characters for a 32-byte key).
pub fn encode_secret_key_hex(key: &[u8]) -> String {
    let mut out = String::with_capacity(key.len() * 2);
    for byte in key {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Reject low-entropy keys before they protect secrets at rest: wrong length,
/// too few distinct byte values, or a simple arithmetic sequence all fail.
pub fn validate_secret_key(key: &[u8]) -> Result<(), String> {
    if key.len() != DEFAULT_SECRET_KEY_BYTES {
        return Err(format!(
            "key must be {DEFAULT_SECRET_KEY_BYTES} bytes, got {}",
            key.len()
        ));
    }
    let mut distinct = [false; 256];
    let mut distinct_count = 0usize;
    for byte in key {
        if !distinct[*byte as usize] {
            distinct[*byte as usize] = true;
            distinct_count += 1;
        }
    }
    if distinct_count < 12 {
        return Err(format!(
            "key has only {distinct_count} distinct byte values (<12); likely low-entropy"
        ));
    }
    let ascending = key
        .windows(2)
        .all(|pair| pair[1] == pair[0].wrapping_add(1));
    let descending = key
        .windows(2)
        .all(|pair| pair[1] == pair[0].wrapping_sub(1));
    if ascending || descending {
        return Err("key is a simple arithmetic sequence; likely low-entropy".to_string());
    }
    Ok(())
}

/// Parse a 32-byte key from hex (64 chars) or base64 (standard or URL-safe,
/// no padding), then validate its entropy. Use on the load path in place of
/// accepting any fixed-length blob.
pub fn parse_secret_key(text: &str) -> Result<[u8; DEFAULT_SECRET_KEY_BYTES], String> {
    let text = text.trim();
    let bytes: Vec<u8> = if text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        (0..64)
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16))
            .collect::<std::result::Result<_, _>>()
            .map_err(|error| format!("invalid hex key: {error}"))?
    } else {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text))
            .map_err(|error| format!("key is neither 64-char hex nor valid base64: {error}"))?
    };
    if bytes.len() != DEFAULT_SECRET_KEY_BYTES {
        return Err(format!(
            "key must decode to {DEFAULT_SECRET_KEY_BYTES} bytes, got {}",
            bytes.len()
        ));
    }
    let mut key = [0u8; DEFAULT_SECRET_KEY_BYTES];
    key.copy_from_slice(&bytes);
    validate_secret_key(&key)?;
    Ok(key)
}

/// Persist a key as hex with owner-only permissions (S-01 key storage).
pub fn write_key_file(path: &Path, key: &[u8; DEFAULT_SECRET_KEY_BYTES]) -> Result<()> {
    write_private_file(path, encode_secret_key_hex(key).as_bytes())
}

/// Load the key at `path`, generating and storing a fresh high-entropy key
/// when the file does not exist yet. Existing files must be `0600` and pass
/// [`validate_secret_key`]. This is the helper behind a `keygen`-style CLI
/// verb and the broker's first-start key bootstrap.
pub fn load_or_generate_key_file(path: &Path) -> Result<[u8; DEFAULT_SECRET_KEY_BYTES]> {
    if path.is_file() {
        ensure_private_file(path, "secret key file")?;
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let key = parse_secret_key(&text)
            .map_err(|error| anyhow::anyhow!("secret key file {}: {error}", path.display()))?;
        return Ok(key);
    }
    let key = generate_secret_key();
    write_key_file(path, &key)
        .with_context(|| format!("writing generated secret key to {}", path.display()))?;
    tracing::info!(path = %path.display(), "generated a new high-entropy secret key file");
    Ok(key)
}

// ---------------------------------------------------------------------------
// Unified redaction (S-04, v1 D-05/D-06)
// ---------------------------------------------------------------------------

/// Substring needles for secret-shaped config keys, matched after
/// normalizing case and separators (`-`, `.`, `/`, space → `_`). This is a
/// superset of the three divergent redactor sets found by the audit:
/// diagnostics, `commands/config.rs`, and `host_config.rs`. Over-redaction is
/// the safer failure mode for display output.
pub const SECRET_KEY_NEEDLES: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "passphrase",
    "credential",
    "authorization",
    "key",
    "topic",
    "cookie",
];

/// True when a config key is secret-shaped. Normalizes separators so
/// `apiKey`, `api-key`, and `API_KEY` all match; also treats a bare `auth`
/// key (exactly) as secret while leaving compounds like `oauth_author` to
/// the substring needles (S-04: `ntfy_topic` matches `topic`).
pub fn is_secret_key(key: &str) -> bool {
    let normalized = key
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|ch| match ch {
            '-' | '.' | ' ' | '/' => '_',
            other => other,
        })
        .collect::<String>();
    normalized == "auth"
        || normalized == "cookies"
        || SECRET_KEY_NEEDLES
            .iter()
            .any(|needle| normalized.contains(needle))
}

/// True when a bare value looks like a literal credential: well-known token
/// prefixes, JWTs, PEM private-key blocks, `Bearer ` headers, or env-style
/// references that are *not* placeholders. Mirrors (and slightly widens)
/// `host_config.rs::looks_like_secret` so one policy serves all outputs.
pub fn looks_like_secret(text: &str) -> bool {
    let text = text.trim();
    if text.is_empty() || is_placeholder(text) {
        return false;
    }
    const PREFIXES: &[(&str, usize)] = &[
        ("sk-", 10),  // OpenAI-style secret keys (sk-, sk-proj-, sk-ant-)
        ("sk_", 12),  // Stripe secret keys (sk_live_, sk_test_)
        ("tok_", 12), // generic bearer-style tokens
        ("ghp_", 12), // GitHub classic PATs
        ("gho_", 12), // GitHub OAuth tokens
        ("ghu_", 12), // GitHub user-to-server tokens
        ("ghs_", 12), // GitHub server-to-server tokens
        ("ghr_", 12), // GitHub refresh tokens
        ("github_pat_", 12),
        ("xoxb-", 12),  // Slack bot tokens
        ("xoxp-", 12),  // Slack user tokens
        ("xoxa-", 12),  // Slack legacy tokens
        ("xapp-", 12),  // Slack app-level tokens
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
    if text.starts_with("-----BEGIN") && text.contains("PRIVATE KEY") {
        return true;
    }
    if text.len() > 7
        && text
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer "))
    {
        let token = text.get(7..).unwrap_or("").trim();
        return !token.is_empty() && !is_placeholder(token);
    }
    false
}

fn is_placeholder(text: &str) -> bool {
    let text = text.trim();
    if text.is_empty() {
        return true;
    }
    for (open, close) in [("{env:", "}"), ("${", "}"), ("env:", "")] {
        if let Some(inner) = text.strip_prefix(open) {
            let inner = inner.strip_suffix(close).unwrap_or(inner);
            let name = inner.trim();
            if !name.is_empty()
                && name
                    .chars()
                    .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_')
            {
                return true;
            }
        }
    }
    false
}

/// Redact a URL string in place: userinfo becomes `[redacted]`, secret-shaped
/// query values become `redacted`, and secret-shaped path segments (e.g. an
/// ntfy topic or an FCM registration token in the path) become
/// `[redacted]` (S-04, v1 D-06). Non-secret query parameters are preserved
/// so the report stays useful.
pub fn redact_url_in_place(text: &mut String) {
    let Ok(mut url) = url::Url::parse(text) else {
        return;
    };
    let mut changed = false;
    if !url.username().is_empty() || url.password().is_some() {
        let _ = url.set_username("[redacted]");
        let _ = url.set_password(Some("[redacted]"));
        changed = true;
    }
    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    if pairs.iter().any(|(key, _)| is_secret_key(key)) {
        {
            let mut query = url.query_pairs_mut();
            query.clear();
            for (key, value) in pairs {
                if is_secret_key(&key) {
                    query.append_pair(&key, "redacted");
                } else {
                    query.append_pair(&key, &value);
                }
            }
        }
        changed = true;
    }
    let segments: Vec<String> = url
        .path_segments()
        .map(|segments| segments.map(str::to_owned).collect())
        .unwrap_or_default();
    let redacted_segments: Vec<String> = segments
        .iter()
        .map(|segment| redact_path_segment(segment))
        .collect();
    if segments != redacted_segments {
        if let Ok(mut mut_segments) = url.path_segments_mut() {
            mut_segments.clear();
            for segment in &redacted_segments {
                mut_segments.push(segment);
            }
            changed = true;
        }
    }
    if changed {
        *text = url.to_string();
    }
}

/// A path segment is redacted when it looks like a literal credential or is
/// long enough to be an opaque token (mixed letters and digits, ≥12 chars).
/// Short readable slugs (`v1`, `deepseek-chat`) survive.
fn redact_path_segment(segment: &str) -> String {
    if segment.is_empty() {
        return segment.to_string();
    }
    if looks_like_secret(segment) {
        return "[redacted]".to_string();
    }
    let has_letter = segment.chars().any(|ch| ch.is_alphabetic());
    let has_digit = segment.chars().any(|ch| ch.is_numeric());
    if segment.len() >= 12 && has_letter && has_digit {
        return "[redacted]".to_string();
    }
    segment.to_string()
}

/// Recursively redact a JSON value for display: secret-shaped keys lose
/// their values (null stays null), bare secret-looking strings are replaced,
/// and other strings get URL-aware redaction. Replaces the three divergent
/// per-module redactors (S-04).
pub fn redact_value(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, value) in map.iter_mut() {
                if is_secret_key(key) {
                    if !value.is_null() {
                        *value = Value::String("[redacted]".into());
                    }
                } else {
                    redact_value(value);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_value(item);
            }
        }
        Value::String(text) => {
            if looks_like_secret(text) {
                *text = "[redacted]".into();
            } else {
                redact_url_in_place(text);
            }
        }
        _ => {}
    }
}

/// Non-mutating convenience wrapper around [`redact_value`].
pub fn redacted_copy(value: &Value) -> Value {
    let mut copy = value.clone();
    redact_value(&mut copy);
    copy
}

/// Redact a free-form text (log line, error message, crash dump): whole
/// strings that look like credentials are masked, otherwise URLs get
/// userinfo/query/path redaction when they parse.
pub fn redact_text_for_logs(text: &str) -> String {
    if looks_like_secret(text) {
        return "[redacted]".to_string();
    }
    let mut owned = text.to_string();
    redact_url_in_place(&mut owned);
    owned
}

/// Build a small redacted JSON object from `(key, value)` pairs — handy for
/// ad-hoc diagnostics maps that must not leak secrets.
pub fn redacted_object<'a>(entries: impl IntoIterator<Item = (&'a str, Value)>) -> Value {
    let mut map = Map::new();
    for (key, value) in entries {
        let mut value = value;
        if is_secret_key(key) && !value.is_null() {
            value = Value::String("[redacted]".into());
        } else {
            redact_value(&mut value);
        }
        map.insert(key.to_string(), value);
    }
    Value::Object(map)
}

// ---------------------------------------------------------------------------
// Environment / path hygiene (S-03)
// ---------------------------------------------------------------------------

/// Warn when broker secrets will be stored plaintext because no
/// `encryption_key_file` is configured (S-01). Call at broker startup after
/// config resolution; pair with [`load_or_generate_key_file`] so a weak or
/// missing key file is caught before secrets are persisted.
pub fn warn_plaintext_if_unencrypted(encryption_key_file: Option<&Path>) {
    if encryption_key_file.is_none() {
        tracing::warn!(
            "no broker encryption_key_file configured; provider credentials and \
             tokens will be stored plaintext at rest (0600 files only) — set \
             encryption_key_file and create a key with load_or_generate_key_file()"
        );
    }
}

/// Warn when discovered state directories are relative. `Paths::discover`
/// falls back to in-repo `.kongchi/...` paths when `HOME`/XDG variables are
/// unavailable (common for service units), which puts broker keys, the VAPID
/// private key, `kongchi.toml`, and the database inside the repository where
/// `git add .` can commit them. Call right after `Paths::discover()`.
pub fn warn_relative_state_paths(config: &Path, data: &Path, runtime: &Path) {
    let relative: Vec<&Path> = [config, data, runtime]
        .into_iter()
        .filter(|path| path.is_relative())
        .collect();
    if relative.is_empty() {
        return;
    }
    tracing::warn!(
        paths = ?relative,
        "state directories resolved to relative in-repo paths; secrets and the \
         database may be committed by `git add .` — set HOME or the \
         KONGCHI_CONFIG_DIR/KONGCHI_DATA_DIR/KONGCHI_RUNTIME_DIR environment \
         variables, and ignore these paths in .gitignore"
    );
}

// ---------------------------------------------------------------------------
// Bind hardening (S-07)
// ---------------------------------------------------------------------------

/// Reserve a loopback port *and keep the listener alive*, so the port cannot
/// be hijacked between selection and use. Replace the drop-listener
/// `free_port()` pattern: hold the returned listener for the lifetime of the
/// host (or hand its fd to the child process), then bind the real service.
pub fn reserve_loopback_port() -> Result<(u16, TcpListener)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .context("reserving a loopback port for a managed host")?;
    let port = listener
        .local_addr()
        .context("reading the reserved loopback port")?
        .port();
    Ok((port, listener))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn secret_key_needles_cover_topic_credential_auth_cookies() {
        assert!(is_secret_key("ntfy_topic"));
        assert!(is_secret_key("broker_credential"));
        assert!(is_secret_key("auth"));
        assert!(is_secret_key("set_cookies"));
        assert!(is_secret_key("API-KEY"));
        assert!(is_secret_key("accessToken"));
        // Non-secret fields stay visible.
        assert!(!is_secret_key("author"));
        assert!(!is_secret_key("hostname"));
        assert!(!is_secret_key("bind"));
    }

    #[test]
    fn looks_like_secret_matches_known_shapes() {
        assert!(looks_like_secret("sk-proj-abcdefghijklmnopqrstuvwxyz"));
        assert!(looks_like_secret("tok_abcdefghijklmnopqrstuvwxyz"));
        assert!(looks_like_secret(
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc"
        ));
        assert!(looks_like_secret("-----BEGIN RSA PRIVATE KEY-----"));
        assert!(looks_like_secret("Bearer tok_abcdefghijklmnopqrst"));
        assert!(!looks_like_secret("Bearer {env:KONGCHI_TOKEN}"));
        assert!(!looks_like_secret("deepseek-chat"));
        assert!(!looks_like_secret(""));
        assert!(!looks_like_secret("${KONGCHI_TOKEN}"));
        assert!(!looks_like_secret("{env:KONGCHI_BROKER_TOKEN}"));
    }

    #[test]
    fn redact_url_masks_userinfo_query_and_topic_path() {
        let mut url = "https://user:pass@ntfy.sh/curious-otter-42?token=abc123&topic=x".to_string();
        redact_url_in_place(&mut url);
        assert!(url.contains("[redacted]"), "{url}");
        assert!(url.contains("redacted"), "{url}");
        assert!(!url.contains("user:pass"), "{url}");
        assert!(!url.contains("abc123"), "{url}");
        // ntfy puts the topic in the path: it must not survive.
        let mut ntfy = "https://ntfy.sh/secret-topic-1234".to_string();
        redact_url_in_place(&mut ntfy);
        assert!(!ntfy.contains("secret-topic-1234"), "{ntfy}");
    }

    #[test]
    fn redact_value_masks_nested_secrets() {
        let mut value = json!({
            "notify": {
                "ntfy_topic": "my-private-topic",
                "ntfy_server": "ntfy.sh",
                "url": "https://user:hunter2@ntfy.sh/my-private-topic",
            },
            "broker": { "admin_token": "tok_verysecrettoken", "bind": "127.0.0.1:8788" },
            "count": 3,
        });
        redact_value(&mut value);
        assert_eq!(value["notify"]["ntfy_topic"], json!("[redacted]"));
        assert_eq!(value["notify"]["ntfy_server"], json!("ntfy.sh"));
        assert_eq!(value["broker"]["bind"], json!("127.0.0.1:8788"));
        assert_eq!(value["broker"]["admin_token"], json!("[redacted]"));
        assert_eq!(value["count"], json!(3));
        let rendered = value["notify"]["url"].as_str().unwrap();
        assert!(!rendered.contains("hunter2"), "{rendered}");
    }

    #[test]
    fn validate_secret_key_rejects_weak_keys() {
        // All-identical bytes: one distinct value, far below the floor.
        let weak = [b'a'; DEFAULT_SECRET_KEY_BYTES];
        assert!(validate_secret_key(&weak).is_err());
        let sequence: Vec<u8> = (0..DEFAULT_SECRET_KEY_BYTES as u8).collect();
        assert!(validate_secret_key(&sequence).is_err());
        let mut random = generate_secret_key();
        // A generated key may theoretically be weak; regenerate until valid.
        while validate_secret_key(&random).is_err() {
            random = generate_secret_key();
        }
        assert!(validate_secret_key(&random).is_ok());
    }

    #[test]
    fn parse_secret_key_accepts_hex_and_base64() {
        let key = generate_secret_key();
        let hex = encode_secret_key_hex(&key);
        assert_eq!(parse_secret_key(&hex).unwrap(), key);
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(key);
        assert_eq!(parse_secret_key(&b64).unwrap(), key);
        assert!(parse_secret_key("tooshort").is_err());
        // 64 hex chars of a repeated pattern are low-entropy.
        assert!(parse_secret_key(&"ab".repeat(32)).is_err());
    }

    #[test]
    fn write_private_file_is_atomic_and_owner_only() {
        let dir =
            std::env::temp_dir().join(format!("kongchi-secrets-test-{}", Uuid::new_v4().simple()));
        let path = dir.join("sub").join("secret.json");
        write_private_json(&path, &json!({ "token": "tok_abcdefghijklmnop" })).unwrap();
        assert!(path.is_file());
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("tok_abcdefghijklmnop"), "{raw}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata = std::fs::metadata(&path).unwrap();
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
            let dir_metadata = std::fs::metadata(dir.join("sub")).unwrap();
            assert_eq!(dir_metadata.permissions().mode() & 0o777, 0o700);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_or_generate_key_file_bootstraps_and_validates() {
        let dir = std::env::temp_dir().join(format!(
            "kongchi-secrets-key-test-{}",
            Uuid::new_v4().simple()
        ));
        let path = dir.join("broker.key");
        let key = load_or_generate_key_file(&path).unwrap();
        assert!(path.is_file());
        // Second call loads the same key instead of regenerating.
        let loaded = load_or_generate_key_file(&path).unwrap();
        assert_eq!(key, loaded);
        // A loose-permission key file is rejected on load.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_or_generate_key_file(&path).is_err());
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn warn_plaintext_helper_accepts_none_and_some() {
        // Smoke test: the helper never panics for either branch; the
        // observable contract (a tracing::warn! on None) needs a subscriber.
        warn_plaintext_if_unencrypted(None);
        warn_plaintext_if_unencrypted(Some(Path::new("/tmp/kongchi-test.key")));
    }

    #[test]
    fn harden_socket_path_tightens_socket_and_parent() {
        let dir = std::env::temp_dir().join(format!(
            "kongchi-secrets-sock-test-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let socket_path = dir.join("broker.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
        harden_socket_path(&socket_path).unwrap();
        drop(listener);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt, PermissionsExt};
            let metadata = std::fs::symlink_metadata(&socket_path).unwrap();
            assert!(metadata.file_type().is_socket());
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reserve_loopback_port_keeps_listener_usable() {
        let (port, listener) = reserve_loopback_port().unwrap();
        assert_ne!(port, 0);
        assert!(listener.local_addr().is_ok());
        // The listener is still bound: a second bind on the same port fails.
        assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_err());
    }

    #[test]
    fn reserved_port_is_free_for_the_child_once_the_reservation_is_released() {
        // The managed host reserves a port, then drops the reservation
        // listener right after spawning the child so the child can bind the
        // same port. While the listener is held the port is occupied; once it
        // is released the port must be bindable again.
        let (port, listener) = reserve_loopback_port().unwrap();
        assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_err());
        drop(listener);
        assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok());
    }
}
