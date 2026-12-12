//! Push notifications for things that need the user, via ntfy.sh.
//!
//! The daemon sweeps the store for attention items (blocked tasks, merge
//! decisions, plan approvals, approvals of playbook/devshell changes, and
//! operator-to-user messages) and pushes each one to the configured ntfy
//! topic. Pushes are fire-and-forget: a failure never blocks the daemon and
//! the item stays in the console inbox for the next sweep to retry.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine;
use kongchi_core::KongchiConfig;
use url::Url;

const DEFAULT_SERVER: &str = "https://ntfy.sh";
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// Cap for the in-memory dedup map. Beyond this the map starts over; an
/// occasional extra re-push after a flood is acceptable.
const DEDUP_CAP: usize = 4096;

/// The configured ntfy topic, if any.
pub fn ntfy_topic(config: &KongchiConfig) -> Option<&str> {
    config
        .notify
        .ntfy_topic
        .as_deref()
        .map(str::trim)
        .filter(|topic| !topic.is_empty())
}

/// Build the ntfy publish URL for a topic. A server without an explicit
/// scheme gets `https://`.
pub fn notification_url(config: &KongchiConfig, topic: &str) -> Option<Url> {
    let server = config
        .notify
        .ntfy_server
        .as_deref()
        .map(str::trim)
        .filter(|server| !server.is_empty())
        .unwrap_or(DEFAULT_SERVER);
    let server = if server.contains("://") {
        server.to_owned()
    } else {
        format!("https://{server}")
    };
    let mut url = Url::parse(&server).ok()?;
    url.path_segments_mut().ok()?.push(topic);
    Some(url)
}

/// Encode an ntfy header value: raw when ASCII-safe, RFC 2047 base64
/// otherwise (ntfy decodes both forms).
pub fn header_value(value: &str) -> String {
    if value.chars().all(|ch| ch.is_ascii()) {
        value.to_owned()
    } else {
        format!(
            "=?UTF-8?B?{}?=",
            base64::engine::general_purpose::STANDARD.encode(value)
        )
    }
}

/// Whether `key` was pushed within the reminder window. A zero cooldown
/// means "push each key exactly once".
fn suppressed(map: &HashMap<String, Instant>, key: &str, cooldown: Duration, now: Instant) -> bool {
    match map.get(key) {
        Some(_) if cooldown.is_zero() => true,
        Some(at) => now.duration_since(*at) < cooldown,
        None => false,
    }
}

fn record_push(map: &mut HashMap<String, Instant>, key: &str, now: Instant) {
    if map.len() >= DEDUP_CAP {
        map.clear();
    }
    map.insert(key.to_owned(), now);
}

fn pushed_map() -> &'static Mutex<HashMap<String, Instant>> {
    static PUSHED: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    PUSHED.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Fire-and-forget push of a user-attention event to the configured ntfy
/// topic.
///
/// `key` identifies the item: events sharing a key within the reminder
/// window (`notify.ntfy_reminder_secs`) are suppressed, so a still-unresolved
/// item does not spam the user on every sweep. No topic configured is a
/// no-op. Send failures are logged, never fatal: the item stays in the
/// console inbox and the next sweep retries it.
pub fn push_attention(
    config: &KongchiConfig,
    key: &str,
    title: &str,
    body: &str,
    priority: u8,
    tags: &[&str],
) {
    let Some(topic) = ntfy_topic(config) else {
        return;
    };
    let cooldown = Duration::from_secs(config.notify.ntfy_reminder_secs);
    let now = Instant::now();
    {
        let pushed = pushed_map();
        if let Ok(map) = pushed.lock() {
            if suppressed(&map, key, cooldown, now) {
                return;
            }
        }
    }
    let Some(url) = notification_url(config, topic) else {
        tracing::warn!("ntfy server or topic is not a valid URL; skipping attention push");
        return;
    };
    let mut request = reqwest::Client::new()
        .post(url)
        .header("Title", header_value(title))
        .header("Priority", priority.clamp(1, 5).to_string())
        .body(body.to_owned());
    if !tags.is_empty() {
        request = request.header("Tags", header_value(&tags.join(",")));
    }
    if let Some(token) = config
        .notify
        .ntfy_token
        .as_deref()
        .map(str::trim)
        .filter(|token| !token.is_empty())
    {
        request = request.bearer_auth(token);
    }
    let key = key.to_owned();
    tokio::spawn(async move {
        match request.timeout(HTTP_TIMEOUT).send().await {
            Ok(response) if response.status().is_success() => {
                tracing::debug!(key = %key, "attention push delivered");
                if let Ok(mut map) = pushed_map().lock() {
                    record_push(&mut map, &key, Instant::now());
                }
            }
            Ok(response) => {
                tracing::warn!(key = %key, status = %response.status(), "ntfy push rejected");
            }
            Err(error) => {
                tracing::warn!(key = %key, error = %error, "ntfy push failed");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_with(topic: Option<&str>, server: Option<&str>) -> KongchiConfig {
        let mut config = KongchiConfig::default();
        config.notify.ntfy_topic = topic.map(str::to_owned);
        config.notify.ntfy_server = server.map(str::to_owned);
        config
    }

    #[test]
    fn ntfy_topic_is_trimmed_and_optional() {
        assert_eq!(
            ntfy_topic(&config_with(Some("  my-topic  "), None)),
            Some("my-topic")
        );
        assert_eq!(ntfy_topic(&config_with(Some("   "), None)), None);
        assert_eq!(ntfy_topic(&config_with(None, None)), None);
    }

    #[test]
    fn notification_url_builds_publish_endpoints() {
        let url = notification_url(&config_with(Some("my-topic"), None), "my-topic").expect("url");
        assert_eq!(url.as_str(), "https://ntfy.sh/my-topic");
        let url = notification_url(
            &config_with(Some("topic"), Some("  ntfy.example.com/  ")),
            "topic",
        )
        .expect("url");
        assert_eq!(url.as_str(), "https://ntfy.example.com/topic");
        let url = notification_url(
            &config_with(Some("topic"), Some("http://127.0.0.1:8080")),
            "topic",
        )
        .expect("url");
        assert_eq!(url.as_str(), "http://127.0.0.1:8080/topic");
        assert!(
            notification_url(&config_with(Some("topic"), Some("not a url!!")), "topic").is_none()
        );
    }

    #[test]
    fn header_values_encode_non_ascii() {
        assert_eq!(header_value("Plain title"), "Plain title");
        let encoded = header_value("Título 🚀");
        assert!(encoded.starts_with("=?UTF-8?B?"), "{encoded}");
        let body = encoded
            .trim_start_matches("=?UTF-8?B?")
            .trim_end_matches("?=");
        assert_eq!(
            String::from_utf8(
                base64::engine::general_purpose::STANDARD
                    .decode(body)
                    .expect("base64")
            )
            .expect("utf8"),
            "Título 🚀"
        );
    }

    #[test]
    fn suppression_respects_the_reminder_window() {
        let mut map = HashMap::new();
        let now = Instant::now();
        let cooldown = Duration::from_secs(60);
        assert!(!suppressed(&map, "task:1:blocked", cooldown, now));
        record_push(&mut map, "task:1:blocked", now);
        assert!(suppressed(
            &map,
            "task:1:blocked",
            cooldown,
            now + Duration::from_secs(30)
        ));
        assert!(!suppressed(
            &map,
            "task:1:blocked",
            cooldown,
            now + Duration::from_secs(61)
        ));
        // Other keys are unaffected.
        assert!(!suppressed(&map, "task:2:blocked", cooldown, now));
        // A zero cooldown pushes each key exactly once.
        assert!(suppressed(
            &map,
            "task:1:blocked",
            Duration::ZERO,
            now + Duration::from_secs(3600)
        ));
    }
}
