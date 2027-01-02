use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::Mutex;

use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;

use crate::error::{Result, StoreError};
use crate::model::{
    review_verdicts, task_states, telemetry_kinds, AgentContext, AgentContextSection, AgentMessage,
    AgentSession, AgentTranscript, ArchiveCounts, ArchivedRun, ArchivedTask, BrokerLease,
    BrokerRequest, ChangeSet, ConsoleAudit, ConsoleAuthEvent, ConsoleUser, ConsoleUserSecret,
    ConsoleUserUpdate, Evidence, FileHit, Finding, ImplicitSerialPair, MergeConflict,
    MessageQuestion, NewAgentContext, NewAgentMessage, NewAgentTranscript, NewConsoleAudit,
    NewConsoleUser, NewEvidence, NewNixEnv, NewOperatorMessage, NewPushSubscription, NewReview,
    NewRun, NewTask, NewUsageEvent, NewUserMessage, NixEnv, OperatorMessage, PlanParallelism,
    PushSubscription, RepoDepApproval, RepoDevshell, RepoEntry, RepoNote, RepoPlaybook,
    RepoPlaybookProposal, RepoPlaybookVersion, RepoSettings, RetainedScope, Review, ReviewChurn,
    ReviewHistory, ReviewerSpend, Run, RunActivity, ScopeConflict, SearchMessage, SearchNote,
    SearchResults, SearchReview, SearchRun, SearchTask, Task, TaskDependency, TaskDispatchState,
    TaskEdit, TaskEditOutcome, TaskFailureState, TranscriptMatch, TranscriptSearch, UsageEvent,
    UsageReport, UsageRunSummary, UsageTotals, UserMessage, Worktree, CONSOLE_AUTH_EVENT_COLOR,
    REVIEW_ERROR_VERDICT,
};

const NOTE_BODY_MAX_BYTES: usize = 8 * 1024;
const NOTE_PATH_MAX_CHARS: usize = 120;
const NOTE_SEGMENT_MAX_CHARS: usize = 64;
const NOTE_MAX_DEPTH: usize = 4;
const NOTES_PER_REPO_MAX: usize = 200;
const NOTE_TAGS_MAX: usize = 8;
const PLAYBOOK_BODY_MAX_BYTES: usize = 16 * 1024;
const PLAYBOOK_VERSIONS_KEPT: i64 = 50;
/// Transcript search caps. Transcripts are the raw captured message
/// streams; search scans the newest candidates in scope and returns bounded
/// excerpts around the first match.
const TRANSCRIPT_SEARCH_CANDIDATES: i64 = 200;
const TRANSCRIPT_EXCERPT_MAX_CHARS: usize = 400;

/// Task-title limit shared with task creation and the console edit form.
pub const MAX_TASK_TITLE_CHARS: usize = 200;
/// Task-name limit for the git-style slug a task's branch carries. Shorter
/// than a run name: task slugs sit one level deeper
/// (`kongchi/<run>/<name>`), so they get long fast.
pub const MAX_TASK_NAME_CHARS: usize = 40;
/// Upper bound for an editable task budget, matching run-level guard rails.
pub const MAX_TASK_BUDGET_USD: f64 = 1000.0;
/// Editable task priority range (higher runs first).
pub const TASK_PRIORITY_MIN: i64 = 0;
pub const TASK_PRIORITY_MAX: i64 = 100;
/// Task write-scope limits (also enforced at creation).
pub const MAX_TASK_FILES: usize = 64;
pub const MAX_PUSH_ENDPOINT_CHARS: usize = 2048;
pub const MAX_PUSH_KEY_CHARS: usize = 512;
pub const MAX_TASK_FILE_CHARS: usize = 256;
pub const MAX_TASK_FILES_BYTES: usize = 8192;
/// Default approval-confidence floor for `create_review`: an approval below
/// it is not treated as a full pass and goes to a human instead. Callers
/// with a configured floor use `create_review_with_floor`.
pub const DEFAULT_REVIEW_CONFIDENCE_FLOOR: f64 = 0.7;
/// Per-task verification check limits (enforced by `set_task_checks`).
pub const MAX_TASK_CHECKS: usize = 20;
pub const MAX_TASK_CHECK_CHARS: usize = 500;
pub const MAX_TASK_CHECK_BYTES: usize = 4096;
/// Repeated non-productive outcomes that trip a task's circuit breaker.
pub const CIRCUIT_BREAKER_DEFAULT_THRESHOLD: i64 = 3;
pub const CIRCUIT_BREAKER_REASON: &str = "circuit_breaker_tripped";
/// Per-event telemetry retention; aligns with `telemetry::DEFAULT_RETENTION_EVENTS`.
pub const USAGE_EVENT_RETENTION: i64 = 2_000;
/// Retention caps for append-heavy tables (red-team F3): after each insert
/// only the newest rows in chronological order are kept, so a long-lived
/// database cannot grow without bound.
const AGENT_MESSAGE_RETENTION: i64 = 5_000;
const OPERATOR_MESSAGE_RETENTION: i64 = 5_000;
const USER_MESSAGE_RETENTION: i64 = 5_000;
const EVIDENCE_RETENTION: i64 = 2_000;
const AGENT_TRANSCRIPT_RETENTION: i64 = 2_000;
/// Valid run states (red-team E1). `update_run_state` rejects anything
/// outside this list. "created" is kept for legacy rows that the delete
/// rollback path may restore verbatim.
pub const RUN_STATES: &[&str] = &[
    "created",
    "plan_review",
    "running",
    "done",
    "cancelled",
    "deleting",
];
/// Task-state whitelist mirroring [`RUN_STATES`], so store callers cannot
/// write arbitrary state strings into the tasks table. Covers the full
/// lifecycle: creation, dispatch (`assigned`), execution, review verdicts,
/// merge transitions, terminal states, and the two review-recovery states
/// from `model::task_states`.
pub const TASK_STATES: &[&str] = &[
    "draft",
    "assigned",
    "ready",
    "running",
    "submitted",
    "verifying",
    "reviewing",
    "changes_requested",
    "blocked",
    "approved",
    "merging",
    "merged",
    "cancelled",
    "review_error",
    "awaiting_human_merge",
    "needs_rework",
];
const MAX_TELEMETRY_EVENT_BYTES: usize = 4096;
const TELEMETRY_EVENT_KINDS: &[&str] = &[
    telemetry_kinds::PROMPT_SIZE,
    telemetry_kinds::TASK_TITLE_LENGTH,
    telemetry_kinds::NOTES_USAGE,
    telemetry_kinds::SCOPE_WAIT,
    telemetry_kinds::ABANDONED_SPEND,
    telemetry_kinds::REVIEW_CHURN,
];
const MAX_FAILURE_CLASS_CHARS: usize = 64;
/// Longest accepted git object id (SHA-1 or SHA-256, plus a safety margin).
const MAX_BASE_SHA_CHARS: usize = 128;
/// Longest accepted run name. Keeps the name a short, readable git-style
/// slug; the name becomes part of the run's git branch names.
const MAX_RUN_NAME_CHARS: usize = 64;
const MAX_FAILURE_FINGERPRINT_CHARS: usize = 128;

/* ------------------------------------------- v2 store remediation (2026-12-15)
 * Size caps, retention windows, and normalization rules enforced at the store
 * write boundary so no caller (daemon API, MCP tools, tests) can grow the
 * database or store malformed values without bound. Mapping: fixes.md.
 */

/// Retention cap for lifecycle `events` rows (append-only telemetry).
const EVENT_RETENTION: i64 = 5_000;
/// Byte cap for one `events` payload; mirrors the telemetry cap. Oversized
/// payloads are truncated on a char boundary instead of failing the state
/// transition that emitted them.
const MAX_EVENT_PAYLOAD_BYTES: usize = 4096;
/// Retention cap for broker leases; expired leases are also dropped on insert.
const BROKER_LEASE_RETENTION: i64 = 1_000;
/// Retention cap for broker request telemetry (newest-N, like console_audit).
const BROKER_REQUEST_RETENTION: i64 = 10_000;
/// Retention cap for captured agent contexts (same lifecycle as transcripts).
const AGENT_CONTEXT_RETENTION: i64 = 2_000;
/// Byte cap for a stored agent-context prompt or one context section.
const MAX_AGENT_CONTEXT_FIELD_BYTES: usize = 256 * 1024;
/// Byte cap for agent/operator/user message bodies; mirrors `Messaging::send`.
const MAX_MESSAGE_BODY_BYTES: usize = 16 * 1024;
/// Byte cap for the operator-message `data` JSON payload.
const MAX_MESSAGE_DATA_BYTES: usize = 16 * 1024;
/// Character cap for message/evidence kind tags.
const MAX_KIND_CHARS: usize = 32;
/// Byte cap for short free-form fields: changeset summary, evidence
/// name/command/cwd, review reviewer.
const MAX_SHORT_FIELD_BYTES: usize = 4 * 1024;
/// Byte cap for evidence `output_tail` (raw command output).
const MAX_EVIDENCE_OUTPUT_BYTES: usize = 64 * 1024;
/// Byte cap for serialized list-shaped JSON columns (changeset files,
/// review findings).
const MAX_LIST_JSON_BYTES: usize = 64 * 1024;
/// Days a soft-deleted note tombstone is kept before hard purge (SD-07).
const NOTE_PURGE_AFTER_DAYS: i64 = 30;
/// Days an archived run is kept before hard purge (SD-08). Public so the
/// daemon maintenance tick can call the purges with the same policy.
pub const ARCHIVE_PURGE_AFTER_DAYS: i64 = 90;
/// Days a push subscription that is never refreshed is kept (SD-11 / v1 D-03).
const PUSH_SUBSCRIPTION_RETENTION_DAYS: i64 = 90;
/// Hard cap on stored push subscriptions; stale endpoints accumulate when
/// devices rotate keys without unsubscribing.
const PUSH_SUBSCRIPTION_MAX: i64 = 500;
/// Sanity cap for run-level budgets; the daemon enforces finite + >= 0, the
/// store adds an upper bound so an absurd value cannot disable the spend gate.
pub const MAX_RUN_BUDGET_USD: f64 = 1_000_000.0;
/// Valid create-time run modes (SD-05). Unknown modes are rejected at the
/// store boundary instead of silently mapping to a fallback state.
pub const RUN_MODES: &[&str] = &["auto", "plan_approval", "persistent"];

/// Valid task roles (SD-05). Roles are normalized (trim + lowercase) at the
/// store boundary so case/whitespace variants cannot defeat the
/// integrator-uniqueness index or the read-only-role scope rules.
pub const TASK_ROLES: &[&str] = &[
    "implementer",
    "architect",
    "reviewer",
    "redteam",
    "red-team",
    "integrator",
    "conflict",
];

pub fn normalize_note_path(raw: &str) -> Result<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(StoreError::Invalid("note path must not be empty".into()));
    }
    if raw.starts_with('/') || raw.ends_with('/') || raw.contains("//") {
        return Err(StoreError::Invalid(
            "note path must not start or end with / or contain //".into(),
        ));
    }
    let mut segments = Vec::new();
    for part in raw.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(StoreError::Invalid(
                "note path contains an empty or reserved segment".into(),
            ));
        }
        let mut normalized = String::new();
        let mut pending_dash = false;
        for ch in part.chars() {
            let lower = ch.to_ascii_lowercase();
            if lower.is_ascii_alphanumeric() || lower == '.' || lower == '_' || lower == '-' {
                if pending_dash && !normalized.is_empty() {
                    normalized.push('-');
                }
                normalized.push(lower);
                pending_dash = false;
            } else if ch.is_whitespace() {
                pending_dash = true;
            } else {
                return Err(StoreError::Invalid(format!(
                    "note path segment contains unsupported character {ch:?}"
                )));
            }
        }
        let normalized = normalized.trim_matches('-').to_owned();
        if normalized.is_empty() {
            return Err(StoreError::Invalid(
                "note path segment must contain letters or digits".into(),
            ));
        }
        if normalized.chars().count() > NOTE_SEGMENT_MAX_CHARS {
            return Err(StoreError::Invalid(format!(
                "note path segment exceeds {NOTE_SEGMENT_MAX_CHARS} characters"
            )));
        }
        segments.push(normalized);
    }
    if segments.len() > NOTE_MAX_DEPTH {
        return Err(StoreError::Invalid(format!(
            "note path exceeds {NOTE_MAX_DEPTH} segments"
        )));
    }
    if segments[0] == "_playbook" {
        return Err(StoreError::Invalid(
            "_playbook is reserved; use the playbook tools".into(),
        ));
    }
    let path = segments.join("/");
    if path.chars().count() > NOTE_PATH_MAX_CHARS {
        return Err(StoreError::Invalid(format!(
            "note path exceeds {NOTE_PATH_MAX_CHARS} characters"
        )));
    }
    Ok(path)
}

fn default_note_title(path: &str) -> String {
    path.rsplit('/')
        .next()
        .unwrap_or(path)
        .replace(['-', '_'], " ")
}

/// Extract the note links from a note body.
///
/// Links use the wiki form `[[note/path]]` or `[[note/path|label]]`, closed
/// on the same line. Targets are normalized with the same rules as note
/// paths, so `[[My Note]]` links to `my-note`. Targets that do not normalize
/// are skipped: links are advisory, and a malformed link must not fail the
/// note write. Results are deduplicated with order preserved.
pub fn extract_note_links(body: &str) -> Vec<String> {
    let mut links: Vec<String> = Vec::new();
    let mut rest = body;
    while let Some(start) = rest.find("[[") {
        let after = &rest[start + 2..];
        let line = after.split('\n').next().unwrap_or("");
        match line.find("]]") {
            Some(end) => {
                let token = &line[..end];
                let target = token.split('|').next().unwrap_or("").trim();
                if !target.is_empty() {
                    if let Ok(normalized) = normalize_note_path(target) {
                        if !links.contains(&normalized) {
                            links.push(normalized);
                        }
                    }
                }
                // Continue scanning after the closing "]]" on this line.
                rest = &after[end + 2..];
            }
            None => {
                // A stray "[[" without a closing "]]" on its line is plain
                // text; keep scanning from after it.
                rest = after;
            }
        }
    }
    links
}

/// True when `value` contains a control character other than the common
/// whitespace (space, tab, carriage return, newline) that user-supplied titles
/// and goals allow. Used to keep instruction-shaped control noise out of the
/// strings that get interpolated into agent prompts.
fn has_unwanted_control_chars(value: &str) -> bool {
    value
        .chars()
        .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\t' | '\r' | ' '))
}

fn normalize_tags(tags: &[String]) -> Result<Vec<String>> {
    let mut values = Vec::new();
    for tag in tags {
        let tag = tag.trim().to_ascii_lowercase().replace(' ', "-");
        if tag.is_empty() {
            continue;
        }
        if tag.chars().count() > 32 {
            return Err(StoreError::Invalid("note tag exceeds 32 characters".into()));
        }
        if !values.contains(&tag) {
            values.push(tag);
        }
    }
    if values.len() > NOTE_TAGS_MAX {
        return Err(StoreError::Invalid(format!(
            "note exceeds {NOTE_TAGS_MAX} tags"
        )));
    }
    Ok(values)
}

fn validate_note_body(body: &str) -> Result<()> {
    if body.trim().is_empty() {
        return Err(StoreError::Invalid("note body must not be empty".into()));
    }
    if body.len() > NOTE_BODY_MAX_BYTES {
        return Err(StoreError::Invalid(format!(
            "note body exceeds {NOTE_BODY_MAX_BYTES} bytes"
        )));
    }
    Ok(())
}

fn validate_playbook_body(body: &str) -> Result<()> {
    if body.len() > PLAYBOOK_BODY_MAX_BYTES {
        return Err(StoreError::Invalid(format!(
            "playbook body exceeds {PLAYBOOK_BODY_MAX_BYTES} bytes"
        )));
    }
    Ok(())
}

/* ------------------------- v2 store remediation: boundary helpers ---------- */

/// Canonical timestamp form: RFC3339 UTC with milliseconds and `Z`, the same
/// shape `now()` writes. Expiry columns are compared lexicographically, so
/// every caller-supplied timestamp is parsed and re-emitted here; a
/// second-precision (`…T21:00:00Z`) or offset-form (`…T21:00:00+00:00`) value
/// would otherwise sort wrongly against millis-`Z` values (SD-06).
fn normalize_timestamp(raw: &str, field: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StoreError::Invalid(format!("{field} must not be empty")));
    }
    DateTime::parse_from_rfc3339(trimmed)
        .map(|at| {
            at.with_timezone(&Utc)
                .to_rfc3339_opts(SecondsFormat::Millis, true)
        })
        .map_err(|_| StoreError::Invalid(format!("{field} must be an RFC3339 timestamp")))
}

/// Shift a timestamp by `delta_seconds` (negative goes back in time) and
/// re-emit it in the canonical millis-`Z` form, so computed cutoffs (e.g. the
/// session idle boundary) compare correctly against stored values.
fn shift_timestamp(base: &str, delta_seconds: i64) -> Result<String> {
    let parsed = DateTime::parse_from_rfc3339(base)
        .map_err(|_| StoreError::Invalid(format!("timestamp {base} must be RFC3339")))?;
    Ok((parsed + chrono::Duration::seconds(delta_seconds))
        .with_timezone(&Utc)
        .to_rfc3339_opts(SecondsFormat::Millis, true))
}

/// Kind tags (`note`, `question`, `handoff`, evidence kinds, …) are stored
/// verbatim and echoed into prompts; keep them short and prompt-safe.
fn validate_kind(value: &str, field: &str) -> Result<()> {
    if value.is_empty() {
        return Err(StoreError::Invalid(format!("{field} must not be empty")));
    }
    if value.chars().count() > MAX_KIND_CHARS {
        return Err(StoreError::Invalid(format!(
            "{field} must be {MAX_KIND_CHARS} characters or fewer"
        )));
    }
    if !value
        .chars()
        .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' || ch == '_')
    {
        return Err(StoreError::Invalid(format!(
            "{field} may only contain lowercase letters, digits, '-' and '_'"
        )));
    }
    Ok(())
}

fn check_byte_cap(value: &str, max: usize, field: &str) -> Result<()> {
    if value.len() > max {
        return Err(StoreError::Invalid(format!("{field} exceeds {max} bytes")));
    }
    Ok(())
}

/// Git-object-id-ish columns (`base_sha`, `head_sha`, `diff_sha256`,
/// `output_sha256`): non-empty, bounded, and free of whitespace/control noise.
/// Format is deliberately permissive (short ids, branch-pinned SHAs) to match
/// the existing `create_run` base_sha rule.
fn validate_sha_like(value: &str, field: &str) -> Result<()> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(StoreError::Invalid(format!("{field} must not be empty")));
    }
    if trimmed.chars().count() > MAX_BASE_SHA_CHARS {
        return Err(StoreError::Invalid(format!(
            "{field} must be {MAX_BASE_SHA_CHARS} characters or fewer"
        )));
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(StoreError::Invalid(format!(
            "{field} must not contain whitespace or control characters"
        )));
    }
    Ok(())
}

fn normalize_enum(value: &str, allowed: &[&str], field: &str) -> Result<String> {
    let normalized = value.trim().to_ascii_lowercase();
    if allowed.contains(&normalized.as_str()) {
        Ok(normalized)
    } else {
        Err(StoreError::Invalid(format!(
            "{field} must be one of: {}",
            allowed.join(", ")
        )))
    }
}

fn normalize_role(role: &str) -> Result<String> {
    normalize_enum(role, TASK_ROLES, "task role")
}

fn normalize_run_mode(mode: &str) -> Result<String> {
    normalize_enum(mode, RUN_MODES, "run mode")
}

/// Budgets must be finite and inside the sane range: NaN/Inf defeat the
/// spend gate (`spent_usd >= budget_usd` is false for NaN, so the gate never
/// trips), and unbounded values silently disable budget enforcement (SD-05).
fn validate_budget(value: f64, max: f64, field: &str) -> Result<()> {
    if !value.is_finite() || !(0.0..=max).contains(&value) {
        return Err(StoreError::Invalid(format!(
            "{field} must be a finite number between 0 and {max}"
        )));
    }
    Ok(())
}

/// Lexicographic-comparison-safe cutoff: canonical RFC3339 millis-`Z` for
/// "now minus `days`", matching the format `now()` writes into
/// `deleted_at`/`archived_at`/`updated_at`.
fn retention_cutoff(days: i64) -> String {
    (Utc::now() - chrono::Duration::days(days.max(0))).to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn is_token_char(ch: char) -> bool {
    ch.is_alphanumeric() || matches!(ch, '-' | '_' | '.' | '=' | '+' | '/')
}

/// Best-effort secret masking for free-form text persisted at rest (SD-11 /
/// v1 D-02..D-06). Covers the shapes the daemon log redactors cover plus the
/// common provider token prefixes and PEM private-key blocks. This is a
/// defense-in-depth pass at the store boundary; the secrets lane (lane 6)
/// owns the shared redaction list and may extend it.
fn redact_secret_like(text: &str) -> String {
    // Per-line masking (provider prefixes, `key = value` shapes, PEM blocks)
    // is delegated to `redact_secrets_in_line`; this wrapper adds the
    // multi-line PEM private-key block handling.
    let mut lines: Vec<String> = Vec::new();
    let mut in_pem = false;
    for line in text.split('\n') {
        let trimmed = line.trim();
        if in_pem {
            if trimmed.contains("-----END") && trimmed.contains("PRIVATE KEY") {
                in_pem = false;
                // Keep the original END line (e.g. "-----END RSA PRIVATE
                // KEY-----"): it names the key type and carries no secret.
                lines.push(trimmed.to_owned());
            } else {
                lines.push("[redacted]".to_owned());
            }
            continue;
        }
        if trimmed.contains("-----BEGIN") && trimmed.contains("PRIVATE KEY") {
            in_pem = true;
            lines.push(trimmed.to_owned());
            continue;
        }
        lines.push(redact_secrets_in_line(line));
    }
    lines.join("\n")
}

fn redact_secrets_in_line(line: &str) -> String {
    const TOKEN_PREFIXES: [&str; 12] = [
        "sk-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "xapp-",
        "AKIA",
        "AIza",
        "ya29.",
    ];
    const SECRET_KEYS: [&str; 9] = [
        "api_key",
        "apikey",
        "access_key",
        "private_key",
        "token",
        "password",
        "passwd",
        "secret",
        "key",
    ];
    let chars: Vec<char> = line.chars().collect();
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        let rest: String = chars[i..].iter().collect();
        // Bearer <token> -> Bearer ***
        if rest
            .get(..7)
            .is_some_and(|head| head.eq_ignore_ascii_case("bearer "))
        {
            out.extend("Bearer ***".chars());
            let mut j = i + 7;
            while j < chars.len() && is_token_char(chars[j]) {
                j += 1;
            }
            i = j;
            continue;
        }
        // Provider token prefixes: keep the prefix, mask the value run.
        let prefix = TOKEN_PREFIXES
            .iter()
            .find(|prefix| rest.starts_with(*prefix) && (i == 0 || !chars[i - 1].is_alphanumeric()))
            .map(|prefix| (*prefix).to_owned());
        if let Some(prefix) = prefix {
            out.extend(prefix.chars());
            out.push('*');
            out.push('*');
            out.push('*');
            let mut j = i + prefix.chars().count();
            while j < chars.len() && is_token_char(chars[j]) {
                j += 1;
            }
            i = j;
            continue;
        }
        // key = value / key: value / "key": "value" for secret-ish keys.
        let key = SECRET_KEYS
            .iter()
            .find(|key| {
                rest.len() >= key.len()
                    && rest
                        .get(..key.len())
                        .is_some_and(|head| head.eq_ignore_ascii_case(key))
                    && (i == 0 || !chars[i - 1].is_alphanumeric())
            })
            .map(|key| (*key).to_owned());
        if let Some(key) = key {
            let mut j = i + key.chars().count();
            // Skip up to three separator chars: quotes, ':', '=', spaces.
            let mut separators = 0;
            while j < chars.len()
                && separators < 3
                && matches!(chars[j], '"' | '\'' | ':' | '=' | ' ')
            {
                j += 1;
                separators += 1;
            }
            let quoted = j < chars.len() && (chars[j] == '"' || chars[j] == '\'');
            let quote = if quoted { Some(chars[j]) } else { None };
            if quoted {
                j += 1;
            }
            let value_start = j;
            while j < chars.len() && is_token_char(chars[j]) {
                j += 1;
            }
            if j > value_start {
                out.extend(key.chars());
                out.extend("=***".chars());
                if let Some(quote) = quote {
                    out.push(quote);
                }
                i = j;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out.into_iter().collect()
}

/* --------------------------- v2 SD-10: migration ledger -------------------- */

/// Schema migration ledger. `SCHEMA_BASELINE_VERSION` is the version stamped
/// once the additive baseline (`CREATE TABLE IF NOT EXISTS` + `ensure_column`
/// + backfills) has been applied. Future schema changes go in
/// `SCHEMA_MIGRATIONS` as ordered, idempotent entries: a migration that
/// rewrites tables (renames, type or constraint changes) belongs here rather
/// than in ad-hoc SQL, and records its reverse operation in `down` for
/// operators (`down` is documentation, not run automatically).
const SCHEMA_BASELINE_VERSION: i64 = 1;

struct SchemaMigration {
    version: i64,
    #[allow(dead_code)]
    name: &'static str,
    apply: fn(&Connection) -> Result<()>,
    #[allow(dead_code)]
    down: &'static str,
}

/// SD-09 (migration v2): `operator_sessions.session_id` had no uniqueness
/// constraint, while `operator_repo_for_session` resolves sessions with
/// `LIMIT 1` — duplicate ids across repos would resolve arbitrarily. Dedupe
/// (keeping the newest row per session_id), then add a unique index.
/// Idempotent.
fn migrate_operator_session_unique(conn: &Connection) -> Result<()> {
    conn.execute(
        "DELETE FROM operator_sessions
         WHERE id NOT IN (
             SELECT id FROM operator_sessions o2
             WHERE o2.session_id = operator_sessions.session_id
             ORDER BY created_at DESC, id DESC LIMIT 1
         )",
        [],
    )?;
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS operator_sessions_session_unique
         ON operator_sessions(session_id)",
        [],
    )?;
    Ok(())
}

/// SD-09 (migration v3): rebuild `events` to add the `run_id` FK for
/// databases created before the FK existed. Guarded so a fresh database
/// (whose baseline schema already carries the FK) skips the rewrite.
/// Idempotent: the rebuild recreates the same table; dangling legacy
/// run_ids are nulled rather than rejected.
fn migrate_events_run_fk(conn: &Connection) -> Result<()> {
    let sql: String = conn.query_row(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'events'",
        [],
        |row| row.get(0),
    )?;
    if sql.contains("REFERENCES runs") {
        return Ok(());
    }
    conn.execute_batch(
        "CREATE TABLE events_v3 (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             run_id TEXT REFERENCES runs(id) ON DELETE SET NULL,
             event_type TEXT NOT NULL,
             payload TEXT NOT NULL,
             created_at TEXT NOT NULL
         );
         INSERT INTO events_v3 (id, run_id, event_type, payload, created_at)
         SELECT id,
                CASE
                    WHEN run_id IS NULL OR run_id NOT IN (SELECT id FROM runs) THEN NULL
                    ELSE run_id
                END,
                event_type, payload, created_at
         FROM events;
         DROP TABLE events;
         ALTER TABLE events_v3 RENAME TO events;
         CREATE INDEX IF NOT EXISTS events_run_idx ON events(run_id, id);",
    )?;
    Ok(())
}

/// (migration v4): the `risk` field was removed from runs and tasks — it
/// was display-only and carried no scheduling or gating behaviour. Drop
/// the column where it exists. Idempotent.
fn migrate_drop_risk(conn: &Connection) -> Result<()> {
    for table in ["runs", "tasks"] {
        let columns: Vec<String> = conn
            .prepare(&format!("PRAGMA table_info({table})"))?
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<std::result::Result<_, _>>()?;
        if columns.iter().any(|name| name == "risk") {
            conn.execute_batch(&format!("ALTER TABLE {table} DROP COLUMN risk"))?;
        }
    }
    Ok(())
}

/// (migration v5): `resubmit_changeset` clears a head's reviews so
/// verification and review run afresh, which loses the verdict trail. Add
/// an append-only `review_history` table mirroring `reviews` plus a `round`
/// counter per head; the store dual-writes every recorded review, so the
/// trail survives the resubmit cleanup. Idempotent.
fn migrate_review_history(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS review_history (
            id TEXT PRIMARY KEY,
            task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
            changeset_id TEXT NOT NULL,
            head_sha TEXT NOT NULL,
            reviewer TEXT NOT NULL,
            verdict TEXT NOT NULL,
            confidence REAL NOT NULL,
            notes TEXT,
            findings_json TEXT NOT NULL DEFAULT '[]',
            round INTEGER NOT NULL,
            recorded_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS review_history_task_idx
            ON review_history(task_id, head_sha, round);",
    )?;
    Ok(())
}

/// (migration v6): a merged integrator means that integration pass is
/// complete, so the run can grow again and queue a fresh integrator. The
/// partial unique index only excluded `cancelled`, which would block the
/// second integrator; widen it to exclude `merged` too. The new index
/// covers a subset of the old one's rows, so existing data stays valid.
/// Idempotent.
fn migrate_integrator_unique_reopen(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "DROP INDEX IF EXISTS tasks_integrator_unique;
         CREATE UNIQUE INDEX IF NOT EXISTS tasks_integrator_unique
             ON tasks(run_id) WHERE role = 'integrator' AND state NOT IN ('cancelled', 'merged');",
    )?;
    Ok(())
}

/// (migration v7): `operator_messages.run_id` and `task_id` were NOT NULL,
/// which forced every operator wake to hang off a specific run and task.
/// Repo-level wakes — a user answering an inbox question that is not tied to
/// one run/task, for example — need those links optional. Rebuild the table
/// with nullable FKs (keeping the ON DELETE CASCADE semantics) and carry
/// every existing row and index across. Idempotent: a database whose links
/// are already nullable (fresh database on the new baseline) skips the
/// rebuild.
fn migrate_operator_message_optional_links(conn: &Connection) -> Result<()> {
    let run_not_null: i64 = conn
        .prepare("PRAGMA table_info(operator_messages)")?
        .query_map([], |row| {
            Ok((row.get::<_, String>(1)?, row.get::<_, i64>(3)?))
        })?
        .filter_map(|row| row.ok())
        .find(|(name, _)| name == "run_id")
        .map(|(_, not_null)| not_null)
        .unwrap_or(0);
    if run_not_null == 0 {
        return Ok(());
    }
    conn.execute_batch(
        "CREATE TABLE operator_messages_v7 (
             id TEXT PRIMARY KEY,
             repo TEXT NOT NULL,
             run_id TEXT REFERENCES runs(id) ON DELETE CASCADE,
             task_id TEXT REFERENCES tasks(id) ON DELETE CASCADE,
             session_id TEXT NOT NULL,
             kind TEXT NOT NULL,
             body TEXT NOT NULL,
             data TEXT,
             created_at TEXT NOT NULL,
             read_at TEXT,
             reply TEXT
         );
         INSERT INTO operator_messages_v7
             (id, repo, run_id, task_id, session_id, kind, body, data, created_at, read_at, reply)
         SELECT id, repo, run_id, task_id, session_id, kind, body, data, created_at, read_at, reply
         FROM operator_messages;
         DROP TABLE operator_messages;
         ALTER TABLE operator_messages_v7 RENAME TO operator_messages;
         CREATE INDEX IF NOT EXISTS operator_messages_repo_idx
             ON operator_messages(repo, read_at, created_at);",
    )?;
    Ok(())
}

/// Checks-redesign (migration v8): repo settings move out of the repo-local
/// `.kongchi/repo.toml` into the database. Additive and idempotent: a fresh
/// database already has the table from the base `SCHEMA`, so this only matters
/// for databases created before the change. Repo-level checks are not stored
/// here (they live in the tracked `kongchi_checks.toml`).
fn migrate_repo_settings(conn: &Connection) -> Result<()> {
    conn.execute(
        "CREATE TABLE IF NOT EXISTS repo_settings (
            repo TEXT PRIMARY KEY,
            base_branch TEXT NOT NULL,
            landing_mode TEXT NOT NULL,
            paths_json TEXT NOT NULL,
            deny_paths_json TEXT NOT NULL,
            agent_timeout_enabled INTEGER NOT NULL,
            agent_timeout_minutes INTEGER NOT NULL,
            implementer_retry_enabled INTEGER NOT NULL,
            implementer_retry_budget INTEGER NOT NULL,
            updated_at TEXT NOT NULL
        )",
        [],
    )?;
    Ok(())
}

const SCHEMA_MIGRATIONS: &[SchemaMigration] = &[
    SchemaMigration {
        version: 2,
        name: "operator_session_unique",
        apply: migrate_operator_session_unique,
        down: "DROP INDEX IF EXISTS operator_sessions_session_unique (deduped rows cannot be restored)",
    },
    SchemaMigration {
        version: 3,
        name: "events_run_fk",
        apply: migrate_events_run_fk,
        down: "rebuild events without the run_id FK (data-preserving reverse of migrate_events_run_fk)",
    },
    SchemaMigration {
        version: 4,
        name: "drop_risk",
        apply: migrate_drop_risk,
        down: "ADD COLUMN risk TEXT NOT NULL DEFAULT 'medium' to runs and tasks (per-row values cannot be restored)",
    },
    SchemaMigration {
        version: 5,
        name: "review_history",
        apply: migrate_review_history,
        down: "DROP TABLE IF EXISTS review_history (the append-only trail cannot be restored)",
    },
    SchemaMigration {
        version: 6,
        name: "integrator_unique_reopen",
        apply: migrate_integrator_unique_reopen,
        down: "DROP INDEX IF EXISTS tasks_integrator_unique; CREATE UNIQUE INDEX ... WHERE role = 'integrator' AND state != 'cancelled' (merged integrators would collide)",
    },
    SchemaMigration {
        version: 7,
        name: "operator_message_optional_links",
        apply: migrate_operator_message_optional_links,
        down: "rebuild operator_messages with run_id/task_id NOT NULL (repo-level messages without a run/task would violate the constraint)",
    },
    SchemaMigration {
        version: 8,
        name: "repo_settings",
        apply: migrate_repo_settings,
        down: "DROP TABLE IF EXISTS repo_settings (settings return to .kongchi/repo.toml; per-row values cannot be restored)",
    },
];

fn run_migrations(conn: &Connection, from: i64) -> Result<()> {
    for migration in SCHEMA_MIGRATIONS
        .iter()
        .filter(|migration| migration.version > from.max(SCHEMA_BASELINE_VERSION))
    {
        (migration.apply)(conn)?;
        conn.execute_batch(&format!("PRAGMA user_version = {}", migration.version))?;
    }
    Ok(())
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    goal TEXT NOT NULL,
    name TEXT,
    repo TEXT NOT NULL,
    base_branch TEXT NOT NULL,
    base_sha TEXT,
    state TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'auto',
    plan_approved_at TEXT,
    ends_at TEXT,
    landing_mode TEXT,

    budget_usd REAL NOT NULL,
    spent_usd REAL NOT NULL DEFAULT 0,
    nix_packages_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS runs_state_idx ON runs(state);

CREATE TABLE IF NOT EXISTS run_reviewer_spend (
    run_id TEXT PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE,
    budget_usd REAL NOT NULL DEFAULT 0,
    spent_usd REAL NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    name TEXT,
    role TEXT NOT NULL,

    state TEXT NOT NULL,
    -- SD-05: schema-level bounds mirroring the store-boundary checks
    -- (`TASK_PRIORITY_MIN`/`TASK_PRIORITY_MAX`, finite non-negative budget).
    priority INTEGER NOT NULL DEFAULT 50 CHECK (priority BETWEEN 0 AND 100),
    budget_usd REAL NOT NULL DEFAULT 0 CHECK (budget_usd >= 0 AND budget_usd < 1e12),
    spent_usd REAL NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS tasks_run_idx ON tasks(run_id, state);
CREATE UNIQUE INDEX IF NOT EXISTS tasks_integrator_unique
    ON tasks(run_id) WHERE role = 'integrator' AND state NOT IN ('cancelled', 'merged');

CREATE TABLE IF NOT EXISTS task_files (
    task_id TEXT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    files_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS task_checks (
    task_id TEXT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    checks_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS repo_settings (
    -- Daemon-managed repo settings, keyed by repo path. Repo-level checks are
    -- not here: they live in the tracked kongchi_checks.toml at the repo root.
    repo TEXT PRIMARY KEY,
    base_branch TEXT NOT NULL,
    landing_mode TEXT NOT NULL,
    paths_json TEXT NOT NULL,
    deny_paths_json TEXT NOT NULL,
    agent_timeout_enabled INTEGER NOT NULL,
    agent_timeout_minutes INTEGER NOT NULL,
    implementer_retry_enabled INTEGER NOT NULL,
    implementer_retry_budget INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS archived_runs (
    run_id TEXT PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE,
    archived_at TEXT NOT NULL,
    archived_by TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS archived_runs_at_idx ON archived_runs(archived_at DESC);

CREATE TABLE IF NOT EXISTS archived_tasks (
    task_id TEXT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    archived_at TEXT NOT NULL,
    archived_by TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS archived_tasks_at_idx ON archived_tasks(archived_at DESC);

CREATE TABLE IF NOT EXISTS task_dependencies (
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    depends_on_task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    PRIMARY KEY (task_id, depends_on_task_id),
    CHECK (task_id != depends_on_task_id)
);

CREATE INDEX IF NOT EXISTS task_dependencies_dep_idx
    ON task_dependencies(depends_on_task_id);

CREATE TABLE IF NOT EXISTS task_dispatch_state (
    task_id TEXT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    attempts INTEGER NOT NULL DEFAULT 0,
    error_class TEXT,
    reason TEXT,
    next_attempt_at TEXT,
    retryable INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS task_dispatch_state_due_idx
    ON task_dispatch_state(next_attempt_at);

CREATE TABLE IF NOT EXISTS worktrees (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL UNIQUE REFERENCES tasks(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    branch TEXT NOT NULL,
    base_sha TEXT,
    head_sha TEXT,
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    removed_at TEXT
);

CREATE INDEX IF NOT EXISTS worktrees_task_idx ON worktrees(task_id);

CREATE TABLE IF NOT EXISTS changesets (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    base_sha TEXT NOT NULL,
    head_sha TEXT NOT NULL,
    summary TEXT NOT NULL,
    diff_sha256 TEXT NOT NULL,
    files_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS changesets_task_idx ON changesets(task_id, created_at);

CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    changeset_id TEXT REFERENCES changesets(id) ON DELETE SET NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    command TEXT,
    cwd TEXT,
    exit_code INTEGER,
    duration_ms INTEGER,
    output_sha256 TEXT,
    output_tail TEXT,
    attestation_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS evidence_task_idx ON evidence(task_id, created_at);

CREATE TABLE IF NOT EXISTS reviews (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    changeset_id TEXT NOT NULL REFERENCES changesets(id) ON DELETE CASCADE,
    head_sha TEXT NOT NULL,
    reviewer TEXT NOT NULL,
    verdict TEXT NOT NULL,
    confidence REAL NOT NULL,
    notes TEXT,
    findings_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS reviews_task_idx ON reviews(task_id, created_at);

CREATE TABLE IF NOT EXISTS review_history (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    changeset_id TEXT NOT NULL,
    head_sha TEXT NOT NULL,
    reviewer TEXT NOT NULL,
    verdict TEXT NOT NULL,
    confidence REAL NOT NULL,
    notes TEXT,
    findings_json TEXT NOT NULL DEFAULT '[]',
    round INTEGER NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS review_history_task_idx
    ON review_history(task_id, head_sha, round);

CREATE TABLE IF NOT EXISTS agent_sessions (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    session_id TEXT NOT NULL UNIQUE,
    host TEXT,
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    ended_at TEXT
);

CREATE INDEX IF NOT EXISTS agent_sessions_task_idx ON agent_sessions(task_id, role, state);

CREATE TABLE IF NOT EXISTS agent_contexts (
    id TEXT PRIMARY KEY,
    agent_session_id TEXT NOT NULL UNIQUE REFERENCES agent_sessions(id) ON DELETE CASCADE,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    run_id TEXT REFERENCES runs(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    prompt TEXT NOT NULL,
    sections_json TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    estimated_tokens INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS agent_contexts_task_idx
    ON agent_contexts(task_id, created_at DESC);

CREATE TABLE IF NOT EXISTS agent_transcripts (
    id TEXT PRIMARY KEY,
    agent_session_id TEXT NOT NULL UNIQUE REFERENCES agent_sessions(id) ON DELETE CASCADE,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    run_id TEXT REFERENCES runs(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    messages_json TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS agent_transcripts_task_idx
    ON agent_transcripts(task_id, created_at DESC);

CREATE INDEX IF NOT EXISTS agent_transcripts_run_idx
    ON agent_transcripts(run_id, created_at DESC);

CREATE TABLE IF NOT EXISTS nix_envs (
    hash TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    repo TEXT,
    source_sha TEXT,
    source_hash TEXT,
    packages_json TEXT NOT NULL DEFAULT '[]',
    env_json TEXT NOT NULL DEFAULT '{}',
    env_file TEXT NOT NULL,
    store_path TEXT,
    state TEXT NOT NULL,
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS nix_envs_repo_idx
    ON nix_envs(repo, updated_at DESC);

CREATE TABLE IF NOT EXISTS task_nix_envs (
    task_id TEXT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    env_hash TEXT NOT NULL REFERENCES nix_envs(hash),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS repo_devshells (
    repo TEXT NOT NULL,
    source_hash TEXT NOT NULL,
    source_sha TEXT NOT NULL,
    files_json TEXT,
    status TEXT NOT NULL,
    env_hash TEXT,
    error TEXT,
    requested_at TEXT NOT NULL,
    approved_by TEXT,
    approved_at TEXT,
    rejected_by TEXT,
    rejected_at TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (repo, source_hash)
);

CREATE INDEX IF NOT EXISTS repo_devshells_repo_idx
    ON repo_devshells(repo, updated_at DESC);

CREATE TABLE IF NOT EXISTS repo_dep_approvals (
    repo TEXT NOT NULL,
    source_hash TEXT NOT NULL,
    source_sha TEXT NOT NULL,
    diff_json TEXT,
    status TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    approved_by TEXT,
    approved_at TEXT,
    rejected_by TEXT,
    rejected_at TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (repo, source_hash)
);

CREATE INDEX IF NOT EXISTS repo_dep_approvals_repo_idx
    ON repo_dep_approvals(repo, updated_at DESC);

CREATE TABLE IF NOT EXISTS agent_messages (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    from_task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    from_session_id TEXT NOT NULL,
    to_task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL,
    read_at TEXT,
    from_operator INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS agent_messages_inbox_idx
    ON agent_messages(to_task_id, read_at, created_at);

CREATE TABLE IF NOT EXISTS operator_messages (
    id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    -- SD-09: FK so operator messages cannot outlive their run once a
    -- hard-delete path exists; CASCADE removes them with the run. The links
    -- are nullable so repo-level wakes (e.g. a user answering an inbox
    -- question not tied to a specific run/task) need not reference one.
    run_id TEXT REFERENCES runs(id) ON DELETE CASCADE,
    task_id TEXT REFERENCES tasks(id) ON DELETE CASCADE,
    session_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    body TEXT NOT NULL,
    data TEXT,
    created_at TEXT NOT NULL,
    read_at TEXT,
    reply TEXT
);

CREATE INDEX IF NOT EXISTS operator_messages_repo_idx
    ON operator_messages(repo, read_at, created_at);

CREATE TABLE IF NOT EXISTS user_messages (
    id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    -- SD-09: FK links so a future hard-delete path cannot orphan messages;
    -- SET NULL keeps repo-scoped messages when a run/task is purged.
    run_id TEXT REFERENCES runs(id) ON DELETE SET NULL,
    task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    -- Optional questions the user can answer (JSON array), and the user's
    -- answers keyed by question id (JSON object). Both nullable: a plain
    -- notification has no questions, and an unanswered message has no answers.
    questions TEXT,
    answers TEXT,
    created_at TEXT NOT NULL,
    read_at TEXT,
    notified_at TEXT
);

CREATE INDEX IF NOT EXISTS user_messages_repo_idx
    ON user_messages(repo, created_at DESC);

CREATE TABLE IF NOT EXISTS console_users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    color TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0,
    disabled INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS console_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES console_users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS console_sessions_user_idx
    ON console_sessions(user_id, expires_at);

CREATE TABLE IF NOT EXISTS console_repo_grants (
    user_id TEXT NOT NULL REFERENCES console_users(id) ON DELETE CASCADE,
    repo TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (user_id, repo)
);

CREATE INDEX IF NOT EXISTS console_repo_grants_repo_idx
    ON console_repo_grants(repo, user_id);

CREATE TABLE IF NOT EXISTS console_audit (
    id TEXT PRIMARY KEY,
    -- SD-09: deliberately no FK on `user_id` — audit rows must survive user
    -- deletion (forensic trail), so a dangling user_id is acceptable here.
    user_id TEXT,
    user_name TEXT NOT NULL,
    user_color TEXT NOT NULL,
    action TEXT NOT NULL,
    repo TEXT,
    target TEXT,
    detail TEXT,
    status INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS console_audit_created_idx
    ON console_audit(created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS merge_conflicts (
    id TEXT PRIMARY KEY,
    -- SD-09: FK links; a conflict belongs to its run and, when resolved, to
    -- the resolution task (SET NULL keeps the conflict record if the task
    -- is purged).
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    resolution_task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
    run_head TEXT NOT NULL,
    task_head TEXT NOT NULL,
    files TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS merge_conflicts_task_idx
    ON merge_conflicts(task_id, status);

CREATE TABLE IF NOT EXISTS broker_leases (
    id TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    run_id TEXT,
    task_id TEXT,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE INDEX IF NOT EXISTS broker_leases_host_idx ON broker_leases(host, issued_at);

CREATE TABLE IF NOT EXISTS broker_requests (
    id TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT,
    status INTEGER NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS broker_requests_host_idx ON broker_requests(host, created_at);

CREATE TABLE IF NOT EXISTS usage_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    run_id TEXT,
    task_id TEXT,
    kind TEXT NOT NULL,
    event_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    archived_at TEXT,
    archived_by TEXT
);

CREATE INDEX IF NOT EXISTS usage_events_kind_idx ON usage_events(kind, id);
CREATE INDEX IF NOT EXISTS usage_events_run_idx ON usage_events(run_id, id);

CREATE TABLE IF NOT EXISTS task_failure_state (
    task_id TEXT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    failure_class TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    streak INTEGER NOT NULL DEFAULT 0,
    tripped INTEGER NOT NULL DEFAULT 0,
    reason TEXT,
    last_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT,
    event_type TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS events_run_idx ON events(run_id, id);

CREATE TABLE IF NOT EXISTS repos (
    path TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    added_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS removed_repos (
    path TEXT PRIMARY KEY,
    removed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS repo_notes (
    id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    path TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    tags TEXT NOT NULL DEFAULT '[]',
    pinned INTEGER NOT NULL DEFAULT 0,
    author_kind TEXT NOT NULL,
    author_task_id TEXT,
    author_role TEXT,
    revision INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT,
    UNIQUE(repo, path)
);

CREATE INDEX IF NOT EXISTS repo_notes_prefix_idx
    ON repo_notes(repo, path);

CREATE INDEX IF NOT EXISTS repo_notes_updated_idx
    ON repo_notes(repo, updated_at DESC);

CREATE TABLE IF NOT EXISTS repo_playbooks (
    repo TEXT PRIMARY KEY,
    body TEXT NOT NULL DEFAULT '',
    revision INTEGER NOT NULL DEFAULT 0,
    updated_by_kind TEXT NOT NULL,
    updated_by_id TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS repo_playbook_versions (
    id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    revision INTEGER NOT NULL,
    body TEXT NOT NULL,
    author_kind TEXT NOT NULL,
    author_id TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS repo_playbook_versions_idx
    ON repo_playbook_versions(repo, revision DESC);

CREATE TABLE IF NOT EXISTS repo_playbook_proposals (
    id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    body TEXT NOT NULL,
    base_revision INTEGER NOT NULL,
    status TEXT NOT NULL,
    proposed_by_kind TEXT NOT NULL,
    proposed_by_id TEXT,
    created_at TEXT NOT NULL,
    decided_at TEXT,
    decided_by TEXT,
    decision_note TEXT
);

CREATE INDEX IF NOT EXISTS repo_playbook_proposals_idx
    ON repo_playbook_proposals(repo, status, created_at DESC);

CREATE TABLE IF NOT EXISTS operator_sessions (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS push_subscriptions (
    endpoint TEXT PRIMARY KEY,
    p256dh TEXT NOT NULL,
    auth TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"#;

/// A single-writer SQLite store with WAL enabled.
pub struct Store {
    conn: Mutex<Connection>,
}

pub struct RepoNoteWrite<'a> {
    pub repo: &'a str,
    pub path: &'a str,
    pub title: Option<&'a str>,
    pub body: &'a str,
    pub tags: &'a [String],
    pub author_kind: &'a str,
    pub author_task_id: Option<&'a str>,
    pub author_role: Option<&'a str>,
    pub expected_revision: Option<i64>,
    pub pinned: Option<bool>,
}

pub struct RepoNoteMove<'a> {
    pub repo: &'a str,
    pub from: &'a str,
    pub to: &'a str,
    pub expected_revision: i64,
    pub author_kind: &'a str,
    pub author_task_id: Option<&'a str>,
    pub author_role: Option<&'a str>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.initialize()?;
        // SD-11 / v1 D-02: the store holds password hashes, session hashes,
        // push secrets, and all agent history; tighten the DB file (and its
        // WAL/SHM companions) from the default umask perms to owner-only.
        // Best-effort: a failure here must not block opening an existing
        // database whose metadata the caller may not own.
        #[cfg(unix)]
        set_store_file_perms(path);
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.initialize()?;
        Ok(store)
    }

    fn initialize(&self) -> Result<()> {
        let mut conn = self.lock()?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        // SD-10: the whole additive baseline (tables, columns, backfills) and
        // the versioned migration ledger run inside one transaction, so a
        // partial failure can never leave mixed-format state behind.
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA)?;
        ensure_column(&tx, "runs", "base_sha", "TEXT")?;
        ensure_column(&tx, "runs", "name", "TEXT")?;
        ensure_column(&tx, "tasks", "name", "TEXT")?;
        ensure_column(&tx, "runs", "mode", "TEXT NOT NULL DEFAULT 'auto'")?;
        ensure_column(&tx, "runs", "plan_approved_at", "TEXT")?;
        ensure_column(&tx, "runs", "ends_at", "TEXT")?;
        ensure_column(&tx, "runs", "landing_mode", "TEXT")?;
        ensure_column(&tx, "repo_devshells", "rejected_by", "TEXT")?;
        ensure_column(&tx, "repo_devshells", "rejected_at", "TEXT")?;
        ensure_column(&tx, "repo_devshells", "files_json", "TEXT")?;
        ensure_column(
            &tx,
            "runs",
            "nix_packages_json",
            "TEXT NOT NULL DEFAULT '[]'",
        )?;
        ensure_column(
            &tx,
            "agent_messages",
            "from_operator",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        // Inbox-message questions are additive: databases created before the
        // question feature stay readable, with questions/answers defaulting to
        // NULL (a plain notification has no questions; unanswered has no
        // answers). No destructive rewrite needed.
        ensure_column(&tx, "user_messages", "questions", "TEXT")?;
        ensure_column(&tx, "user_messages", "answers", "TEXT")?;
        // Archive columns are additive so databases created before archive
        // support stay readable without a destructive table rewrite.
        ensure_column(&tx, "usage_events", "archived_at", "TEXT")?;
        ensure_column(&tx, "usage_events", "archived_by", "TEXT")?;
        tx.execute_batch(
            "CREATE INDEX IF NOT EXISTS usage_events_archived_idx
                 ON usage_events(archived_at, id);",
        )?;
        // One canonical scope form. Rewrites only rows whose stored JSON is not
        // already canonical, so running initialize twice is a no-op.
        backfill_task_files(&tx)?;
        // Additive, idempotent backfill for runs created before reviewer spend
        // was tracked. A missing row means zero reviewer budget/spend.
        tx.execute(
            "INSERT INTO run_reviewer_spend (run_id, budget_usd, spent_usd, updated_at)
             SELECT id, 0, 0, updated_at FROM runs
             WHERE NOT EXISTS (
                 SELECT 1 FROM run_reviewer_spend s WHERE s.run_id = runs.id
             )",
            [],
        )?;
        // SD-10: apply the versioned migration ledger (idempotent) and stamp
        // `PRAGMA user_version` so future non-additive changes have a tracked
        // path. A database at the current version skips them entirely.
        let version: i64 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        run_migrations(&tx, version)?;
        tx.commit()?;
        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.conn.lock().map_err(|_| StoreError::Lock)
    }

    pub fn create_run(&self, input: NewRun) -> Result<Run> {
        if input.goal.trim().is_empty() {
            return Err(StoreError::Conflict("run goal must not be empty".into()));
        }
        if input.goal.chars().count() > 600 {
            return Err(StoreError::Conflict(
                "run goal must be 600 characters or fewer; put detail in a plans/<run-id> note"
                    .into(),
            ));
        }
        if has_unwanted_control_chars(&input.goal) {
            return Err(StoreError::Conflict(
                "run goal must not contain control characters".into(),
            ));
        }
        let id = format!("run_{}", Uuid::new_v4().simple());
        let now = now();
        // SD-05: normalize/whitelist the create-path enums and range-check
        // the budget at the store boundary (single source of truth), so a
        // caller that bypasses the daemon API cannot store case/whitespace
        // variants ("REVIEWER ") or NaN/Inf budgets that make the spend gate
        // (`spent_usd >= budget_usd`) fail open.
        let mode = normalize_run_mode(&input.mode)?;
        validate_budget(input.budget_usd, MAX_RUN_BUDGET_USD, "run budget_usd")?;
        let repo = input.repo.trim();
        if repo.is_empty() || repo.len() > 4096 || has_unwanted_control_chars(repo) {
            return Err(StoreError::Invalid(
                "run repo must be a non-empty path of at most 4096 bytes without control characters"
                    .into(),
            ));
        }
        let base_branch = input.base_branch.trim();
        if base_branch.is_empty()
            || base_branch.chars().count() > MAX_TASK_FILE_CHARS
            || has_unwanted_control_chars(base_branch)
        {
            return Err(StoreError::Invalid(
                "run base_branch must be a non-empty branch name of at most 256 characters".into(),
            ));
        }
        // The run name is operator-facing and names the run's git branches
        // (`kongchi/<name>/…`). Resolve it at the store boundary so every
        // caller (API, MCP, tests) gets the same normalized, de-duplicated
        // git-style slug.
        let state = if matches!(mode.as_str(), "auto" | "persistent") {
            "running"
        } else {
            "plan_review"
        };
        let base_sha = match input.base_sha.as_deref().map(str::trim) {
            Some("") => {
                return Err(StoreError::Invalid(
                    "base_sha must not be empty once resolved".into(),
                ))
            }
            Some(sha) if sha.len() > MAX_BASE_SHA_CHARS => {
                return Err(StoreError::Invalid(format!(
                    "base_sha must be {MAX_BASE_SHA_CHARS} characters or fewer"
                )))
            }
            Some(sha) if sha.chars().any(|ch| ch.is_whitespace() || ch.is_control()) => {
                return Err(StoreError::Invalid(
                    "base_sha must not contain whitespace or control characters".into(),
                ))
            }
            Some(sha) => Some(sha.to_owned()),
            None => None,
        };
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        // SD-06: normalize caller-supplied timestamps to canonical RFC3339
        // millis-`Z` so lexicographic expiry comparisons stay correct.
        let ends_at = input
            .ends_at
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| normalize_timestamp(value, "run ends_at"))
            .transpose()?;
        let name = resolve_run_name(&tx, repo, input.name.as_deref(), &input.goal, &id)?;
        tx.execute(
            "INSERT INTO runs
             (id, goal, name, repo, base_branch, base_sha, state, mode, plan_approved_at, ends_at,
              landing_mode, budget_usd, spent_usd, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, ?10, ?11, 0, ?12, ?12)",
            params![
                id,
                input.goal,
                name,
                repo,
                base_branch,
                base_sha,
                state,
                mode,
                ends_at,
                input.landing_mode,
                input.budget_usd,
                now,
            ],
        )?;
        // Reviewer spend is a separate ledger row from run/task spend.
        tx.execute(
            "INSERT INTO run_reviewer_spend (run_id, budget_usd, spent_usd, updated_at)
             VALUES (?1, 0, 0, ?2)",
            params![id, now],
        )?;
        tx.commit()?;
        drop(conn);
        // SD-08: opportunistic hard purge of stale archived runs and tasks
        // so the DB cannot grow monotonically; best-effort housekeeping, a
        // purge failure must not fail run creation.
        let _ = self.purge_archived_runs(ARCHIVE_PURGE_AFTER_DAYS);
        let _ = self.purge_archived_tasks(ARCHIVE_PURGE_AFTER_DAYS);
        self.get_run(&id)?
            .ok_or_else(|| StoreError::NotFound(id.clone()))
    }

    pub fn get_run(&self, id: &str) -> Result<Option<Run>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, goal, name, repo, base_branch, base_sha, state, mode, plan_approved_at, ends_at,
                    landing_mode, budget_usd, spent_usd, created_at, updated_at
             FROM runs
             WHERE id = ?1
               AND NOT EXISTS (
                   SELECT 1 FROM archived_runs a WHERE a.run_id = runs.id
               )",
            params![id],
            map_run,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Read a run even when it is archived.
    pub fn get_run_including_archived(&self, id: &str) -> Result<Option<Run>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, goal, name, repo, base_branch, base_sha, state, mode, plan_approved_at, ends_at,
                    landing_mode, budget_usd, spent_usd, created_at, updated_at
             FROM runs WHERE id = ?1",
            params![id],
            map_run,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Read the pinned base SHA for a run. `None` means it was never resolved.
    pub fn run_base_sha(&self, run_id: &str) -> Result<Option<String>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT base_sha FROM runs WHERE id = ?1",
            params![run_id],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()
        .map_err(StoreError::from)?
        .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))
    }

    /// Pin a run's base SHA. Once resolved the value is immutable so every
    /// worktree and change set in the run shares the same base commit.
    pub fn set_run_base_sha(&self, run_id: &str, base_sha: &str) -> Result<Run> {
        let base_sha = base_sha.trim();
        if base_sha.is_empty() {
            return Err(StoreError::Invalid(
                "base_sha must not be empty once resolved".into(),
            ));
        }
        if base_sha.len() > MAX_BASE_SHA_CHARS {
            return Err(StoreError::Invalid(format!(
                "base_sha must be {MAX_BASE_SHA_CHARS} characters or fewer"
            )));
        }
        if base_sha
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(StoreError::Invalid(
                "base_sha must not contain whitespace or control characters".into(),
            ));
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        ensure_run_mutable(&tx, run_id)?;
        let current: Option<Option<String>> = tx
            .query_row(
                "SELECT base_sha FROM runs WHERE id = ?1",
                params![run_id],
                |row| row.get(0),
            )
            .optional()?;
        let current = current.ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))?;
        if let Some(existing) = current {
            let existing = existing.trim();
            if existing == base_sha {
                drop(tx);
                drop(conn);
                return self
                    .get_run_including_archived(run_id)?
                    .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")));
            }
            if !existing.is_empty() {
                return Err(StoreError::Conflict(format!(
                    "run {run_id} base sha is already pinned to {existing}"
                )));
            }
        }
        tx.execute(
            "UPDATE runs SET base_sha = ?1, updated_at = ?2 WHERE id = ?3",
            params![base_sha, now(), run_id],
        )?;
        tx.commit()?;
        drop(conn);
        self.get_run_including_archived(run_id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))
    }

    /// Return the pinned base SHA or a stable conflict error when the run has
    /// not resolved its base yet. Worktree creation and dispatch must call this.
    pub fn require_run_base_sha(&self, run_id: &str) -> Result<String> {
        match self.run_base_sha(run_id)? {
            Some(sha) if !sha.trim().is_empty() => Ok(sha),
            _ => Err(StoreError::Conflict(format!(
                "run {run_id} has no resolved base sha"
            ))),
        }
    }

    pub fn list_runs(&self) -> Result<Vec<Run>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, goal, name, repo, base_branch, base_sha, state, mode, plan_approved_at, ends_at,
                    landing_mode, budget_usd, spent_usd, created_at, updated_at
             FROM runs
             WHERE NOT EXISTS (
                 SELECT 1 FROM archived_runs a WHERE a.run_id = runs.id
             )
             ORDER BY created_at DESC, id DESC LIMIT 200",
        )?;
        let rows = statement.query_map([], map_run)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn count_runs(&self) -> Result<usize> {
        let conn = self.lock()?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM runs r
             WHERE NOT EXISTS (
                 SELECT 1 FROM archived_runs a WHERE a.run_id = r.id
             )",
            [],
            |row| row.get(0),
        )?;
        Ok(count as usize)
    }

    pub fn active_runs(&self) -> Result<Vec<Run>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, goal, name, repo, base_branch, base_sha, state, mode, plan_approved_at, ends_at,
                    landing_mode, budget_usd, spent_usd, created_at, updated_at
             FROM runs
             WHERE state = 'running'
               AND NOT EXISTS (
                   SELECT 1 FROM archived_runs a WHERE a.run_id = runs.id
               )
             ORDER BY created_at ASC",
        )?;
        let rows = statement.query_map([], map_run)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Soft-delete a run by archiving it. Tasks, change sets, evidence, and
    /// reviews stay readable, and the run's usage events are exempt from live
    /// retention pruning. Default reads hide the run. Idempotent: a second call
    /// still reports `true` for an existing run.
    pub fn delete_run(&self, id: &str) -> Result<bool> {
        if self.get_run_including_archived(id)?.is_none() {
            return Ok(false);
        }
        self.archive_run(id, "system:delete")?;
        Ok(true)
    }

    /* ------------------------------------------------------------- archive */

    /// Archive a run. Idempotent: the original archive timestamp and actor are
    /// returned when the run is already archived. Refuses with `Conflict`
    /// while any agent session for the run is `starting` or `running`.
    pub fn archive_run(&self, run_id: &str, actor: &str) -> Result<ArchivedRun> {
        let actor = if actor.trim().is_empty() {
            "operator"
        } else {
            actor.trim()
        };
        let now = now();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM runs WHERE id = ?1)",
            params![run_id],
            |row| row.get(0),
        )?;
        if !exists {
            return Err(StoreError::NotFound(format!("run {run_id}")));
        }
        let already_archived: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM archived_runs WHERE run_id = ?1)",
            params![run_id],
            |row| row.get(0),
        )?;
        if !already_archived {
            let active_agents: bool = tx.query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM agent_sessions s
                     JOIN tasks t ON t.id = s.task_id
                     WHERE t.run_id = ?1 AND s.state IN ('starting', 'running')
                 )",
                params![run_id],
                |row| row.get(0),
            )?;
            if active_agents {
                return Err(StoreError::Conflict(format!(
                    "run {run_id} has active agents; finish or cancel them before archiving"
                )));
            }
        }
        tx.execute(
            "INSERT INTO archived_runs (run_id, archived_at, archived_by)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(run_id) DO NOTHING",
            params![run_id, now, actor],
        )?;
        let (archived_at, archived_by) = tx.query_row(
            "SELECT archived_at, archived_by FROM archived_runs WHERE run_id = ?1",
            params![run_id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )?;
        tx.commit()?;
        drop(conn);
        let run = self
            .get_run_including_archived(run_id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))?;
        Ok(ArchivedRun {
            run,
            archived_at,
            archived_by,
        })
    }

    /// Remove a run from the archive. Returns whether a row changed.
    pub fn unarchive_run(&self, run_id: &str) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "DELETE FROM archived_runs WHERE run_id = ?1",
            params![run_id],
        )?;
        Ok(changed > 0)
    }

    pub fn run_archived_at(&self, run_id: &str) -> Result<Option<String>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT archived_at FROM archived_runs WHERE run_id = ?1",
            params![run_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Archived runs, newest archive first, including full run rows.
    pub fn list_archived_runs(&self) -> Result<Vec<ArchivedRun>> {
        self.list_archived_runs_limited(1000)
    }

    pub fn list_archived_runs_limited(&self, limit: usize) -> Result<Vec<ArchivedRun>> {
        let limit = limit.clamp(1, 1000) as i64;
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT r.id, r.goal, r.name, r.repo, r.base_branch, r.base_sha, r.state, r.mode,
                    r.plan_approved_at, r.ends_at, r.landing_mode, r.budget_usd, r.spent_usd,
                    r.created_at, r.updated_at, a.archived_at, a.archived_by
             FROM archived_runs a JOIN runs r ON r.id = a.run_id
             ORDER BY a.archived_at DESC, r.id DESC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![limit], |row| {
            Ok(ArchivedRun {
                run: map_run(row)?,
                // The run columns occupy 0..=14 (map_run); the archive
                // metadata follows at 15 and 16.
                archived_at: row.get(15)?,
                archived_by: row.get(16)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Runs including archived rows. Default `list_runs` excludes them.
    pub fn list_runs_including_archived(&self) -> Result<Vec<Run>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, goal, name, repo, base_branch, base_sha, state, mode, plan_approved_at, ends_at,
                    landing_mode, budget_usd, spent_usd, created_at, updated_at
             FROM runs ORDER BY created_at DESC, id DESC LIMIT 200",
        )?;
        let rows = statement.query_map([], map_run)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Archive a task. Idempotent, and its scope/change sets/evidence stay
    /// readable. Refuses with `Conflict` while an agent session for the task is
    /// `starting` or `running`. Default task lists hide archived tasks.
    pub fn archive_task(&self, task_id: &str, actor: &str) -> Result<ArchivedTask> {
        let actor = if actor.trim().is_empty() {
            "operator"
        } else {
            actor.trim()
        };
        let now = now();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM tasks WHERE id = ?1)",
            params![task_id],
            |row| row.get(0),
        )?;
        if !exists {
            return Err(StoreError::NotFound(format!("task {task_id}")));
        }
        let already_archived: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM archived_tasks WHERE task_id = ?1)",
            params![task_id],
            |row| row.get(0),
        )?;
        if !already_archived {
            let active_agents: bool = tx.query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM agent_sessions
                     WHERE task_id = ?1 AND state IN ('starting', 'running')
                 )",
                params![task_id],
                |row| row.get(0),
            )?;
            if active_agents {
                return Err(StoreError::Conflict(format!(
                    "task {task_id} has active agents; finish or cancel them before archiving"
                )));
            }
        }
        tx.execute(
            "INSERT INTO archived_tasks (task_id, archived_at, archived_by)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(task_id) DO NOTHING",
            params![task_id, now, actor],
        )?;
        let (archived_at, archived_by) = tx.query_row(
            "SELECT archived_at, archived_by FROM archived_tasks WHERE task_id = ?1",
            params![task_id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )?;
        tx.commit()?;
        drop(conn);
        let task = self
            .get_task_including_archived(task_id)?
            .ok_or_else(|| StoreError::NotFound(format!("task {task_id}")))?;
        Ok(ArchivedTask {
            task,
            archived_at,
            archived_by,
        })
    }

    pub fn unarchive_task(&self, task_id: &str) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "DELETE FROM archived_tasks WHERE task_id = ?1",
            params![task_id],
        )?;
        Ok(changed > 0)
    }

    pub fn task_archived_at(&self, task_id: &str) -> Result<Option<String>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT archived_at FROM archived_tasks WHERE task_id = ?1",
            params![task_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Tasks hidden from default reads, using the same predicate as
    /// [`Store::archive_counts`]: explicitly archived tasks plus tasks whose
    /// run is archived. Explicit task archive metadata wins when both apply.
    pub fn list_archived_tasks(&self) -> Result<Vec<ArchivedTask>> {
        self.list_archived_tasks_limited(1000)
    }

    pub fn list_archived_tasks_limited(&self, limit: usize) -> Result<Vec<ArchivedTask>> {
        let limit = limit.clamp(1, 1000) as i64;
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT t.id, t.run_id, t.title, t.name, t.role, t.state, t.priority,
                    t.budget_usd, t.spent_usd, t.created_at, t.updated_at,
                    COALESCE(at.archived_at, ar.archived_at) AS archived_at,
                    COALESCE(at.archived_by, ar.archived_by) AS archived_by
             FROM tasks t
             LEFT JOIN archived_tasks at ON at.task_id = t.id
             LEFT JOIN archived_runs ar ON ar.run_id = t.run_id
             WHERE at.task_id IS NOT NULL OR ar.run_id IS NOT NULL
             ORDER BY archived_at DESC, t.id DESC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![limit], |row| {
            Ok(ArchivedTask {
                task: map_task(row)?,
                archived_at: row.get(11)?,
                archived_by: row.get(12)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// SD-08: hard purge of archived runs whose `archived_at` is at least
    /// `older_than_days` old. Deleting the run row cascades (with
    /// `PRAGMA foreign_keys = ON`) to its tasks, task files, worktrees,
    /// changesets, evidence, reviews, agent sessions/contexts/transcripts,
    /// dependency, dispatch, and failure rows, plus the archive/bookkeeping
    /// rows themselves; repo-scoped rows (`user_messages`) keep their body
    /// via `ON DELETE SET NULL`. Returns the number of runs removed.
    ///
    /// Wiring note for the daemon (auto-integrator): worktree *directories*
    /// on disk are not tracked by SQL; call the existing worktree removal
    /// path for the purged runs' tasks before (or after) this purge, or
    /// accept orphaned directories. Intended call sites: the run-delete/
    /// archive housekeeping path and an idle scheduler tick.
    pub fn purge_archived_runs(&self, older_than_days: i64) -> Result<usize> {
        let cutoff = retention_cutoff(older_than_days);
        let conn = self.lock()?;
        let removed = conn.execute(
            "DELETE FROM runs
             WHERE id IN (
                 SELECT run_id FROM archived_runs WHERE archived_at <= ?1
             )",
            params![cutoff],
        )?;
        Ok(removed)
    }

    /// SD-08: hard purge of individually archived tasks (not merely tasks of
    /// archived runs) whose `archived_at` is at least `older_than_days` old.
    /// Cascades remove the task's files, worktrees, changesets, evidence,
    /// reviews, sessions, and bookkeeping rows. Returns the number of tasks
    /// removed. Idempotent; safe to call on an idle scheduler tick.
    pub fn purge_archived_tasks(&self, older_than_days: i64) -> Result<usize> {
        let cutoff = retention_cutoff(older_than_days);
        let conn = self.lock()?;
        let removed = conn.execute(
            "DELETE FROM tasks
             WHERE id IN (
                 SELECT task_id FROM archived_tasks WHERE archived_at <= ?1
             )",
            params![cutoff],
        )?;
        Ok(removed)
    }

    /// Task ids with an explicit task-archive row, not merely an archived
    /// parent run. Used by the console to avoid impossible restore actions.
    pub fn directly_archived_task_ids(&self) -> Result<HashSet<String>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare("SELECT task_id FROM archived_tasks")?;
        let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect::<std::result::Result<HashSet<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn approve_plan(&self, run_id: &str) -> Result<Run> {
        let now = now();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        // Reject before any side effect: an archived run must not be flipped
        // to running or release its draft tasks.
        ensure_run_mutable(&tx, run_id)?;
        let changed = tx.execute(
            "UPDATE runs SET state = 'running', plan_approved_at = ?1, updated_at = ?1
             WHERE id = ?2 AND state = 'plan_review'",
            params![now, run_id],
        )?;
        if changed == 0 {
            return Err(StoreError::Conflict(format!(
                "run {run_id} is not awaiting plan approval"
            )));
        }
        tx.execute(
            "UPDATE tasks SET state = 'ready', updated_at = ?1
             WHERE run_id = ?2 AND state = 'draft'",
            params![now, run_id],
        )?;
        tx.commit()?;
        drop(conn);
        // Return the committed row even if a concurrent archive lands between
        // commit and re-read; the write already succeeded.
        self.get_run_including_archived(run_id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))
    }

    pub fn list_tasks_by_state(&self, run_id: &str, state: &str) -> Result<Vec<Task>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, run_id, title, name, role, state, priority,
                    budget_usd, spent_usd, created_at, updated_at
             FROM tasks
             WHERE run_id = ?1 AND state = ?2
               AND NOT EXISTS (
                   SELECT 1 FROM archived_tasks a WHERE a.task_id = tasks.id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM archived_runs a WHERE a.run_id = tasks.run_id
               )
             ORDER BY priority DESC, created_at ASC",
        )?;
        let rows = statement.query_map(params![run_id, state], map_task)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn ready_tasks(&self, run_id: &str) -> Result<Vec<Task>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, run_id, title, name, role, state, priority,
                    budget_usd, spent_usd, created_at, updated_at
             FROM tasks
             WHERE run_id = ?1 AND state = 'ready'
               AND NOT EXISTS (
                   SELECT 1 FROM archived_tasks a WHERE a.task_id = tasks.id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM archived_runs a WHERE a.run_id = tasks.run_id
               )
             ORDER BY priority DESC, created_at ASC",
        )?;
        let rows = statement.query_map(params![run_id], map_task)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn count_active_tasks(&self) -> Result<u32> {
        let conn = self.lock()?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM tasks t
             WHERE t.state IN ('assigned','running','submitted','verifying','reviewing',
                               'changes_requested','merging')
               AND NOT EXISTS (
                   SELECT 1 FROM archived_tasks a WHERE a.task_id = t.id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM archived_runs a WHERE a.run_id = t.run_id
               )",
            [],
            |row| row.get(0),
        )?;
        Ok(count as u32)
    }

    pub fn create_task(&self, input: NewTask) -> Result<Task> {
        self.create_task_with_files(input, &[])
    }

    pub fn create_task_with_files(&self, input: NewTask, files: &[String]) -> Result<Task> {
        if input.title.trim().is_empty() {
            return Err(StoreError::Conflict("task title must not be empty".into()));
        }
        if input.title.chars().count() > MAX_TASK_TITLE_CHARS {
            return Err(StoreError::Conflict(format!(
                "task title must be {MAX_TASK_TITLE_CHARS} characters or fewer; put the spec in a task note"
            )));
        }
        if has_unwanted_control_chars(&input.title) {
            return Err(StoreError::Conflict(
                "task title must not contain control characters".into(),
            ));
        }
        // SD-05: normalize/whitelist the create-path enums and range-check
        // priority/budget at the store boundary, matching `edit_task`. Case
        // or whitespace variants ("Integrator ", "REVIEWER") would otherwise
        // silently defeat the integrator-uniqueness index and the
        // read-only-role scope rules below.
        let role = normalize_role(&input.role)?;
        if !(TASK_PRIORITY_MIN..=TASK_PRIORITY_MAX).contains(&input.priority) {
            return Err(StoreError::Invalid(format!(
                "task priority must be between {TASK_PRIORITY_MIN} and {TASK_PRIORITY_MAX}"
            )));
        }
        validate_budget(input.budget_usd, MAX_TASK_BUDGET_USD, "task budget_usd")?;
        let Some(run) = self.get_run(&input.run_id)? else {
            return Err(StoreError::NotFound(format!("run {}", input.run_id)));
        };
        if matches!(run.state.as_str(), "done" | "deleting") {
            return Err(StoreError::Conflict(format!(
                "run {} is closed for new tasks",
                run.id
            )));
        }
        // A merged integrator means that integration pass is complete, so
        // the run can grow again; only pending or in-flight integrators
        // close it for new tasks.
        let run_tasks = self.list_tasks(&run.id)?;
        let active_integrator = run_tasks.iter().find(|task| {
            task.role == "integrator" && !matches!(task.state.as_str(), "cancelled" | "merged")
        });
        if active_integrator.is_some()
            && !matches!(role.as_str(), "conflict" | "redteam" | "red-team")
        {
            return Err(StoreError::Conflict(format!(
                "run {} is closed for new tasks: final integration has started",
                run.id
            )));
        }
        // One active integrator per run: the partial unique index enforces
        // this, but surface a domain conflict instead of a raw constraint
        // violation for callers.
        if role == "integrator" {
            if let Some(active) = active_integrator {
                return Err(StoreError::Conflict(format!(
                    "run {} already has an active integrator ({}); finish or cancel it before queueing another",
                    run.id, active.id
                )));
            }
        }
        let files = if matches!(
            role.as_str(),
            "architect" | "reviewer" | "redteam" | "red-team"
        ) {
            Vec::new()
        } else {
            normalize_task_files(files)?
        };
        let id = format!("tsk_{}", Uuid::new_v4().simple());
        let now = now();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let name = resolve_task_name(&tx, &input.run_id, input.name.as_deref(), &input.title, &id)?;
        tx.execute(
            "INSERT INTO tasks
             (id, run_id, title, name, role, state, priority, budget_usd, spent_usd, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'draft', ?6, ?7, 0, ?8, ?8)",
            params![
                id,
                input.run_id,
                input.title,
                name,
                role,
                input.priority,
                input.budget_usd,
                now,
            ],
        )?;
        if !files.is_empty() {
            tx.execute(
                "INSERT INTO task_files (task_id, files_json, created_at) VALUES (?1, ?2, ?3)",
                params![
                    id,
                    // SD-13: propagate serialization failures instead of
                    // defaulting to an empty scope (a scope-loss integrity
                    // bug would otherwise hide in the write path).
                    serde_json::to_string(&files)?,
                    now
                ],
            )?;
        }
        tx.commit()?;
        drop(conn);
        self.get_task(&id)?
            .ok_or_else(|| StoreError::NotFound(id.clone()))
    }

    pub fn task_files(&self, task_id: &str) -> Result<Vec<String>> {
        let conn = self.lock()?;
        let files_json: Option<String> = conn
            .query_row(
                "SELECT files_json FROM task_files WHERE task_id = ?1",
                params![task_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(files_json
            .and_then(|value| serde_json::from_str::<Vec<String>>(&value).ok())
            .unwrap_or_default())
    }

    /// Set the per-task verification checks, replacing any previous list.
    ///
    /// Checks are normalized (trimmed, exact-match deduplicated, bounded)
    /// at this boundary. An empty list clears the task's checks, leaving
    /// verification to fall back to the repo's configured and autodetected
    /// checks. Returns the normalized list that was stored.
    pub fn set_task_checks(&self, task_id: &str, checks: &[String]) -> Result<Vec<String>> {
        let normalized = normalize_task_checks(checks)?;
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let exists: Option<String> = tx
            .query_row(
                "SELECT id FROM tasks WHERE id = ?1",
                params![task_id],
                |row| row.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Err(StoreError::NotFound(format!("task {task_id}")));
        }
        tx.execute(
            "DELETE FROM task_checks WHERE task_id = ?1",
            params![task_id],
        )?;
        if !normalized.is_empty() {
            tx.execute(
                "INSERT INTO task_checks (task_id, checks_json, created_at) VALUES (?1, ?2, ?3)",
                params![
                    task_id,
                    // Propagate serialization failures instead of silently
                    // dropping the checks (a check-loss integrity bug would
                    // otherwise hide in the write path).
                    serde_json::to_string(&normalized)?,
                    now()
                ],
            )?;
        }
        tx.commit()?;
        drop(conn);
        Ok(normalized)
    }

    /// Per-task verification checks, empty when unset. Verification unions
    /// these with the repo's configured and autodetected checks; all members
    /// must pass before a task auto-merges.
    pub fn task_checks(&self, task_id: &str) -> Result<Vec<String>> {
        let conn = self.lock()?;
        let checks_json: Option<String> = conn
            .query_row(
                "SELECT checks_json FROM task_checks WHERE task_id = ?1",
                params![task_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(checks_json
            .and_then(|value| serde_json::from_str::<Vec<String>>(&value).ok())
            .unwrap_or_default())
    }

    /// Overlapping file scopes among the run's planned tasks. The scheduler
    /// serializes these tasks; the planner surfaces them before approval.
    pub fn plan_scope_conflicts(&self, run_id: &str) -> Result<Vec<ScopeConflict>> {
        let tasks: Vec<Task> = self
            .list_tasks(run_id)?
            .into_iter()
            .filter(|task| !matches!(task.state.as_str(), "merged" | "cancelled"))
            .collect();
        let mut files = Vec::with_capacity(tasks.len());
        for task in &tasks {
            files.push(self.task_files(&task.id)?);
        }
        let mut conflicts = Vec::new();
        for left in 0..tasks.len() {
            for right in (left + 1)..tasks.len() {
                for left_file in &files[left] {
                    for right_file in &files[right] {
                        if task_files_overlap(left_file, right_file) {
                            conflicts.push(ScopeConflict {
                                left_task_id: tasks[left].id.clone(),
                                right_task_id: tasks[right].id.clone(),
                                left_file: left_file.clone(),
                                right_file: right_file.clone(),
                            });
                        }
                    }
                }
            }
        }
        Ok(conflicts)
    }

    /// Parallelism analysis of a run's plan — the deterministic core of the
    /// split advisor. Merged and cancelled tasks are excluded, and dependency
    /// edges pointing outside the active set are ignored so finished work does
    /// not constrain what can still run concurrently.
    ///
    /// - `max_width` is the largest number of tasks sharing one topological
    ///   level (1 = a single serial chain).
    /// - `serial_ratio` is the fraction of active task pairs joined by a direct
    ///   dependency edge (0.0 = fully parallel, 1.0 = fully serial).
    /// - `implicit_serial_pairs` are overlapping-scope pairs with no dependency
    ///   edge; they serialize at merge time, so an explicit dependency (or a
    ///   scope split) makes the ordering intentional.
    pub fn plan_parallelism(&self, run_id: &str) -> Result<PlanParallelism> {
        let tasks: Vec<Task> = self
            .list_tasks(run_id)?
            .into_iter()
            .filter(|task| !matches!(task.state.as_str(), "merged" | "cancelled"))
            .collect();
        let mut files = Vec::with_capacity(tasks.len());
        for task in &tasks {
            files.push(self.task_files(&task.id)?);
        }
        let active_ids: HashSet<String> = tasks.iter().map(|task| task.id.clone()).collect();
        // Active-only dependency map: finished work should not shape levels.
        let mut deps_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for task in &tasks {
            let deps: Vec<String> = self
                .task_dependency_ids(&task.id)?
                .into_iter()
                .filter(|dep| active_ids.contains(dep))
                .collect();
            deps_map.insert(task.id.clone(), deps);
        }
        let is_linked = |a: &str, b: &str| -> bool {
            deps_map
                .get(a)
                .map(|deps| deps.iter().any(|id| id == b))
                .unwrap_or(false)
                || deps_map
                    .get(b)
                    .map(|deps| deps.iter().any(|id| id == a))
                    .unwrap_or(false)
        };

        let task_count = tasks.len();
        let mut max_width = 0usize;
        if task_count > 0 {
            let mut level_memo: BTreeMap<String, usize> = BTreeMap::new();
            let mut level_counts: BTreeMap<usize, usize> = BTreeMap::new();
            for task in &tasks {
                let level = Self::plan_level(&task.id, &deps_map, &mut level_memo);
                *level_counts.entry(level).or_insert(0) += 1;
            }
            max_width = level_counts.values().copied().max().unwrap_or(0);
        }

        let serial_ratio = if task_count >= 2 {
            let connected = (0..task_count)
                .flat_map(|left| (left + 1..task_count).map(move |right| (left, right)))
                .filter(|&(left, right)| is_linked(&tasks[left].id, &tasks[right].id))
                .count();
            connected as f64 / (task_count * (task_count - 1) / 2) as f64
        } else {
            0.0
        };

        let mut implicit_serial_pairs = Vec::new();
        for left in 0..task_count {
            for right in (left + 1)..task_count {
                if is_linked(&tasks[left].id, &tasks[right].id) {
                    continue;
                }
                let shared = files[left].iter().find(|left_file| {
                    files[right]
                        .iter()
                        .any(|right_file| task_files_overlap(left_file, right_file))
                });
                if let Some(file) = shared {
                    implicit_serial_pairs.push(ImplicitSerialPair {
                        left_task_id: tasks[left].id.clone(),
                        right_task_id: tasks[right].id.clone(),
                        file: file.clone(),
                    });
                }
            }
        }

        Ok(PlanParallelism {
            task_count,
            max_width,
            serial_ratio,
            implicit_serial_pairs,
        })
    }

    /// 1-based topological level of a task: tasks with no active dependencies
    /// sit at level 1, and every other task one above its deepest dependency.
    /// Dependencies are acyclic (enforced by [`Store::set_task_dependencies`]),
    /// so this memoized recursion terminates.
    fn plan_level(
        task_id: &str,
        deps_map: &BTreeMap<String, Vec<String>>,
        memo: &mut BTreeMap<String, usize>,
    ) -> usize {
        if let Some(&level) = memo.get(task_id) {
            return level;
        }
        let deps = deps_map.get(task_id).map(Vec::as_slice).unwrap_or(&[]);
        let level = if deps.is_empty() {
            1
        } else {
            deps.iter()
                .map(|dep| Self::plan_level(dep, deps_map, memo))
                .max()
                .unwrap_or(0)
                + 1
        };
        memo.insert(task_id.to_owned(), level);
        level
    }

    /// Add an explicit dependency edge. Both tasks must exist in the same run,
    /// a task cannot depend on itself, and the edge must not create a cycle.
    /// Re-adding the same edge is idempotent.
    pub fn add_task_dependency(
        &self,
        task_id: &str,
        depends_on_task_id: &str,
    ) -> Result<TaskDependency> {
        if task_id == depends_on_task_id {
            return Err(StoreError::Invalid(format!(
                "task {task_id} cannot depend on itself"
            )));
        }
        let now = now();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let task_run: Option<String> = tx
            .query_row(
                "SELECT run_id FROM tasks WHERE id = ?1",
                params![task_id],
                |row| row.get(0),
            )
            .optional()?;
        let task_run = task_run.ok_or_else(|| StoreError::NotFound(format!("task {task_id}")))?;
        let dependency_run: Option<String> = tx
            .query_row(
                "SELECT run_id FROM tasks WHERE id = ?1",
                params![depends_on_task_id],
                |row| row.get(0),
            )
            .optional()?;
        let dependency_run = dependency_run
            .ok_or_else(|| StoreError::NotFound(format!("task {depends_on_task_id}")))?;
        if task_run != dependency_run {
            return Err(StoreError::Conflict(
                "task dependencies must stay inside one run".into(),
            ));
        }
        // Adding A -> B closes a cycle when B already reaches A.
        let creates_cycle: bool = tx.query_row(
            "WITH RECURSIVE reachable(id) AS (
                 SELECT depends_on_task_id FROM task_dependencies WHERE task_id = ?1
                 UNION
                 SELECT d.depends_on_task_id
                 FROM task_dependencies d JOIN reachable r ON d.task_id = r.id
             )
             SELECT EXISTS(SELECT 1 FROM reachable WHERE id = ?2)",
            params![depends_on_task_id, task_id],
            |row| row.get(0),
        )?;
        if creates_cycle {
            return Err(StoreError::Conflict(format!(
                "task dependency would create a cycle: {task_id} -> {depends_on_task_id}"
            )));
        }
        tx.execute(
            "INSERT INTO task_dependencies (task_id, depends_on_task_id, created_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(task_id, depends_on_task_id) DO NOTHING",
            params![task_id, depends_on_task_id, now],
        )?;
        let created_at: String = tx.query_row(
            "SELECT created_at FROM task_dependencies
             WHERE task_id = ?1 AND depends_on_task_id = ?2",
            params![task_id, depends_on_task_id],
            |row| row.get(0),
        )?;
        tx.commit()?;
        drop(conn);
        Ok(TaskDependency {
            task_id: task_id.to_owned(),
            depends_on_task_id: depends_on_task_id.to_owned(),
            created_at,
        })
    }

    /// Direct dependency edges for a task, oldest first.
    pub fn task_dependencies(&self, task_id: &str) -> Result<Vec<TaskDependency>> {
        if self.get_task(task_id)?.is_none() {
            return Err(StoreError::NotFound(format!("task {task_id}")));
        }
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT task_id, depends_on_task_id, created_at
             FROM task_dependencies WHERE task_id = ?1
             ORDER BY created_at ASC, depends_on_task_id ASC",
        )?;
        let rows = statement.query_map(params![task_id], map_task_dependency)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Direct dependency task ids for a task, oldest first.
    pub fn task_dependency_ids(&self, task_id: &str) -> Result<Vec<String>> {
        Ok(self
            .task_dependencies(task_id)?
            .into_iter()
            .map(|dependency| dependency.depends_on_task_id)
            .collect())
    }

    /// True only when every dependency (transitively) is `merged` or
    /// `cancelled`. No dependencies means true. A cancelled prerequisite is a
    /// deliberate outcome (the work was dropped or superseded), so it satisfies
    /// its edge rather than deadlocking downstream tasks forever; blocked,
    /// failed, and in-flight dependencies still do not satisfy an edge.
    pub fn dependencies_met(&self, task_id: &str) -> Result<bool> {
        if self.get_task(task_id)?.is_none() {
            return Err(StoreError::NotFound(format!("task {task_id}")));
        }
        let conn = self.lock()?;
        let unmet: i64 = conn.query_row(
            "WITH RECURSIVE prerequisites(id) AS (
                 SELECT depends_on_task_id FROM task_dependencies WHERE task_id = ?1
                 UNION
                 SELECT d.depends_on_task_id
                 FROM task_dependencies d JOIN prerequisites p ON d.task_id = p.id
             )
             SELECT COUNT(*)
             FROM prerequisites p
             JOIN tasks t ON t.id = p.id
             WHERE t.state NOT IN ('merged', 'cancelled')",
            params![task_id],
            |row| row.get(0),
        )?;
        Ok(unmet == 0)
    }

    /// Replace a task's dependency set in one transaction.
    ///
    /// Validation matches `add_task_dependency`: same-run only, no self edge,
    /// and no cycles. An invalid replacement rolls back the whole set. Task
    /// creation uses this to apply `depends_on` atomically with the task.
    pub fn set_task_dependencies(
        &self,
        task_id: &str,
        depends_on: &[String],
    ) -> Result<Vec<String>> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let task_run: Option<String> = tx
            .query_row(
                "SELECT run_id FROM tasks WHERE id = ?1",
                params![task_id],
                |row| row.get(0),
            )
            .optional()?;
        let task_run = task_run.ok_or_else(|| StoreError::NotFound(format!("task {task_id}")))?;
        tx.execute(
            "DELETE FROM task_dependencies WHERE task_id = ?1",
            params![task_id],
        )?;
        let mut seen = std::collections::HashSet::new();
        for dependency in depends_on {
            if task_id == dependency {
                return Err(StoreError::Invalid(format!(
                    "task {task_id} cannot depend on itself"
                )));
            }
            if !seen.insert(dependency.clone()) {
                continue;
            }
            let dependency_run: Option<String> = tx
                .query_row(
                    "SELECT run_id FROM tasks WHERE id = ?1",
                    params![dependency],
                    |row| row.get(0),
                )
                .optional()?;
            let dependency_run =
                dependency_run.ok_or_else(|| StoreError::NotFound(format!("task {dependency}")))?;
            if task_run != dependency_run {
                return Err(StoreError::Conflict(
                    "task dependencies must stay inside one run".into(),
                ));
            }
            let creates_cycle: bool = tx.query_row(
                "WITH RECURSIVE reachable(id) AS (
                     SELECT depends_on_task_id FROM task_dependencies WHERE task_id = ?1
                     UNION
                     SELECT d.depends_on_task_id
                     FROM task_dependencies d JOIN reachable r ON d.task_id = r.id
                 )
                 SELECT EXISTS(SELECT 1 FROM reachable WHERE id = ?2)",
                params![dependency, task_id],
                |row| row.get(0),
            )?;
            if creates_cycle {
                return Err(StoreError::Conflict(format!(
                    "task dependency would create a cycle: {task_id} -> {dependency}"
                )));
            }
            tx.execute(
                "INSERT INTO task_dependencies (task_id, depends_on_task_id, created_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(task_id, depends_on_task_id) DO NOTHING",
                params![task_id, dependency, now()],
            )?;
        }
        tx.commit()?;
        drop(conn);
        self.task_dependency_ids(task_id)
    }

    /// Scheduler retry state for a task, if a dispatch has failed before.
    pub fn task_dispatch_state(&self, task_id: &str) -> Result<Option<TaskDispatchState>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT task_id, attempts, error_class, reason, next_attempt_at, retryable, updated_at
             FROM task_dispatch_state WHERE task_id = ?1",
            params![task_id],
            map_task_dispatch_state,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Record a failed dispatch attempt and persist the earliest retry time.
    /// `retryable = false` keeps a permanent failure from being retried until
    /// an explicit state change clears the row.
    pub fn record_task_dispatch_failure(
        &self,
        task_id: &str,
        error_class: &str,
        reason: &str,
        next_attempt_at: Option<&str>,
        retryable: bool,
    ) -> Result<TaskDispatchState> {
        // SD-06: normalize the caller-supplied retry time so lexicographic
        // due-checks (`next <= at`) stay correct.
        let next_attempt_at = next_attempt_at
            .map(|value| normalize_timestamp(value, "next_attempt_at"))
            .transpose()?;
        let now = now();
        let conn = self.lock()?;
        let changed = conn.execute(
            "INSERT INTO task_dispatch_state
                (task_id, attempts, error_class, reason, next_attempt_at, retryable, updated_at)
             VALUES (?1, 1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(task_id) DO UPDATE SET
                attempts = task_dispatch_state.attempts + 1,
                error_class = excluded.error_class,
                reason = excluded.reason,
                next_attempt_at = excluded.next_attempt_at,
                retryable = excluded.retryable,
                updated_at = excluded.updated_at",
            params![
                task_id,
                error_class,
                reason,
                next_attempt_at,
                retryable,
                now
            ],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound(format!("task {task_id}")));
        }
        conn.query_row(
            "SELECT task_id, attempts, error_class, reason, next_attempt_at, retryable, updated_at
             FROM task_dispatch_state WHERE task_id = ?1",
            params![task_id],
            map_task_dispatch_state,
        )
        .map_err(StoreError::from)
    }

    /// Persist the current block reason without consuming a retry attempt.
    /// Used for dependency waits, which are re-evaluated on every tick until
    /// an external state change satisfies them.
    pub fn set_task_dispatch_reason(
        &self,
        task_id: &str,
        error_class: &str,
        reason: &str,
    ) -> Result<()> {
        let now = now();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO task_dispatch_state
                (task_id, attempts, error_class, reason, next_attempt_at, retryable, updated_at)
             VALUES (?1, 0, ?2, ?3, NULL, 1, ?4)
             ON CONFLICT(task_id) DO UPDATE SET
                error_class = excluded.error_class,
                reason = excluded.reason,
                next_attempt_at = NULL,
                retryable = 1,
                updated_at = excluded.updated_at",
            params![task_id, error_class, reason, now],
        )?;
        Ok(())
    }

    /// Clear retry state after a successful dispatch or an explicit task
    /// state change, allowing the task to become due immediately again.
    pub fn clear_task_dispatch_state(&self, task_id: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM task_dispatch_state WHERE task_id = ?1",
            params![task_id],
        )?;
        Ok(())
    }

    /// True when the scheduler may attempt this task at `at` (RFC 3339).
    /// Missing state is due; a non-retryable failure stays blocked until an
    /// explicit state change clears the row.
    pub fn task_dispatch_due(&self, task_id: &str, at: &str) -> Result<bool> {
        let Some(state) = self.task_dispatch_state(task_id)? else {
            return Ok(true);
        };
        if !state.retryable {
            return Ok(false);
        }
        Ok(state
            .next_attempt_at
            .as_deref()
            .is_none_or(|next| next <= at))
    }

    /// Requeue a task for review without ever resurrecting a cancelled or
    /// merged task. Used by the explicit review-retry endpoint.
    pub fn requeue_for_review(&self, id: &str) -> Result<Option<Task>> {
        let now = now();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        ensure_task_mutable(&tx, id)?;
        let changed = tx.execute(
            "UPDATE tasks SET state = 'submitted', updated_at = ?1
             WHERE id = ?2 AND state NOT IN ('cancelled', 'merged')",
            params![now, id],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        tx.execute(
            "DELETE FROM task_dispatch_state WHERE task_id = ?1",
            params![id],
        )?;
        tx.commit()?;
        drop(conn);
        self.get_task_including_archived(id)
    }

    /// Requeue only a review blocked by budget exhaustion. Conditional on
    /// `review_error`, so a cancellation or a newer review state wins.
    pub fn requeue_budget_blocked_review(&self, id: &str) -> Result<Option<Task>> {
        let now = now();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        ensure_task_mutable(&tx, id)?;
        let changed = tx.execute(
            "UPDATE tasks SET state = 'submitted', updated_at = ?1
             WHERE id = ?2 AND state = ?3",
            params![now, id, task_states::REVIEW_ERROR],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        tx.execute(
            "DELETE FROM task_dispatch_state WHERE task_id = ?1",
            params![id],
        )?;
        tx.commit()?;
        drop(conn);
        self.get_task_including_archived(id)
    }

    /// Move an approved task to the explicit human-merge state.
    ///
    /// Conditional on `approved`, so a cancellation or a concurrent merge wins
    /// instead of being overwritten. Idempotent: a second call is `None`.
    pub fn mark_awaiting_human_merge(&self, id: &str) -> Result<Option<Task>> {
        let conn = self.lock()?;
        ensure_task_mutable(&conn, id)?;
        let changed = conn.execute(
            "UPDATE tasks SET state = ?1, updated_at = ?2
             WHERE id = ?3 AND state IN ('approved', 'merging')",
            params![task_states::AWAITING_HUMAN_MERGE, now(), id],
        )?;
        drop(conn);
        if changed == 0 {
            return Ok(None);
        }
        self.get_task_including_archived(id)
    }

    /// Finish an approved merge only if the task is still awaiting a merge.
    ///
    /// Both `approved` (the normal auto-merge path),
    /// `awaiting_human_merge` (the explicit human path), and `merging` (the
    /// background gate in flight) are mergeable. A
    /// cancellation that wins the race leaves the row `cancelled`, so this
    /// returns `None` instead of resurrecting a cancelled task as merged.
    pub fn finalize_task_merge(&self, id: &str) -> Result<Option<Task>> {
        let conn = self.lock()?;
        ensure_task_mutable(&conn, id)?;
        let changed = conn.execute(
            "UPDATE tasks SET state = 'merged', updated_at = ?1
             WHERE id = ?2 AND state IN ('approved', 'awaiting_human_merge', 'merging')",
            params![now(), id],
        )?;
        drop(conn);
        if changed == 0 {
            return Ok(None);
        }
        self.get_task_including_archived(id)
    }

    /// Apply a partial edit to a task in one transaction.
    ///
    /// Only supplied fields are written, so a partial edit never reverts a
    /// concurrent change. Validation errors are `Invalid` (HTTP 400), including
    /// a non-empty scope edit on a read-only role; an unknown task or a repo
    /// mismatch is `NotFound` (404), and terminal tasks are `Conflict` (409).
    /// The `events` audit row records actor + changed fields, and old/new
    /// values only for budget and priority.
    pub fn edit_task(
        &self,
        task_id: &str,
        repo: Option<&str>,
        actor: &str,
        edit: TaskEdit,
    ) -> Result<TaskEditOutcome> {
        let TaskEdit {
            title,
            budget_usd,
            priority,
            files,
        } = edit;
        let title = match title {
            Some(value) => {
                let value = value.trim().to_owned();
                if value.is_empty() {
                    return Err(StoreError::Invalid("task title must not be empty".into()));
                }
                if value.chars().count() > MAX_TASK_TITLE_CHARS {
                    return Err(StoreError::Invalid(format!(
                        "task title must be {MAX_TASK_TITLE_CHARS} characters or fewer"
                    )));
                }
                Some(value)
            }
            None => None,
        };
        if let Some(value) = budget_usd {
            if !value.is_finite() || !(0.0..=MAX_TASK_BUDGET_USD).contains(&value) {
                return Err(StoreError::Invalid(format!(
                    "budget_usd must be a finite number between 0 and {MAX_TASK_BUDGET_USD}"
                )));
            }
        }
        if let Some(value) = priority {
            if !(TASK_PRIORITY_MIN..=TASK_PRIORITY_MAX).contains(&value) {
                return Err(StoreError::Invalid(format!(
                    "priority must be between {TASK_PRIORITY_MIN} and {TASK_PRIORITY_MAX}"
                )));
            }
        }
        let files = files.as_deref().map(normalize_task_files).transpose()?;
        if title.is_none() && budget_usd.is_none() && priority.is_none() && files.is_none() {
            return Err(StoreError::Invalid(
                "no editable task fields were supplied".into(),
            ));
        }

        let actor = actor.trim();
        let actor = if actor.is_empty() { "operator" } else { actor };
        let now = now();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;

        // Re-read the task, run and scope while holding the write transaction.
        // The UPDATE below only writes supplied fields, so concurrent partial
        // edits cannot be reverted from a stale pre-lock snapshot.
        let task = tx
            .query_row(
                "SELECT id, run_id, title, name, role, state, priority,
                        budget_usd, spent_usd, created_at, updated_at
                 FROM tasks WHERE id = ?1",
                params![task_id],
                map_task,
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("task {task_id}")))?;
        ensure_task_mutable(&tx, task_id)?;
        let run_repo: String = tx
            .query_row(
                "SELECT repo FROM runs WHERE id = ?1",
                params![task.run_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("run {}", task.run_id)))?;
        if let Some(repo) = repo {
            if run_repo != repo {
                return Err(StoreError::NotFound(format!(
                    "task {task_id} not found in repository {repo}"
                )));
            }
        }
        if matches!(task.state.as_str(), "merged" | "cancelled") {
            return Err(StoreError::Conflict(format!(
                "task {task_id} is {} and can no longer be edited",
                task.state
            )));
        }
        // Architect/reviewer/redteam tasks claim no write scope at creation;
        // mirror that here so the edit path cannot grant one after the fact.
        let read_only_role = matches!(
            task.role.as_str(),
            "architect" | "reviewer" | "redteam" | "red-team"
        );
        if read_only_role && files.as_ref().is_some_and(|files| !files.is_empty()) {
            return Err(StoreError::Invalid(format!(
                "task {task_id} has read-only role {} and cannot own a write scope",
                task.role
            )));
        }

        let current_files = {
            let files_json: Option<String> = tx
                .query_row(
                    "SELECT files_json FROM task_files WHERE task_id = ?1",
                    params![task_id],
                    |row| row.get(0),
                )
                .optional()?;
            files_json
                .and_then(|value| serde_json::from_str::<Vec<String>>(&value).ok())
                .unwrap_or_default()
        };

        let mut changed: Vec<String> = Vec::new();
        if title
            .as_deref()
            .is_some_and(|value| value != task.title.as_str())
        {
            changed.push("title".into());
        }
        if budget_usd.is_some_and(|value| value != task.budget_usd) {
            changed.push("budget_usd".into());
        }
        if priority.is_some_and(|value| value != task.priority) {
            changed.push("priority".into());
        }
        if files.as_ref().is_some_and(|value| value != &current_files) {
            changed.push("files".into());
        }
        let next_files = files.clone().unwrap_or(current_files);
        if changed.is_empty() {
            return Ok(TaskEditOutcome {
                task,
                files: next_files,
                changed,
            });
        }

        let updated = tx.execute(
            "UPDATE tasks
             SET title = COALESCE(?1, title),
                 budget_usd = COALESCE(?2, budget_usd),
                 priority = COALESCE(?3, priority),
                 updated_at = ?4
             WHERE id = ?5 AND state NOT IN ('merged', 'cancelled')",
            params![title.as_deref(), budget_usd, priority, now, task_id],
        )?;
        if updated == 0 {
            return Err(StoreError::Conflict(format!(
                "task {task_id} is {} and can no longer be edited",
                task.state
            )));
        }
        if let Some(files) = &files {
            if files.is_empty() {
                tx.execute(
                    "DELETE FROM task_files WHERE task_id = ?1",
                    params![task_id],
                )?;
            } else {
                tx.execute(
                    "INSERT INTO task_files (task_id, files_json, created_at)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(task_id) DO UPDATE SET files_json = excluded.files_json",
                    params![task_id, serde_json::to_string(files)?, now],
                )?;
            }
        }
        let payload = serde_json::json!({
            "actor": actor,
            "fields": &changed,
            "old_budget_usd": budget_usd.map(|_| task.budget_usd),
            "new_budget_usd": budget_usd,
            "old_priority": priority.map(|_| task.priority),
            "new_priority": priority,
            "file_count": files.as_ref().map(|files| files.len()),
        });
        append_event(
            &tx,
            Some(task.run_id.as_str()),
            "task.edited",
            &payload,
            &now,
        )?;
        tx.commit()?;
        drop(conn);
        let task = self
            .get_task_including_archived(task_id)?
            .ok_or_else(|| StoreError::NotFound(format!("task {task_id}")))?;
        Ok(TaskEditOutcome {
            task,
            files: next_files,
            changed,
        })
    }

    /// Return the task that currently owns an overlapping file scope, if any.
    ///
    /// Overlap is a scheduling constraint, not a creation error. An active task
    /// (assigned/running/reviewing/etc.) blocks a later task; among ready
    /// tasks, the older one wins. Draft tasks do not block.
    ///
    /// A `blocked` task normally does not block, but a blocked task with an
    /// unmerged change set keeps its files until it merges, is cancelled, or an
    /// explicit scope edit replaces them. That prevents a second task from
    /// claiming files that still hold unmerged work.
    pub fn scope_blocker(&self, task_id: &str) -> Result<Option<Task>> {
        let Some(task) = self.get_task(task_id)? else {
            return Ok(None);
        };
        let files = self.task_files(task_id)?;
        if files.is_empty() {
            return Ok(None);
        }
        for other in self.list_tasks(&task.run_id)? {
            if other.id == task.id {
                continue;
            }
            if matches!(other.state.as_str(), "merged" | "cancelled" | "draft") {
                continue;
            }
            let other_files = self.task_files(&other.id)?;
            if other_files.is_empty() {
                continue;
            }
            if !files.iter().any(|left| {
                other_files
                    .iter()
                    .any(|right| task_files_overlap(left, right))
            }) {
                continue;
            }
            if other.state == "blocked" {
                if self.task_retains_blocked_scope(&other.id)? {
                    return Ok(Some(other));
                }
                continue;
            }
            if matches!(
                other.state.as_str(),
                "assigned"
                    | "running"
                    | "submitted"
                    | "reviewing"
                    | "changes_requested"
                    | "approved"
            ) {
                return Ok(Some(other));
            }
            if other.state == "ready"
                && (other.created_at < task.created_at
                    || (other.created_at == task.created_at && other.id < task.id))
            {
                return Ok(Some(other));
            }
        }
        Ok(None)
    }

    /// True when a task still has a change set and is neither merged nor
    /// cancelled. Used by the blocked-scope retention query.
    pub fn task_has_unmerged_changeset(&self, task_id: &str) -> Result<bool> {
        let conn = self.lock()?;
        let exists: bool = conn.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM changesets c
                 JOIN tasks t ON t.id = c.task_id
                 WHERE c.task_id = ?1 AND t.state NOT IN ('merged', 'cancelled')
             )",
            params![task_id],
            |row| row.get(0),
        )?;
        Ok(exists)
    }

    /// True only for a blocked task whose unmerged change set still retains
    /// its file scope. Merging/cancelling clears the state; an explicit scope
    /// edit replaces the retained files.
    pub fn task_retains_blocked_scope(&self, task_id: &str) -> Result<bool> {
        let Some(task) = self.get_task(task_id)? else {
            return Ok(false);
        };
        if task.state != "blocked" {
            return Ok(false);
        }
        self.task_has_unmerged_changeset(task_id)
    }

    /// The files retained by one blocked task with unmerged work, if any.
    pub fn task_retained_scope(&self, task_id: &str) -> Result<Option<Vec<String>>> {
        if !self.task_retains_blocked_scope(task_id)? {
            return Ok(None);
        }
        let files = self.task_files(task_id)?;
        if files.is_empty() {
            Ok(None)
        } else {
            Ok(Some(files))
        }
    }

    /// Retention query for the scheduler/claim path: every blocked task with
    /// an unmerged change set and a non-empty canonical file scope. Archived
    /// tasks and tasks in archived runs are omitted because default reads hide
    /// them. Files stay reserved until merge, cancel, or an explicit scope
    /// edit.
    pub fn retained_blocked_scopes(&self) -> Result<Vec<RetainedScope>> {
        let rows = {
            let conn = self.lock()?;
            let mut statement = conn.prepare(
                "SELECT t.id, t.run_id, t.title, c.id
                 FROM tasks t
                 JOIN changesets c ON c.id = (
                     SELECT c2.id FROM changesets c2
                     WHERE c2.task_id = t.id
                     ORDER BY c2.created_at DESC, c2.id DESC LIMIT 1
                 )
                 WHERE t.state = 'blocked'
                   AND NOT EXISTS (
                       SELECT 1 FROM archived_tasks a WHERE a.task_id = t.id
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM archived_runs a WHERE a.run_id = t.run_id
                   )
                 ORDER BY t.created_at ASC, t.id ASC",
            )?;
            let rows = statement.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        // Drop the connection guard before `task_files` takes it again.
        let mut retained = Vec::new();
        for (task_id, run_id, title, changeset_id) in rows {
            let files = self.task_files(&task_id)?;
            if files.is_empty() {
                continue;
            }
            retained.push(RetainedScope {
                task_id,
                run_id,
                title,
                changeset_id,
                files,
            });
        }
        Ok(retained)
    }

    pub fn get_task(&self, id: &str) -> Result<Option<Task>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, run_id, title, name, role, state, priority,
                    budget_usd, spent_usd, created_at, updated_at
             FROM tasks
             WHERE id = ?1
               AND NOT EXISTS (
                   SELECT 1 FROM archived_tasks a WHERE a.task_id = tasks.id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM archived_runs a WHERE a.run_id = tasks.run_id
               )",
            params![id],
            map_task,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Read a task even when it or its run is archived.
    pub fn get_task_including_archived(&self, id: &str) -> Result<Option<Task>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, run_id, title, name, role, state, priority,
                    budget_usd, spent_usd, created_at, updated_at
             FROM tasks WHERE id = ?1",
            params![id],
            map_task,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn create_agent_session(
        &self,
        task_id: &str,
        role: &str,
        session_id: &str,
        host: Option<&str>,
    ) -> Result<AgentSession> {
        if self.get_task(task_id)?.is_none() {
            return Err(StoreError::NotFound(format!("task {task_id}")));
        }
        let id = format!("agt_{}", Uuid::new_v4().simple());
        let now = now();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO agent_sessions
             (id, task_id, role, session_id, host, state, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'running', ?6)",
            params![id, task_id, role, session_id, host, now],
        )?;
        drop(conn);
        self.list_agents(task_id)?
            .into_iter()
            .find(|agent| agent.id == id)
            .ok_or_else(|| StoreError::NotFound(id))
    }

    pub fn finish_agent_session(&self, session_id: &str, state: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE agent_sessions SET state = ?1, ended_at = ?2 WHERE session_id = ?3",
            params![state, now(), session_id],
        )?;
        Ok(())
    }

    pub fn finish_task_agents(&self, task_id: &str, state: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE agent_sessions SET state = ?1, ended_at = ?2
             WHERE task_id = ?3 AND state IN ('starting','running')",
            params![state, now(), task_id],
        )?;
        Ok(())
    }

    pub fn has_active_agent(&self, task_id: &str, role: &str) -> Result<bool> {
        let conn = self.lock()?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM agent_sessions
             WHERE task_id = ?1 AND role = ?2 AND state IN ('starting','running')",
            params![task_id, role],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn count_active_agents(&self) -> Result<u32> {
        let conn = self.lock()?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM agent_sessions s
             WHERE s.state IN ('starting','running')
               AND NOT EXISTS (
                   SELECT 1 FROM archived_tasks a WHERE a.task_id = s.task_id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM tasks t JOIN archived_runs a ON a.run_id = t.run_id
                   WHERE t.id = s.task_id
               )",
            [],
            |row| row.get(0),
        )?;
        Ok(count as u32)
    }

    /// Active reviewer sessions across all tasks. Used to cap reviewer
    /// concurrency independently of implementer slots.
    pub fn count_active_reviewers(&self) -> Result<u32> {
        let conn = self.lock()?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM agent_sessions s
             WHERE s.state IN ('starting','running')
               AND s.role IN ('reviewer', 'kongchi-reviewer')
               AND NOT EXISTS (
                   SELECT 1 FROM archived_tasks a WHERE a.task_id = s.task_id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM tasks t JOIN archived_runs a ON a.run_id = t.run_id
                   WHERE t.id = s.task_id
               )",
            [],
            |row| row.get(0),
        )?;
        Ok(count as u32)
    }

    /// Number of implementer dispatch attempts for a task. Integrator and
    /// reviewer sessions are deliberately excluded from the retry counter.
    ///
    /// The count is per submission cycle: sessions started since the task's
    /// latest changeset, or all sessions when the task has never submitted
    /// one. Exhaustion checks therefore budget retries after the last real
    /// submission instead of over the task's whole lifetime, so a task that
    /// already produced a changeset gets a fair retry budget after it.
    pub fn count_implementer_attempts(&self, task_id: &str) -> Result<u32> {
        let conn = self.lock()?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM agent_sessions
             WHERE task_id = ?1
               AND role IN ('implementer', 'kongchi-implementer')
               AND created_at >= COALESCE(
                   (SELECT MAX(created_at) FROM changesets WHERE task_id = ?1),
                   ''
               )",
            params![task_id],
            |row| row.get(0),
        )?;
        Ok(count as u32)
    }

    pub fn list_agents(&self, task_id: &str) -> Result<Vec<AgentSession>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, task_id, role, session_id, host, state, created_at, ended_at
             FROM agent_sessions WHERE task_id = ?1 ORDER BY created_at ASC, id ASC",
        )?;
        let rows = statement.query_map(params![task_id], map_agent)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Persist the exact prompt and its labeled sections for one agent session.
    pub fn create_agent_context(&self, input: NewAgentContext) -> Result<AgentContext> {
        let conn = self.lock()?;
        let (task_id, role, run_id): (String, String, Option<String>) = conn
            .query_row(
                "SELECT s.task_id, s.role, t.run_id
                 FROM agent_sessions s
                 JOIN tasks t ON t.id = s.task_id
                 WHERE s.id = ?1",
                params![input.agent_session_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?
            .ok_or_else(|| {
                StoreError::NotFound(format!("agent session {}", input.agent_session_id))
            })?;
        let id = format!("ctx_{}", Uuid::new_v4().simple());
        let now = now();
        // SD-03: cap the largest text columns at the store boundary and
        // SD-11: mask secret-like values in the assembled prompt (prompts
        // embed repo content, notes, and task specs, so anything an agent
        // has seen can otherwise persist in plaintext forever).
        check_byte_cap(
            &input.prompt,
            MAX_AGENT_CONTEXT_FIELD_BYTES,
            "agent context prompt",
        )?;
        for section in &input.sections {
            check_byte_cap(
                &section.text,
                MAX_AGENT_CONTEXT_FIELD_BYTES,
                "agent context section",
            )?;
        }
        let prompt = redact_secret_like(&input.prompt);
        // SD-13: propagate serialization failures instead of defaulting to
        // an empty section list (a silent scope-loss bug otherwise).
        let sections_json = serde_json::to_string(&input.sections)?;
        conn.execute(
            "INSERT INTO agent_contexts
             (id, agent_session_id, task_id, run_id, role, prompt, sections_json,
              bytes, estimated_tokens, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                id,
                input.agent_session_id,
                task_id,
                input.run_id.or(run_id),
                role,
                prompt,
                sections_json,
                input.bytes.min(i64::MAX as u64) as i64,
                input.estimated_tokens.min(i64::MAX as u64) as i64,
                now,
            ],
        )?;
        // SD-03: retention cap mirroring `agent_transcripts` — every dispatch
        // (and every retry) would otherwise store the full assembled prompt
        // forever.
        self.prune_retention(
            &conn,
            "agent_contexts",
            "created_at",
            AGENT_CONTEXT_RETENTION,
        )?;
        drop(conn);
        self.agent_context(&input.agent_session_id)?
            .ok_or_else(|| StoreError::NotFound(id))
    }

    pub fn agent_context(&self, agent_session_id: &str) -> Result<Option<AgentContext>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, agent_session_id, task_id, run_id, role, prompt,
                    sections_json, bytes, estimated_tokens, created_at
             FROM agent_contexts WHERE agent_session_id = ?1",
            params![agent_session_id],
            map_agent_context,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn list_agent_contexts(&self, task_id: &str) -> Result<Vec<AgentContext>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, agent_session_id, task_id, run_id, role, prompt,
                    sections_json, bytes, estimated_tokens, created_at
             FROM agent_contexts WHERE task_id = ?1
             ORDER BY created_at ASC, id ASC",
        )?;
        let rows = statement.query_map(params![task_id], map_agent_context)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Persist the raw OpenCode message stream for one agent session.
    /// Captures are append-only: a later capture keeps the messages already
    /// stored and appends only the ones beyond that index, refreshing the
    /// newest message (it may have grown in place while streaming). A
    /// capture with nothing new skips the write entirely, so the per-poll
    /// incremental capture stays cheap.
    pub fn create_agent_transcript(&self, input: NewAgentTranscript) -> Result<AgentTranscript> {
        let conn = self.lock()?;
        let (task_id, role, run_id): (String, String, Option<String>) = conn
            .query_row(
                "SELECT s.task_id, s.role, t.run_id
                 FROM agent_sessions s
                 JOIN tasks t ON t.id = s.task_id
                 WHERE s.id = ?1",
                params![input.agent_session_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?
            .ok_or_else(|| {
                StoreError::NotFound(format!("agent session {}", input.agent_session_id))
            })?;
        // Append-only capture: keep the stored entries and append only the
        // incoming messages beyond that index. A capture with nothing new
        // (same message count, unchanged newest message) skips the write.
        let existing: Option<String> = conn
            .query_row(
                "SELECT messages_json FROM agent_transcripts WHERE agent_session_id = ?1",
                params![input.agent_session_id],
                |row| row.get(0),
            )
            .optional()?;
        let capture = match existing.as_deref() {
            Some(stored_json) => match serde_json::from_str::<serde_json::Value>(stored_json) {
                Ok(stored) => merge_transcript_stream(&stored, &input.messages),
                // An unparseable stored stream cannot be merged; fall back
                // to replacing it with the incoming capture.
                Err(_) => Some(input.messages),
            },
            None => Some(input.messages),
        };
        if let Some(messages) = capture {
            // SD-13: propagate serialization failures instead of defaulting
            // to an empty message list (mirrors create_agent_context).
            let messages_json = serde_json::to_string(&messages)?;
            // Stored bytes describe what lands in the row: the caller's
            // count applies to a fresh insert; a merge recomputes.
            let bytes = if existing.is_none() {
                input.bytes.min(i64::MAX as u64) as i64
            } else {
                messages_json.len().min(i64::MAX as usize) as i64
            };
            let id = format!("trn_{}", Uuid::new_v4().simple());
            conn.execute(
                "INSERT INTO agent_transcripts
                 (id, agent_session_id, task_id, run_id, role, messages_json, bytes, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(agent_session_id) DO UPDATE SET
                     messages_json = excluded.messages_json,
                     bytes = excluded.bytes,
                     created_at = excluded.created_at",
                params![
                    id,
                    input.agent_session_id,
                    task_id,
                    input.run_id.or(run_id),
                    role,
                    messages_json,
                    bytes,
                    now(),
                ],
            )?;
            self.prune_retention(
                &conn,
                "agent_transcripts",
                "created_at",
                AGENT_TRANSCRIPT_RETENTION,
            )?;
        }
        drop(conn);
        self.agent_transcript(&input.agent_session_id)?
            .ok_or_else(|| StoreError::NotFound(input.agent_session_id))
    }

    pub fn agent_transcript(&self, agent_session_id: &str) -> Result<Option<AgentTranscript>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, agent_session_id, task_id, run_id, role,
                    messages_json, bytes, created_at
             FROM agent_transcripts WHERE agent_session_id = ?1",
            params![agent_session_id],
            map_agent_transcript,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Search captured agent transcripts directly. Candidates are the newest
    /// `TRANSCRIPT_SEARCH_CANDIDATES` rows in scope; when a query is given,
    /// each candidate's flattened message text is scored by how many query
    /// words it contains, and only matches are returned, ranked by score then
    /// recency, each carrying a bounded excerpt around the first match. An
    /// empty query returns the newest transcripts in scope. Scope is `"run"`
    /// (default — the caller's run) or `"repo"` (every run in the caller's
    /// repository); transcripts are never searched across repositories.
    /// Visibility follows `input.caller_role`: operators see every
    /// transcript, reviewers see only reviewer-authored transcripts, and
    /// other agent roles see only agent-authored transcripts.
    pub fn search_transcripts(&self, input: TranscriptSearch<'_>) -> Result<Vec<TranscriptMatch>> {
        let scope: &str = match input.scope.unwrap_or("run") {
            found @ ("run" | "repo") => found,
            other => {
                return Err(StoreError::Invalid(format!(
                    "transcript scope must be run or repo; got `{other}`"
                )))
            }
        };
        let (run_id, repo) = match scope {
            "run" if input.run_id.is_some() => (input.run_id, None),
            // A run-scoped caller without a run (e.g. an operator session)
            // falls back to repo scope so the search stays scoped.
            _ => (None, input.repo),
        };
        let limit = if input.limit == 0 {
            10
        } else {
            input.limit.clamp(1, 50)
        };
        let conn = self.lock()?;
        // Visibility: the caller's role class decides which authors'
        // transcripts are visible. Author roles carry the `kongchi-`
        // persona prefix (e.g. `kongchi-reviewer`), so normalize before
        // classifying. `None`/`"operator"` callers see everything; a
        // `"reviewer"` caller sees only reviewer transcripts; any other
        // (agent) caller sees only agent transcripts.
        let mut statement = conn.prepare(
            "SELECT agent_transcripts.id, agent_transcripts.agent_session_id,
                    agent_transcripts.task_id, agent_transcripts.run_id,
                    agent_transcripts.role, agent_transcripts.messages_json,
                    agent_transcripts.bytes, agent_transcripts.created_at
             FROM agent_transcripts
             LEFT JOIN runs ON runs.id = agent_transcripts.run_id
             WHERE (?1 IS NULL OR agent_transcripts.run_id = ?1)
               AND (?2 IS NULL OR runs.repo = ?2)
               AND (?4 IS NULL
                    OR ?4 = 'operator'
                    OR (CASE
                          WHEN LOWER(REPLACE(agent_transcripts.role, 'kongchi-', ''))
                               IN ('operator', 'reviewer')
                            THEN LOWER(REPLACE(agent_transcripts.role, 'kongchi-', ''))
                          ELSE 'agent'
                        END)
                        =
                        (CASE
                           WHEN ?4 IN ('operator', 'reviewer') THEN ?4
                           ELSE 'agent'
                         END))
             ORDER BY agent_transcripts.created_at DESC
             LIMIT ?3",
        )?;
        let candidates = statement
            .query_map(
                params![
                    run_id,
                    repo,
                    TRANSCRIPT_SEARCH_CANDIDATES,
                    input.caller_role
                ],
                map_agent_transcript,
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        drop(statement);
        drop(conn);
        let query = input.query.trim();
        if query.is_empty() {
            return Ok(candidates
                .into_iter()
                .take(limit)
                .map(|t| {
                    let text = transcript_text(&t.messages);
                    transcript_match(t, &text, None)
                })
                .collect());
        }
        let mut needles: Vec<String> = query
            .split(|c: char| !c.is_alphanumeric())
            .map(str::to_lowercase)
            .filter(|word| word.len() >= 2)
            .collect();
        if needles.is_empty() {
            needles.push(query.to_lowercase());
        }
        let mut scored: Vec<(i64, TranscriptMatch)> = candidates
            .into_iter()
            .filter_map(|t| {
                let text = transcript_text(&t.messages);
                let lower = text.to_lowercase();
                let mut score = 0i64;
                let mut first_pos = None;
                for needle in &needles {
                    if let Some(pos) = lower.find(needle.as_str()) {
                        score += 1;
                        first_pos = Some(first_pos.map_or(pos, |p: usize| p.min(pos)));
                    }
                }
                (score > 0).then(|| (score, transcript_match(t, &text, first_pos)))
            })
            .collect();
        scored.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.created_at.cmp(&a.1.created_at))
        });
        scored.truncate(limit);
        Ok(scored.into_iter().map(|(_, m)| m).collect())
    }

    /// Search runs, tasks, notes, reviews, messages, and changed files.
    /// A query is matched case-insensitively with `instr`, so `%` and `_` are
    /// literal characters rather than SQL wildcards.
    pub fn search(&self, repo: Option<&str>, query: &str, limit: usize) -> Result<SearchResults> {
        let query = query.trim();
        if query.is_empty() {
            return Ok(SearchResults::default());
        }
        let needle = query.to_lowercase();
        let limit = limit.clamp(1, 50) as i64;
        let conn = self.lock()?;
        let mut results = SearchResults::default();

        {
            let mut statement = conn.prepare(
                "SELECT id, goal, repo, state, updated_at FROM runs
                 WHERE (?1 IS NULL OR repo = ?1)
                   AND repo NOT IN (SELECT path FROM removed_repos)
                   AND id NOT IN (SELECT run_id FROM archived_runs)
                   AND instr(lower(goal || ' ' || id || ' ' || COALESCE(name, '')), ?2) > 0
                 ORDER BY updated_at DESC, id DESC LIMIT ?3",
            )?;
            let rows = statement.query_map(params![repo, &needle, limit], |row| {
                Ok(SearchRun {
                    id: row.get(0)?,
                    goal: row.get(1)?,
                    repo: row.get(2)?,
                    state: row.get(3)?,
                    updated_at: row.get(4)?,
                })
            })?;
            results.runs = rows.collect::<std::result::Result<Vec<_>, _>>()?;
        }
        {
            let mut statement = conn.prepare(
                "SELECT t.id, t.title, t.state, t.role, t.run_id, r.goal, r.repo, t.updated_at
                 FROM tasks t JOIN runs r ON r.id = t.run_id
                 WHERE (?1 IS NULL OR r.repo = ?1)
                   AND r.repo NOT IN (SELECT path FROM removed_repos)
                   AND r.id NOT IN (SELECT run_id FROM archived_runs)
                   AND t.id NOT IN (SELECT task_id FROM archived_tasks)
                   AND instr(lower(t.title || ' ' || t.id || ' ' || COALESCE(t.name, '')), ?2) > 0
                 ORDER BY t.updated_at DESC, t.id DESC LIMIT ?3",
            )?;
            let rows = statement.query_map(params![repo, &needle, limit], |row| {
                Ok(SearchTask {
                    id: row.get(0)?,
                    title: row.get(1)?,
                    state: row.get(2)?,
                    role: row.get(3)?,
                    run_id: row.get(4)?,
                    run_goal: row.get(5)?,
                    repo: row.get(6)?,
                    updated_at: row.get(7)?,
                })
            })?;
            results.tasks = rows.collect::<std::result::Result<Vec<_>, _>>()?;
        }
        {
            let mut statement = conn.prepare(
                "SELECT repo, path, title, body, updated_at FROM repo_notes
                 WHERE (?1 IS NULL OR repo = ?1) AND deleted_at IS NULL
                   AND repo NOT IN (SELECT path FROM removed_repos)
                   AND instr(lower(path || ' ' || COALESCE(title, '') || ' ' || body), ?2) > 0
                 ORDER BY updated_at DESC, path ASC LIMIT ?3",
            )?;
            let rows = statement.query_map(params![repo, &needle, limit], |row| {
                let body: String = row.get(3)?;
                Ok(SearchNote {
                    repo: row.get(0)?,
                    path: row.get(1)?,
                    title: row.get(2)?,
                    body: search_snippet(&body, query, 160),
                    updated_at: row.get(4)?,
                })
            })?;
            results.notes = rows.collect::<std::result::Result<Vec<_>, _>>()?;
        }
        {
            let mut statement = conn.prepare(
                "SELECT rv.task_id, t.title, t.run_id, r.repo, rv.verdict,
                        COALESCE(rv.notes, ''), rv.created_at
                 FROM reviews rv
                 JOIN tasks t ON t.id = rv.task_id
                 JOIN runs r ON r.id = t.run_id
                 WHERE (?1 IS NULL OR r.repo = ?1)
                   AND r.repo NOT IN (SELECT path FROM removed_repos)
                   AND r.id NOT IN (SELECT run_id FROM archived_runs)
                   AND t.id NOT IN (SELECT task_id FROM archived_tasks)
                   AND instr(lower(COALESCE(rv.notes, '') || ' ' || rv.verdict || ' ' ||
                                   rv.findings_json), ?2) > 0
                 ORDER BY rv.created_at DESC, rv.id DESC LIMIT ?3",
            )?;
            let rows = statement.query_map(params![repo, &needle, limit], |row| {
                let notes: String = row.get(5)?;
                Ok(SearchReview {
                    task_id: row.get(0)?,
                    task_title: row.get(1)?,
                    run_id: row.get(2)?,
                    repo: row.get(3)?,
                    verdict: row.get(4)?,
                    notes: search_snippet(&notes, query, 180),
                    created_at: row.get(6)?,
                })
            })?;
            results.reviews = rows.collect::<std::result::Result<Vec<_>, _>>()?;
        }
        {
            let mut statement = conn.prepare(
                "SELECT m.id, m.run_id, m.from_task_id, m.to_task_id, m.from_operator,
                        m.kind, m.body, m.created_at
                 FROM agent_messages m JOIN runs r ON r.id = m.run_id
                 WHERE (?1 IS NULL OR r.repo = ?1)
                   AND r.repo NOT IN (SELECT path FROM removed_repos)
                   AND r.id NOT IN (SELECT run_id FROM archived_runs)
                   AND m.from_task_id NOT IN (SELECT task_id FROM archived_tasks)
                   AND m.to_task_id NOT IN (SELECT task_id FROM archived_tasks)
                   AND instr(lower(m.body || ' ' || m.kind), ?2) > 0
                 ORDER BY m.created_at DESC, m.id DESC LIMIT ?3",
            )?;
            let rows = statement.query_map(params![repo, &needle, limit], |row| {
                let body: String = row.get(6)?;
                Ok(SearchMessage {
                    id: row.get(0)?,
                    run_id: row.get(1)?,
                    from_task_id: row.get(2)?,
                    to_task_id: row.get(3)?,
                    from_operator: row.get::<_, i64>(4)? != 0,
                    kind: row.get(5)?,
                    body: search_snippet(&body, query, 180),
                    created_at: row.get(7)?,
                })
            })?;
            results.messages = rows.collect::<std::result::Result<Vec<_>, _>>()?;
        }
        {
            let scan_limit = (limit * 4).clamp(limit, 200);
            let mut statement = conn.prepare(
                "SELECT c.id, c.task_id, t.title, t.state, t.run_id, r.goal, r.repo,
                        c.head_sha, c.files_json, c.created_at
                 FROM changesets c
                 JOIN tasks t ON t.id = c.task_id
                 JOIN runs r ON r.id = t.run_id
                 WHERE (?1 IS NULL OR r.repo = ?1)
                   AND r.repo NOT IN (SELECT path FROM removed_repos)
                   AND r.id NOT IN (SELECT run_id FROM archived_runs)
                   AND t.id NOT IN (SELECT task_id FROM archived_tasks)
                   AND instr(lower(c.files_json), ?2) > 0
                 ORDER BY c.created_at DESC, c.id DESC LIMIT ?3",
            )?;
            let rows = statement.query_map(params![repo, &needle, scan_limit], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, String>(9)?,
                ))
            })?;
            for row in rows {
                let (
                    changeset_id,
                    task_id,
                    task_title,
                    task_state,
                    run_id,
                    run_goal,
                    file_repo,
                    head_sha,
                    files_json,
                    created_at,
                ) = row?;
                for path in serde_json::from_str::<Vec<String>>(&files_json).unwrap_or_default() {
                    if !path.to_lowercase().contains(&needle) {
                        continue;
                    }
                    results.files.push(FileHit {
                        path,
                        task_id: task_id.clone(),
                        task_title: task_title.clone(),
                        task_state: task_state.clone(),
                        run_id: run_id.clone(),
                        run_goal: run_goal.clone(),
                        repo: file_repo.clone(),
                        changeset_id: changeset_id.clone(),
                        head_sha: head_sha.clone(),
                        created_at: created_at.clone(),
                    });
                    if results.files.len() >= limit as usize {
                        break;
                    }
                }
                if results.files.len() >= limit as usize {
                    break;
                }
            }
        }
        Ok(results)
    }

    /// Every change set that touched one exact path, newest first.
    pub fn file_history(&self, repo: &str, path: &str, limit: usize) -> Result<Vec<FileHit>> {
        let path = path.trim();
        if path.is_empty() {
            return Ok(Vec::new());
        }
        let needle = path.to_lowercase();
        let limit = limit.clamp(1, 100) as i64;
        let scan_limit = (limit * 4).clamp(limit, 400);
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT c.id, c.task_id, t.title, t.state, t.run_id, r.goal, r.repo,
                    c.head_sha, c.files_json, c.created_at
             FROM changesets c
             JOIN tasks t ON t.id = c.task_id
             JOIN runs r ON r.id = t.run_id
             WHERE r.repo = ?1
               AND r.id NOT IN (SELECT run_id FROM archived_runs)
               AND t.id NOT IN (SELECT task_id FROM archived_tasks)
               AND instr(lower(c.files_json), ?2) > 0
             ORDER BY c.created_at DESC, c.id DESC LIMIT ?3",
        )?;
        let rows = statement.query_map(params![repo, &needle, scan_limit], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, String>(9)?,
            ))
        })?;
        let mut hits = Vec::new();
        for row in rows {
            let (
                changeset_id,
                task_id,
                task_title,
                task_state,
                run_id,
                run_goal,
                file_repo,
                head_sha,
                files_json,
                created_at,
            ) = row?;
            if serde_json::from_str::<Vec<String>>(&files_json)
                .unwrap_or_default()
                .iter()
                .any(|file| file.eq_ignore_ascii_case(path))
            {
                hits.push(FileHit {
                    path: path.to_owned(),
                    task_id,
                    task_title,
                    task_state,
                    run_id,
                    run_goal,
                    repo: file_repo,
                    changeset_id,
                    head_sha,
                    created_at,
                });
                if hits.len() >= limit as usize {
                    break;
                }
            }
        }
        Ok(hits)
    }

    /// A bounded, newest-first activity timeline for one run.
    pub fn run_activity(&self, run_id: &str, limit: usize) -> Result<Vec<RunActivity>> {
        let limit = limit.clamp(1, 500);
        let conn = self.lock()?;
        let mut events = Vec::new();
        if let Ok((created, approved)) = conn.query_row(
            "SELECT created_at, plan_approved_at FROM runs WHERE id = ?1",
            params![run_id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
        ) {
            events.push(RunActivity {
                kind: "run".into(),
                at: created,
                task_id: None,
                task_title: None,
                summary: "Run created".into(),
                detail: None,
            });
            if let Some(at) = approved {
                events.push(RunActivity {
                    kind: "run".into(),
                    at,
                    task_id: None,
                    task_title: None,
                    summary: "Plan approved; draft tasks released".into(),
                    detail: None,
                });
            }
        }
        {
            let mut statement = conn.prepare(
                "SELECT id, title, state, created_at, updated_at
                 FROM tasks WHERE run_id = ?1 ORDER BY created_at ASC, id ASC",
            )?;
            let rows = statement.query_map(params![run_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })?;
            for row in rows {
                let (task_id, title, state, created, updated) = row?;
                let changed = updated != created;
                events.push(RunActivity {
                    kind: "task".into(),
                    at: created,
                    task_id: Some(task_id.clone()),
                    task_title: Some(title.clone()),
                    summary: format!("Task created: {title}"),
                    detail: None,
                });
                if changed {
                    events.push(RunActivity {
                        kind: "task".into(),
                        at: updated,
                        task_id: Some(task_id),
                        task_title: Some(title),
                        summary: format!("Task state: {state}"),
                        detail: None,
                    });
                }
            }
        }
        {
            let mut statement = conn.prepare(
                "SELECT c.task_id, t.title, c.summary, c.head_sha, c.files_json, c.created_at
                 FROM changesets c JOIN tasks t ON t.id = c.task_id
                 WHERE t.run_id = ?1 ORDER BY c.created_at ASC, c.id ASC",
            )?;
            let rows = statement.query_map(params![run_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                ))
            })?;
            for row in rows {
                let (task_id, title, summary, head, files_json, at) = row?;
                let files: Vec<String> = serde_json::from_str(&files_json).unwrap_or_default();
                events.push(RunActivity {
                    kind: "changeset".into(),
                    at,
                    task_id: Some(task_id),
                    task_title: Some(title),
                    summary: format!("Change set submitted: {summary}"),
                    detail: Some(format!(
                        "head {head} · {}",
                        clip_chars(&files.join(", "), 240)
                    )),
                });
            }
        }
        {
            let mut statement = conn.prepare(
                "SELECT rv.task_id, t.title, rv.verdict, COALESCE(rv.notes, ''), rv.created_at
                 FROM reviews rv JOIN tasks t ON t.id = rv.task_id
                 WHERE t.run_id = ?1 ORDER BY rv.created_at ASC, rv.id ASC",
            )?;
            let rows = statement.query_map(params![run_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })?;
            for row in rows {
                let (task_id, title, verdict, notes, at) = row?;
                events.push(RunActivity {
                    kind: "review".into(),
                    at,
                    task_id: Some(task_id),
                    task_title: Some(title),
                    summary: format!("Review: {verdict}"),
                    detail: Some(clip_chars(&notes, 300)),
                });
            }
        }
        {
            let mut statement = conn.prepare(
                "SELECT e.task_id, t.title, e.name, e.exit_code, e.created_at
                 FROM evidence e JOIN tasks t ON t.id = e.task_id
                 WHERE t.run_id = ?1 ORDER BY e.created_at ASC, e.id ASC",
            )?;
            let rows = statement.query_map(params![run_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })?;
            for row in rows {
                let (task_id, title, name, exit_code, at) = row?;
                events.push(RunActivity {
                    kind: "check".into(),
                    at,
                    task_id: Some(task_id),
                    task_title: Some(title),
                    summary: format!("Check {name}: exit {}", exit_code.unwrap_or(-1)),
                    detail: None,
                });
            }
        }
        {
            let mut statement = conn.prepare(
                "SELECT s.task_id, t.title, s.role, s.state, s.created_at, s.ended_at
                 FROM agent_sessions s JOIN tasks t ON t.id = s.task_id
                 WHERE t.run_id = ?1 ORDER BY s.created_at ASC, s.id ASC",
            )?;
            let rows = statement.query_map(params![run_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<String>>(5)?,
                ))
            })?;
            for row in rows {
                let (task_id, title, role, state, at, ended_at) = row?;
                events.push(RunActivity {
                    kind: "agent".into(),
                    at,
                    task_id: Some(task_id.clone()),
                    task_title: Some(title.clone()),
                    summary: format!("{role} started"),
                    detail: None,
                });
                if let Some(at) = ended_at {
                    events.push(RunActivity {
                        kind: "agent".into(),
                        at,
                        task_id: Some(task_id),
                        task_title: Some(title),
                        summary: format!("{role} {state}"),
                        detail: None,
                    });
                }
            }
        }
        {
            let mut statement = conn.prepare(
                "SELECT m.from_task_id, m.to_task_id, ft.title, tt.title, m.from_operator,
                        m.kind, m.body, m.created_at
                 FROM agent_messages m
                 JOIN tasks ft ON ft.id = m.from_task_id
                 JOIN tasks tt ON tt.id = m.to_task_id
                 WHERE m.run_id = ?1 ORDER BY m.created_at ASC, m.id ASC",
            )?;
            let rows = statement.query_map(params![run_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                ))
            })?;
            for row in rows {
                let (_from_id, to_id, from_title, to_title, from_operator, kind, body, at) = row?;
                let (task_id, task_title, summary) = if from_operator != 0 {
                    (to_id, to_title, "Operator message".to_owned())
                } else {
                    (to_id, to_title, format!("{kind} message from {from_title}"))
                };
                events.push(RunActivity {
                    kind: "message".into(),
                    at,
                    task_id: Some(task_id),
                    task_title: Some(task_title),
                    summary,
                    detail: Some(clip_chars(&body, 300)),
                });
            }
        }
        events.sort_by(|left, right| right.at.cmp(&left.at));
        events.truncate(limit);
        Ok(events)
    }

    pub fn run_nix_packages(&self, run_id: &str) -> Result<Vec<String>> {
        let conn = self.lock()?;
        let json: Option<String> = conn
            .query_row(
                "SELECT nix_packages_json FROM runs WHERE id = ?1",
                params![run_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(json
            .and_then(|value| serde_json::from_str::<Vec<String>>(&value).ok())
            .unwrap_or_default())
    }

    pub fn set_run_nix_packages(&self, run_id: &str, packages: &[String]) -> Result<()> {
        let conn = self.lock()?;
        ensure_run_mutable(&conn, run_id)?;
        let changed = conn.execute(
            "UPDATE runs SET nix_packages_json = ?1, updated_at = ?2 WHERE id = ?3",
            params![serde_json::to_string(packages)?, now(), run_id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound(format!("run {run_id}")));
        }
        Ok(())
    }

    /// Insert or replace a built environment row. A later build for the same
    /// hash replaces its output and state.
    pub fn upsert_nix_env(&self, input: NewNixEnv) -> Result<NixEnv> {
        let now = now();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO nix_envs
             (hash, kind, repo, source_sha, source_hash, packages_json, env_json,
              env_file, store_path, state, error, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)
             ON CONFLICT(hash) DO UPDATE SET
                 kind = excluded.kind,
                 repo = excluded.repo,
                 source_sha = excluded.source_sha,
                 source_hash = excluded.source_hash,
                 packages_json = excluded.packages_json,
                 env_json = excluded.env_json,
                 env_file = excluded.env_file,
                 store_path = excluded.store_path,
                 state = excluded.state,
                 error = excluded.error,
                 updated_at = excluded.updated_at",
            params![
                input.hash,
                input.kind,
                input.repo,
                input.source_sha,
                input.source_hash,
                serde_json::to_string(&input.packages)?,
                serde_json::to_string(&input.env)?,
                input.env_file,
                input.store_path,
                input.state,
                input.error,
                now,
            ],
        )?;
        drop(conn);
        self.nix_env(&input.hash)?
            .ok_or_else(|| StoreError::NotFound(input.hash))
    }

    pub fn nix_env(&self, hash: &str) -> Result<Option<NixEnv>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT hash, kind, repo, source_sha, source_hash, packages_json,
                    env_json, env_file, store_path, state, error, created_at, updated_at
             FROM nix_envs WHERE hash = ?1",
            params![hash],
            map_nix_env,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn task_nix_env(&self, task_id: &str) -> Result<Option<NixEnv>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT e.hash, e.kind, e.repo, e.source_sha, e.source_hash, e.packages_json,
                    e.env_json, e.env_file, e.store_path, e.state, e.error,
                    e.created_at, e.updated_at
             FROM task_nix_envs t JOIN nix_envs e ON e.hash = t.env_hash
             WHERE t.task_id = ?1",
            params![task_id],
            map_nix_env,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn set_task_nix_env(&self, task_id: &str, env_hash: &str) -> Result<()> {
        let conn = self.lock()?;
        let task_exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM tasks WHERE id = ?1)",
            params![task_id],
            |row| row.get(0),
        )?;
        if !task_exists {
            return Err(StoreError::NotFound(format!("task {task_id}")));
        }
        let env_exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM nix_envs WHERE hash = ?1)",
            params![env_hash],
            |row| row.get(0),
        )?;
        if !env_exists {
            return Err(StoreError::NotFound(format!("nix env {env_hash}")));
        }
        conn.execute(
            "INSERT INTO task_nix_envs (task_id, env_hash, created_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(task_id) DO UPDATE SET env_hash = excluded.env_hash",
            params![task_id, env_hash, now()],
        )?;
        Ok(())
    }

    pub fn repo_devshell(&self, repo: &str, source_hash: &str) -> Result<Option<RepoDevshell>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT repo, source_hash, source_sha, files_json, status, env_hash, error,
                    requested_at, approved_by, approved_at, rejected_by, rejected_at, updated_at
             FROM repo_devshells WHERE repo = ?1 AND source_hash = ?2",
            params![repo, source_hash],
            map_repo_devshell,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// The most recent approved revision of a repository other than the one
    /// named by `exclude_hash`. It is the baseline a pending change request is
    /// diffed against.
    pub fn last_approved_devshell(
        &self,
        repo: &str,
        exclude_hash: &str,
    ) -> Result<Option<RepoDevshell>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT repo, source_hash, source_sha, files_json, status, env_hash, error,
                    requested_at, approved_by, approved_at, rejected_by, rejected_at, updated_at
             FROM repo_devshells
             WHERE repo = ?1 AND status = 'approved' AND source_hash != ?2
             ORDER BY requested_at DESC, source_hash ASC LIMIT 1",
            params![repo, exclude_hash],
            map_repo_devshell,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn list_repo_devshells(&self, repo: &str, limit: usize) -> Result<Vec<RepoDevshell>> {
        let limit = limit.clamp(1, 100) as i64;
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT repo, source_hash, source_sha, files_json, status, env_hash, error,
                    requested_at, approved_by, approved_at, rejected_by, rejected_at, updated_at
             FROM repo_devshells WHERE repo = ?1
             ORDER BY updated_at DESC, source_hash ASC LIMIT ?2",
        )?;
        let rows = statement.query_map(params![repo, limit], map_repo_devshell)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// List devshell revisions that still need a human decision: freshly
    /// detected `pending` revisions and `failed` captures that may need a
    /// retry. Optionally scoped to a single repository; the oldest waiting
    /// revision comes first.
    pub fn list_pending_devshells(
        &self,
        repo: Option<&str>,
        limit: usize,
    ) -> Result<Vec<RepoDevshell>> {
        let limit = limit.clamp(1, 100) as i64;
        let conn = self.lock()?;
        let mut statement = if repo.is_some() {
            conn.prepare(
                "SELECT repo, source_hash, source_sha, files_json, status, env_hash, error,
                        requested_at, approved_by, approved_at, rejected_by, rejected_at, updated_at
                 FROM repo_devshells
                 WHERE status IN ('pending', 'failed') AND repo = ?1
                 ORDER BY requested_at ASC LIMIT ?2",
            )?
        } else {
            conn.prepare(
                "SELECT repo, source_hash, source_sha, files_json, status, env_hash, error,
                        requested_at, approved_by, approved_at, rejected_by, rejected_at, updated_at
                 FROM repo_devshells
                 WHERE status IN ('pending', 'failed')
                 ORDER BY requested_at ASC LIMIT ?1",
            )?
        };
        let rows = match repo {
            Some(repo) => statement.query_map(params![repo, limit], map_repo_devshell)?,
            None => statement.query_map(params![limit], map_repo_devshell)?,
        };
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Register a newly detected devshell revision as pending, snapshotting
    /// its Nix file contents so approval requests can show a diff against the
    /// last approved revision. An existing row is never downgraded or
    /// overwritten; approval is tied to the exact source hash.
    pub fn ensure_repo_devshell(
        &self,
        repo: &str,
        source_hash: &str,
        source_sha: &str,
        files: &BTreeMap<String, String>,
    ) -> Result<RepoDevshell> {
        let now = now();
        let files_json = serde_json::to_string(files)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO repo_devshells
             (repo, source_hash, source_sha, files_json, status, requested_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 'pending', ?5, ?5)
             ON CONFLICT(repo, source_hash) DO NOTHING",
            params![repo, source_hash, source_sha, files_json, now],
        )?;
        drop(conn);
        self.repo_devshell(repo, source_hash)?
            .ok_or_else(|| StoreError::NotFound(format!("devshell {source_hash}")))
    }

    /// Record a human decision outside a capture. Approvals performed through
    /// the capture path use `finish_repo_devshell_capture` instead, which also
    /// binds the ready environment to the approval.
    pub fn decide_repo_devshell(
        &self,
        repo: &str,
        source_hash: &str,
        approved: bool,
        actor: &str,
    ) -> Result<RepoDevshell> {
        let now = now();
        let conn = self.lock()?;
        let changed = if approved {
            conn.execute(
                "UPDATE repo_devshells
                 SET status = 'approved', approved_by = ?1, approved_at = ?2,
                     rejected_by = NULL, rejected_at = NULL, error = NULL,
                     updated_at = ?2
                 WHERE repo = ?3 AND source_hash = ?4",
                params![actor, now, repo, source_hash],
            )?
        } else {
            conn.execute(
                "UPDATE repo_devshells
                 SET status = 'rejected', approved_by = NULL, approved_at = NULL,
                     rejected_by = ?1, rejected_at = ?2, error = NULL,
                     updated_at = ?2
                 WHERE repo = ?3 AND source_hash = ?4",
                params![actor, now, repo, source_hash],
            )?
        };
        if changed == 0 {
            return Err(StoreError::NotFound(format!(
                "devshell {source_hash} for {repo}"
            )));
        }
        drop(conn);
        self.repo_devshell(repo, source_hash)?
            .ok_or_else(|| StoreError::NotFound(format!("devshell {source_hash}")))
    }

    /// Claim the revision for capture. A second capture cannot start while one
    /// is already in flight; this makes rejection during a build meaningful
    /// because only the original capture can finish afterwards.
    pub fn set_repo_devshell_building(
        &self,
        repo: &str,
        source_hash: &str,
    ) -> Result<RepoDevshell> {
        let now = now();
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE repo_devshells
             SET status = 'building', error = NULL, updated_at = ?1
             WHERE repo = ?2 AND source_hash = ?3 AND status <> 'building'",
            params![now, repo, source_hash],
        )?;
        drop(conn);
        if changed == 0 {
            return match self.repo_devshell(repo, source_hash)? {
                Some(_) => Err(StoreError::Conflict(format!(
                    "devshell {source_hash} for {repo} is already being captured"
                ))),
                None => Err(StoreError::NotFound(format!(
                    "devshell {source_hash} for {repo}"
                ))),
            };
        }
        self.repo_devshell(repo, source_hash)?
            .ok_or_else(|| StoreError::NotFound(format!("devshell {source_hash}")))
    }

    /// Finish a successful capture only if the revision is still building. A
    /// human rejection or a concurrent decision wins; the caller receives the
    /// current row and must not treat it as approved.
    pub fn finish_repo_devshell_capture(
        &self,
        repo: &str,
        source_hash: &str,
        env_hash: &str,
        actor: &str,
    ) -> Result<RepoDevshell> {
        let now = now();
        let conn = self.lock()?;
        conn.execute(
            "UPDATE repo_devshells
             SET status = 'approved', env_hash = ?1, approved_by = ?2,
                 approved_at = ?3, rejected_by = NULL, rejected_at = NULL,
                 error = NULL, updated_at = ?3
             WHERE repo = ?4 AND source_hash = ?5 AND status = 'building'",
            params![env_hash, actor, now, repo, source_hash],
        )?;
        drop(conn);
        self.repo_devshell(repo, source_hash)?
            .ok_or_else(|| StoreError::NotFound(format!("devshell {source_hash}")))
    }

    /// Record a failed capture only if the revision is still building. A
    /// rejection that happened while the build was running is preserved.
    pub fn set_repo_devshell_error(
        &self,
        repo: &str,
        source_hash: &str,
        error: &str,
    ) -> Result<RepoDevshell> {
        let now = now();
        let conn = self.lock()?;
        conn.execute(
            "UPDATE repo_devshells
             SET status = 'failed', error = ?1, updated_at = ?2
             WHERE repo = ?3 AND source_hash = ?4 AND status = 'building'",
            params![error, now, repo, source_hash],
        )?;
        drop(conn);
        self.repo_devshell(repo, source_hash)?
            .ok_or_else(|| StoreError::NotFound(format!("devshell {source_hash}")))
    }

    pub fn repo_dep_approval(
        &self,
        repo: &str,
        source_hash: &str,
    ) -> Result<Option<RepoDepApproval>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT repo, source_hash, source_sha, diff_json, status,
                    requested_at, approved_by, approved_at, rejected_by, rejected_at, updated_at
             FROM repo_dep_approvals WHERE repo = ?1 AND source_hash = ?2",
            params![repo, source_hash],
            map_repo_dep_approval,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// List dependency-approval revisions of one repository, newest first.
    pub fn list_repo_dep_approvals(
        &self,
        repo: &str,
        limit: usize,
    ) -> Result<Vec<RepoDepApproval>> {
        let limit = limit.clamp(1, 100) as i64;
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT repo, source_hash, source_sha, diff_json, status,
                    requested_at, approved_by, approved_at, rejected_by, rejected_at, updated_at
             FROM repo_dep_approvals WHERE repo = ?1
             ORDER BY updated_at DESC, source_hash ASC LIMIT ?2",
        )?;
        let rows = statement.query_map(params![repo, limit], map_repo_dep_approval)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// List dependency-approval revisions still awaiting a human decision.
    /// Optionally scoped to a single repository; the oldest waiting revision
    /// comes first.
    pub fn list_pending_dep_approvals(
        &self,
        repo: Option<&str>,
        limit: usize,
    ) -> Result<Vec<RepoDepApproval>> {
        let limit = limit.clamp(1, 100) as i64;
        let conn = self.lock()?;
        let mut statement = if repo.is_some() {
            conn.prepare(
                "SELECT repo, source_hash, source_sha, diff_json, status,
                        requested_at, approved_by, approved_at, rejected_by, rejected_at, updated_at
                 FROM repo_dep_approvals
                 WHERE status = 'pending' AND repo = ?1
                 ORDER BY requested_at ASC LIMIT ?2",
            )?
        } else {
            conn.prepare(
                "SELECT repo, source_hash, source_sha, diff_json, status,
                        requested_at, approved_by, approved_at, rejected_by, rejected_at, updated_at
                 FROM repo_dep_approvals
                 WHERE status = 'pending'
                 ORDER BY requested_at ASC LIMIT ?1",
            )?
        };
        let rows = match repo {
            Some(repo) => statement.query_map(params![repo, limit], map_repo_dep_approval)?,
            None => statement.query_map(params![limit], map_repo_dep_approval)?,
        };
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Register a changeset's dependency delta as pending, snapshotting the
    /// diff so an approval request can show what changed. An existing row is
    /// never downgraded or overwritten; approval is tied to the exact diff
    /// content hash, so an unchanged delta reuses its revision.
    pub fn ensure_repo_dep_approval(
        &self,
        repo: &str,
        source_hash: &str,
        source_sha: &str,
        diff_json: &str,
    ) -> Result<RepoDepApproval> {
        let now = now();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO repo_dep_approvals
             (repo, source_hash, source_sha, diff_json, status, requested_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 'pending', ?5, ?5)
             ON CONFLICT(repo, source_hash) DO NOTHING",
            params![repo, source_hash, source_sha, diff_json, now],
        )?;
        drop(conn);
        self.repo_dep_approval(repo, source_hash)?
            .ok_or_else(|| StoreError::NotFound(format!("dep approval {source_hash}")))
    }

    /// Record a human decision on a dependency-approval revision.
    pub fn decide_repo_dep_approval(
        &self,
        repo: &str,
        source_hash: &str,
        approved: bool,
        actor: &str,
    ) -> Result<RepoDepApproval> {
        let now = now();
        let conn = self.lock()?;
        let changed = if approved {
            conn.execute(
                "UPDATE repo_dep_approvals
                 SET status = 'approved', approved_by = ?1, approved_at = ?2,
                     rejected_by = NULL, rejected_at = NULL, updated_at = ?2
                 WHERE repo = ?3 AND source_hash = ?4",
                params![actor, now, repo, source_hash],
            )?
        } else {
            conn.execute(
                "UPDATE repo_dep_approvals
                 SET status = 'rejected', approved_by = NULL, approved_at = NULL,
                     rejected_by = ?1, rejected_at = ?2, updated_at = ?2
                 WHERE repo = ?3 AND source_hash = ?4",
                params![actor, now, repo, source_hash],
            )?
        };
        if changed == 0 {
            return Err(StoreError::NotFound(format!(
                "dep approval {source_hash} for {repo}"
            )));
        }
        drop(conn);
        self.repo_dep_approval(repo, source_hash)?
            .ok_or_else(|| StoreError::NotFound(format!("dep approval {source_hash}")))
    }

    pub fn console_user_count(&self) -> Result<usize> {
        let conn = self.lock()?;
        let count: i64 =
            conn.query_row("SELECT COUNT(*) FROM console_users", [], |row| row.get(0))?;
        Ok(count.max(0) as usize)
    }

    pub fn console_user(&self, id: &str) -> Result<Option<ConsoleUser>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, name, color, is_admin, disabled, created_at, updated_at
             FROM console_users WHERE id = ?1",
            params![id],
            map_console_user,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn console_user_by_name(&self, name: &str) -> Result<Option<ConsoleUserSecret>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, name, color, is_admin, disabled, created_at, updated_at, password_hash
             FROM console_users WHERE name = ?1 COLLATE NOCASE",
            params![name],
            |row| {
                Ok(ConsoleUserSecret {
                    user: map_console_user(row)?,
                    password_hash: row.get(7)?,
                })
            },
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn list_console_users(&self) -> Result<Vec<ConsoleUser>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, name, color, is_admin, disabled, created_at, updated_at
             FROM console_users ORDER BY name COLLATE NOCASE ASC",
        )?;
        let rows = statement.query_map([], map_console_user)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn create_console_user(&self, input: NewConsoleUser<'_>) -> Result<ConsoleUser> {
        let id = format!("usr_{}", Uuid::new_v4().simple());
        let now = now();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO console_users
             (id, name, password_hash, color, is_admin, disabled, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?6)",
            params![
                id,
                input.name,
                input.password_hash,
                input.color,
                input.is_admin as i64,
                now
            ],
        )
        .map_err(map_console_user_write_error)?;
        drop(conn);
        self.console_user(&id)?
            .ok_or_else(|| StoreError::NotFound(format!("console user {id}")))
    }

    /// First-run setup is a single atomic insert. A second concurrent setup
    /// attempt loses and gets a conflict instead of creating a second admin.
    pub fn create_first_console_admin(&self, input: NewConsoleUser<'_>) -> Result<ConsoleUser> {
        let id = format!("usr_{}", Uuid::new_v4().simple());
        let now = now();
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "INSERT INTO console_users
                 (id, name, password_hash, color, is_admin, disabled, created_at, updated_at)
                 SELECT ?1, ?2, ?3, ?4, 1, 0, ?5, ?5
                 WHERE NOT EXISTS (SELECT 1 FROM console_users)",
                params![id, input.name, input.password_hash, input.color, now],
            )
            .map_err(map_console_user_write_error)?;
        drop(conn);
        if changed == 0 {
            return Err(StoreError::Conflict(
                "the console already has users; sign in instead".into(),
            ));
        }
        self.console_user(&id)?
            .ok_or_else(|| StoreError::NotFound(format!("console user {id}")))
    }

    pub fn update_console_user(&self, id: &str, input: ConsoleUserUpdate) -> Result<ConsoleUser> {
        let conn = self.lock()?;
        let tx = conn.unchecked_transaction()?;
        let current = tx
            .query_row(
                "SELECT name, color, is_admin, disabled FROM console_users WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)? != 0,
                        row.get::<_, i64>(3)? != 0,
                    ))
                },
            )
            .optional()?;
        let Some((old_name, old_color, old_admin, old_disabled)) = current else {
            return Err(StoreError::NotFound(format!("console user {id}")));
        };
        let name = input.name.unwrap_or(old_name);
        let color = input.color.unwrap_or(old_color);
        let is_admin = input.is_admin.unwrap_or(old_admin);
        let disabled = input.disabled.unwrap_or(old_disabled);
        let password_changed = input.password_hash.is_some();
        if old_admin && !old_disabled && (!is_admin || disabled) {
            let others: i64 = tx.query_row(
                "SELECT COUNT(*) FROM console_users
                 WHERE id <> ?1 AND is_admin = 1 AND disabled = 0",
                params![id],
                |row| row.get(0),
            )?;
            if others == 0 {
                return Err(StoreError::Conflict(
                    "cannot remove the last enabled administrator".into(),
                ));
            }
        }
        let now = now();
        tx.execute(
            "UPDATE console_users
             SET name = ?1, color = ?2, is_admin = ?3, disabled = ?4,
                 password_hash = COALESCE(?5, password_hash), updated_at = ?6
             WHERE id = ?7",
            params![
                name,
                color,
                is_admin as i64,
                disabled as i64,
                input.password_hash,
                now,
                id
            ],
        )
        .map_err(map_console_user_write_error)?;
        if password_changed || disabled {
            tx.execute(
                "DELETE FROM console_sessions WHERE user_id = ?1",
                params![id],
            )?;
        }
        tx.commit()?;
        drop(conn);
        self.console_user(id)?
            .ok_or_else(|| StoreError::NotFound(format!("console user {id}")))
    }

    pub fn delete_console_user(&self, id: &str) -> Result<()> {
        let conn = self.lock()?;
        let tx = conn.unchecked_transaction()?;
        let current = tx
            .query_row(
                "SELECT is_admin, disabled FROM console_users WHERE id = ?1",
                params![id],
                |row| Ok((row.get::<_, i64>(0)? != 0, row.get::<_, i64>(1)? != 0)),
            )
            .optional()?;
        let Some((is_admin, disabled)) = current else {
            return Err(StoreError::NotFound(format!("console user {id}")));
        };
        if is_admin && !disabled {
            let others: i64 = tx.query_row(
                "SELECT COUNT(*) FROM console_users
                 WHERE id <> ?1 AND is_admin = 1 AND disabled = 0",
                params![id],
                |row| row.get(0),
            )?;
            if others == 0 {
                return Err(StoreError::Conflict(
                    "cannot delete the last enabled administrator".into(),
                ));
            }
        }
        tx.execute("DELETE FROM console_users WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(())
    }

    pub fn console_user_repos(&self, user_id: &str) -> Result<Vec<String>> {
        let conn = self.lock()?;
        let mut statement = conn
            .prepare("SELECT repo FROM console_repo_grants WHERE user_id = ?1 ORDER BY repo ASC")?;
        let rows = statement.query_map(params![user_id], |row| row.get(0))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn set_console_user_repos(&self, user_id: &str, repos: &[String]) -> Result<()> {
        let conn = self.lock()?;
        let tx = conn.unchecked_transaction()?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM console_users WHERE id = ?1)",
            params![user_id],
            |row| row.get(0),
        )?;
        if !exists {
            return Err(StoreError::NotFound(format!("console user {user_id}")));
        }
        tx.execute(
            "DELETE FROM console_repo_grants WHERE user_id = ?1",
            params![user_id],
        )?;
        let now = now();
        for repo in repos {
            tx.execute(
                "INSERT OR IGNORE INTO console_repo_grants (user_id, repo, created_at)
                 VALUES (?1, ?2, ?3)",
                params![user_id, repo, now],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn create_console_session(
        &self,
        user_id: &str,
        token_hash: &str,
        expires_at: &str,
    ) -> Result<()> {
        // SD-06: normalize the caller-supplied expiry so lexicographic
        // expiry checks stay correct.
        let expires_at = normalize_timestamp(expires_at, "console session expires_at")?;
        let conn = self.lock()?;
        let now = now();
        conn.execute(
            "DELETE FROM console_sessions WHERE expires_at <= ?1",
            params![now],
        )?;
        conn.execute(
            "INSERT INTO console_sessions (token_hash, user_id, created_at, expires_at, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?3)",
            params![token_hash, user_id, now, expires_at],
        )?;
        Ok(())
    }

    /// WEB-004: session lookup with idle-window enforcement. A session is
    /// valid only while `last_seen` is newer than `idle_timeout_seconds`
    /// before now and `expires_at` is still in the future; every successful
    /// use refreshes `last_seen` (the refresh never touches `expires_at`, so
    /// the absolute TTL still bounds the session). Rejected (idle or expired)
    /// rows are deleted so stale sessions do not accumulate.
    pub fn console_session_user(
        &self,
        token_hash: &str,
        idle_timeout_seconds: i64,
    ) -> Result<Option<ConsoleUser>> {
        let conn = self.lock()?;
        let now = now();
        let idle_cutoff = shift_timestamp(&now, -idle_timeout_seconds)?;
        let user = conn
            .query_row(
                "SELECT u.id, u.name, u.color, u.is_admin, u.disabled, u.created_at, u.updated_at
                 FROM console_sessions s
                 JOIN console_users u ON u.id = s.user_id
                 WHERE s.token_hash = ?1 AND s.expires_at > ?2
                   AND s.last_seen > ?3 AND u.disabled = 0",
                params![token_hash, now, idle_cutoff],
                map_console_user,
            )
            .optional()?;
        if user.is_some() {
            conn.execute(
                "UPDATE console_sessions SET last_seen = ?1 WHERE token_hash = ?2",
                params![now, token_hash],
            )?;
        } else {
            conn.execute(
                "DELETE FROM console_sessions WHERE token_hash = ?1",
                params![token_hash],
            )?;
        }
        Ok(user)
    }

    pub fn delete_console_session(&self, token_hash: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM console_sessions WHERE token_hash = ?1",
            params![token_hash],
        )?;
        Ok(())
    }

    pub fn delete_console_user_sessions(&self, user_id: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM console_sessions WHERE user_id = ?1",
            params![user_id],
        )?;
        Ok(())
    }

    /// WEB-004: "log out everywhere" admin action — delete every console
    /// session for the user and return how many rows were invalidated. Unlike
    /// the implicit delete inside `update_console_user` (password change or
    /// disable), this leaves the user row, repo grants, and audit trail
    /// untouched; unknown users are a `NotFound`, not a silent no-op.
    pub fn invalidate_all_sessions(&self, user_id: &str) -> Result<u64> {
        let conn = self.lock()?;
        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM console_users WHERE id = ?1)",
            params![user_id],
            |row| row.get(0),
        )?;
        if !exists {
            return Err(StoreError::NotFound(format!("console user {user_id}")));
        }
        let deleted = conn.execute(
            "DELETE FROM console_sessions WHERE user_id = ?1",
            params![user_id],
        )?;
        Ok(deleted as u64)
    }

    pub fn record_console_audit(&self, input: NewConsoleAudit) -> Result<()> {
        let id = format!("aud_{}", Uuid::new_v4().simple());
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO console_audit
             (id, user_id, user_name, user_color, action, repo, target, detail, status, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                id,
                input.user_id,
                input.user_name,
                input.user_color,
                input.action,
                input.repo,
                input.target,
                input.detail,
                input.status,
                now()
            ],
        )?;
        conn.execute(
            "DELETE FROM console_audit
             WHERE id NOT IN (
                 SELECT id FROM console_audit
                 ORDER BY created_at DESC, id DESC LIMIT 10000
             )",
            [],
        )?;
        Ok(())
    }

    /// Record a console authentication event in the audit trail (WEB-003).
    ///
    /// Thin wrapper over [`Store::record_console_audit`] with the auth
    /// conventions: `user_id` is `None` when the attempted identity could
    /// not be resolved (failed login, lockout of an unregistered name), the
    /// row color defaults to [`CONSOLE_AUTH_EVENT_COLOR`], and auth events
    /// carry no repo scope. `detail` is for non-secret context (source
    /// address, lockout reason); never put tokens or passwords in it — it
    /// is stored plaintext and shown in the console audit list.
    pub fn record_console_auth_event(
        &self,
        event: ConsoleAuthEvent,
        user_id: Option<&str>,
        user_name: &str,
        detail: Option<&str>,
        status: i64,
    ) -> Result<()> {
        self.record_console_audit(NewConsoleAudit {
            user_id: user_id.map(str::to_owned),
            user_name: user_name.to_owned(),
            user_color: CONSOLE_AUTH_EVENT_COLOR.to_owned(),
            action: event.as_str().to_owned(),
            repo: None,
            target: None,
            detail: detail.map(str::to_owned),
            status,
        })
    }

    pub fn list_console_audit(&self, limit: usize) -> Result<Vec<ConsoleAudit>> {
        let limit = limit.clamp(1, 500) as i64;
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, user_id, user_name, user_color, action, repo, target, detail, status,
                    created_at
             FROM console_audit ORDER BY created_at DESC, id DESC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![limit], |row| {
            Ok(ConsoleAudit {
                id: row.get(0)?,
                user_id: row.get(1)?,
                user_name: row.get(2)?,
                user_color: row.get(3)?,
                action: row.get(4)?,
                repo: row.get(5)?,
                target: row.get(6)?,
                detail: row.get(7)?,
                status: row.get(8)?,
                created_at: row.get(9)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Every agent session left in `starting` or `running`. Used at daemon
    /// startup to reconcile work that was interrupted by a restart.
    pub fn list_active_agents(&self) -> Result<Vec<AgentSession>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT s.id, s.task_id, s.role, s.session_id, s.host, s.state, s.created_at, s.ended_at
             FROM agent_sessions s
             WHERE s.state IN ('starting','running')
               AND NOT EXISTS (
                   SELECT 1 FROM archived_tasks a WHERE a.task_id = s.task_id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM tasks t JOIN archived_runs a ON a.run_id = t.run_id
                   WHERE t.id = s.task_id
               )
             ORDER BY s.created_at ASC, s.id ASC",
        )?;
        let rows = statement.query_map([], map_agent)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn add_task_spend(&self, task_id: &str, usd: f64) -> Result<f64> {
        let conn = self.lock()?;
        ensure_task_mutable(&conn, task_id)?;
        let changed = conn.execute(
            "UPDATE tasks SET spent_usd = spent_usd + ?1, updated_at = ?2 WHERE id = ?3",
            params![usd, now(), task_id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound(format!("task {task_id}")));
        }
        conn.query_row(
            "SELECT spent_usd FROM tasks WHERE id = ?1",
            params![task_id],
            |row| row.get(0),
        )
        .map_err(StoreError::from)
    }

    pub fn add_run_spend(&self, run_id: &str, usd: f64) -> Result<f64> {
        let conn = self.lock()?;
        ensure_run_mutable(&conn, run_id)?;
        let changed = conn.execute(
            "UPDATE runs SET spent_usd = spent_usd + ?1, updated_at = ?2 WHERE id = ?3",
            params![usd, now(), run_id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound(format!("run {run_id}")));
        }
        conn.query_row(
            "SELECT spent_usd FROM runs WHERE id = ?1",
            params![run_id],
            |row| row.get(0),
        )
        .map_err(StoreError::from)
    }

    /// Reviewer spend for a run. Runs get a ledger row at creation; rows for
    /// older runs are backfilled on open.
    pub fn reviewer_spend(&self, run_id: &str) -> Result<ReviewerSpend> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT run_id, budget_usd, spent_usd, updated_at
             FROM run_reviewer_spend WHERE run_id = ?1",
            params![run_id],
            map_reviewer_spend,
        )
        .optional()
        .map_err(StoreError::from)?
        .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))
    }

    /// Set the run-level reviewer cap. `0` means uncapped, matching the run
    /// budget convention. Implementer task budgets are never modified.
    pub fn set_reviewer_budget(&self, run_id: &str, budget_usd: f64) -> Result<ReviewerSpend> {
        if !budget_usd.is_finite() || budget_usd < 0.0 {
            return Err(StoreError::Invalid(
                "reviewer budget must be a finite number greater than or equal to 0".into(),
            ));
        }
        let conn = self.lock()?;
        ensure_run_mutable(&conn, run_id)?;
        let changed = conn.execute(
            "UPDATE run_reviewer_spend SET budget_usd = ?1, updated_at = ?2 WHERE run_id = ?3",
            params![budget_usd, now(), run_id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound(format!("run {run_id}")));
        }
        drop(conn);
        self.reviewer_spend(run_id)
    }

    /// Add reviewer spend without touching `tasks.spent_usd` or `runs.spent_usd`.
    /// Returns the accumulated reviewer spend.
    pub fn add_reviewer_spend(&self, run_id: &str, usd: f64) -> Result<f64> {
        if !usd.is_finite() || usd < 0.0 {
            return Err(StoreError::Invalid(
                "reviewer spend must be a finite number greater than or equal to 0".into(),
            ));
        }
        let conn = self.lock()?;
        ensure_run_mutable(&conn, run_id)?;
        let changed = conn.execute(
            "UPDATE run_reviewer_spend
             SET spent_usd = spent_usd + ?1, updated_at = ?2
             WHERE run_id = ?3",
            params![usd, now(), run_id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound(format!("run {run_id}")));
        }
        conn.query_row(
            "SELECT spent_usd FROM run_reviewer_spend WHERE run_id = ?1",
            params![run_id],
            |row| row.get(0),
        )
        .map_err(StoreError::from)
    }

    /// `None` when the reviewer budget is uncapped (`0`).
    pub fn reviewer_budget_remaining(&self, run_id: &str) -> Result<Option<f64>> {
        let spend = self.reviewer_spend(run_id)?;
        if spend.budget_usd <= 0.0 {
            Ok(None)
        } else {
            Ok(Some((spend.budget_usd - spend.spent_usd).max(0.0)))
        }
    }

    /// True when a positive reviewer cap has been reached. A reviewer cap
    /// blocks reviews; it is never charged against the implementer budget.
    pub fn reviewer_budget_exhausted(&self, run_id: &str) -> Result<bool> {
        let spend = self.reviewer_spend(run_id)?;
        Ok(spend.budget_usd > 0.0 && spend.spent_usd >= spend.budget_usd)
    }

    pub fn find_agent_session(&self, session_id: &str) -> Result<Option<AgentSession>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, task_id, role, session_id, host, state, created_at, ended_at
             FROM agent_sessions WHERE session_id = ?1",
            params![session_id],
            map_agent,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Enforce a retention cap on one append-heavy table after an insert
    /// (red-team F3). Keeps the newest rows chronologically; older rows are
    /// deleted so message, evidence, and transcript tables stay bounded.
    /// `order_col` is the table's monotonic timestamp column (`created_at`,
    /// or `issued_at` for broker-lease telemetry, which has no
    /// `created_at`); `rowid` breaks timestamp ties so ordering never
    /// depends on insertion luck. Both interpolations are static literals
    /// at every call site — never caller data (SQLi-safe).
    fn prune_retention(
        &self,
        conn: &Connection,
        table: &str,
        order_col: &str,
        cap: i64,
    ) -> Result<()> {
        conn.execute(
            &format!(
                "DELETE FROM {table} WHERE rowid NOT IN (
                     SELECT rowid FROM {table} ORDER BY {order_col} DESC, rowid DESC LIMIT ?1
                 )"
            ),
            params![cap],
        )?;
        Ok(())
    }

    /// Repo-scoped variant of [`Store::prune_retention`] (v1 D-10): keep the
    /// newest `cap` rows *per repo*, so one busy repository cannot evict
    /// another repository's history. Only for append-heavy tables that carry
    /// a `repo` column; the rest keep the global newest-N cap (they are
    /// scoped by run/task/host instead).
    fn prune_retention_scoped(
        &self,
        conn: &Connection,
        table: &str,
        cap: i64,
        repo: &str,
    ) -> Result<()> {
        conn.execute(
            &format!(
                "DELETE FROM {table}
                 WHERE repo = ?1
                   AND rowid NOT IN (
                       SELECT rowid FROM {table}
                       WHERE repo = ?1
                       ORDER BY created_at DESC, rowid DESC
                       LIMIT ?2
                   )"
            ),
            params![repo, cap],
        )?;
        Ok(())
    }

    pub fn create_agent_message(&self, input: NewAgentMessage) -> Result<AgentMessage> {
        // SD-04: cap kind and body at the store write boundary (last line of
        // defense for every caller: daemon API, MCP, tests).
        validate_kind(&input.kind, "agent message kind")?;
        check_byte_cap(&input.body, MAX_MESSAGE_BODY_BYTES, "agent message body")?;
        let from = self
            .get_task(&input.from_task_id)?
            .ok_or_else(|| StoreError::NotFound(format!("task {}", input.from_task_id)))?;
        let to = self
            .get_task(&input.to_task_id)?
            .ok_or_else(|| StoreError::NotFound(format!("task {}", input.to_task_id)))?;
        if from.run_id != input.run_id || to.run_id != input.run_id {
            return Err(StoreError::Conflict(
                "agent messages must stay inside one run".into(),
            ));
        }
        let id = format!("msg_{}", Uuid::new_v4().simple());
        let now = now();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO agent_messages
             (id, run_id, from_task_id, from_session_id, to_task_id, kind, body, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                id,
                input.run_id,
                input.from_task_id,
                input.from_session_id,
                input.to_task_id,
                input.kind,
                input.body,
                now,
            ],
        )?;
        self.prune_retention(
            &conn,
            "agent_messages",
            "created_at",
            AGENT_MESSAGE_RETENTION,
        )?;
        drop(conn);
        self.get_agent_message(&id)?
            .ok_or_else(|| StoreError::NotFound(format!("message {id}")))
    }

    pub fn get_agent_message(&self, id: &str) -> Result<Option<AgentMessage>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, run_id, from_task_id, from_session_id, to_task_id, kind, body,
                    created_at, read_at, from_operator
             FROM agent_messages WHERE id = ?1",
            params![id],
            map_message,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn list_agent_messages(
        &self,
        task_id: &str,
        unread_only: bool,
        limit: usize,
    ) -> Result<Vec<AgentMessage>> {
        let limit = limit.clamp(1, 100) as i64;
        let conn = self.lock()?;
        let sql = if unread_only {
            "SELECT id, run_id, from_task_id, from_session_id, to_task_id, kind, body,
                    created_at, read_at, from_operator
             FROM agent_messages
             WHERE to_task_id = ?1 AND read_at IS NULL
             ORDER BY created_at ASC, id ASC LIMIT ?2"
        } else {
            "SELECT id, run_id, from_task_id, from_session_id, to_task_id, kind, body,
                    created_at, read_at, from_operator
             FROM agent_messages
             WHERE to_task_id = ?1
             ORDER BY created_at ASC, id ASC LIMIT ?2"
        };
        let mut statement = conn.prepare(sql)?;
        let rows = statement.query_map(params![task_id, limit], map_message)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// List recent messages across all runs, newest first.
    pub fn list_recent_agent_messages(&self, limit: usize) -> Result<Vec<AgentMessage>> {
        let limit = limit.clamp(1, 500) as i64;
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, run_id, from_task_id, from_session_id, to_task_id, kind, body,
                    created_at, read_at, from_operator
             FROM agent_messages
             ORDER BY created_at DESC, id DESC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![limit], map_message)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn create_operator_message(&self, input: NewOperatorMessage) -> Result<OperatorMessage> {
        // SD-04: cap kind, body, and the structured `data` payload at the
        // store write boundary — the MCP `operator_message` tool passes
        // arbitrary JSON through, so an unbounded body/data would otherwise
        // bloat the store and the operator context read-back path.
        validate_kind(&input.kind, "operator message kind")?;
        check_byte_cap(&input.body, MAX_MESSAGE_BODY_BYTES, "operator message body")?;
        let id = format!("op_{}", Uuid::new_v4().simple());
        let data = input.data.as_ref().map(serde_json::to_string).transpose()?;
        if let Some(data) = data.as_deref() {
            check_byte_cap(data, MAX_MESSAGE_DATA_BYTES, "operator message data")?;
        }
        let now = now();
        {
            let conn = self.lock()?;
            conn.execute(
                "INSERT INTO operator_messages
                 (id, repo, run_id, task_id, session_id, kind, body, data, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    id,
                    input.repo,
                    input.run_id,
                    input.task_id,
                    input.session_id,
                    input.kind,
                    input.body,
                    data,
                    now,
                ],
            )?;
            // v1 D-10: per-repo retention cap (newest `OPERATOR_MESSAGE_RETENTION`
            // per repo) so one busy repo cannot evict another's history.
            self.prune_retention_scoped(
                &conn,
                "operator_messages",
                OPERATOR_MESSAGE_RETENTION,
                &input.repo,
            )?;
        }
        self.get_operator_message(&id)?
            .ok_or_else(|| StoreError::NotFound(format!("operator message {id}")))
    }

    pub fn get_operator_message(&self, id: &str) -> Result<Option<OperatorMessage>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, repo, run_id, task_id, session_id, kind, body, data,
                    created_at, read_at, reply
             FROM operator_messages WHERE id = ?1",
            params![id],
            map_operator_message,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn list_operator_messages(
        &self,
        repo: &str,
        unread_only: bool,
        limit: usize,
    ) -> Result<Vec<OperatorMessage>> {
        let limit = limit.clamp(1, 200) as i64;
        let conn = self.lock()?;
        let sql = if unread_only {
            "SELECT id, repo, run_id, task_id, session_id, kind, body, data,
                    created_at, read_at, reply
             FROM operator_messages
             WHERE repo = ?1 AND read_at IS NULL
             ORDER BY created_at ASC, id ASC LIMIT ?2"
        } else {
            "SELECT id, repo, run_id, task_id, session_id, kind, body, data,
                    created_at, read_at, reply
             FROM operator_messages
             WHERE repo = ?1
             ORDER BY created_at DESC, id DESC LIMIT ?2"
        };
        let mut statement = conn.prepare(sql)?;
        let rows = statement.query_map(params![repo, limit], map_operator_message)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn list_unread_operator_messages(&self, limit: usize) -> Result<Vec<OperatorMessage>> {
        let limit = limit.clamp(1, 100) as i64;
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, repo, run_id, task_id, session_id, kind, body, data,
                    created_at, read_at, reply
             FROM operator_messages
             WHERE read_at IS NULL
             ORDER BY created_at ASC, id ASC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![limit], map_operator_message)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn has_operator_message_of_kind(&self, task_id: &str, kind: &str) -> Result<bool> {
        let conn = self.lock()?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM operator_messages WHERE task_id = ?1 AND kind = ?2",
            params![task_id, kind],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn mark_operator_message_read(&self, id: &str, repo: &str) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE operator_messages SET read_at = ?1
             WHERE id = ?2 AND repo = ?3 AND read_at IS NULL",
            params![now(), id, repo],
        )?;
        Ok(changed > 0)
    }

    pub fn mark_operator_message_unread(&self, id: &str, repo: &str) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE operator_messages SET read_at = NULL WHERE id = ?1 AND repo = ?2",
            params![id, repo],
        )?;
        Ok(changed > 0)
    }

    pub fn set_operator_message_reply(&self, id: &str, reply: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE operator_messages SET reply = ?1 WHERE id = ?2",
            params![reply, id],
        )?;
        Ok(())
    }

    pub fn recent_operator_message_count(&self, task_id: &str, since: &str) -> Result<i64> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT COUNT(*) FROM operator_messages WHERE task_id = ?1 AND created_at >= ?2",
            params![task_id, since],
            |row| row.get(0),
        )
        .map_err(StoreError::from)
    }

    pub fn create_user_message(&self, input: NewUserMessage) -> Result<UserMessage> {
        // SD-04: cap title and body at the store write boundary.
        check_byte_cap(&input.title, MAX_SHORT_FIELD_BYTES, "user message title")?;
        check_byte_cap(&input.body, MAX_MESSAGE_BODY_BYTES, "user message body")?;
        // Questions are optional; an empty list stores as NULL so a plain
        // notification round-trips without a questions payload. The serialized
        // JSON is capped like the operator-message `data` field.
        let questions = if input.questions.is_empty() {
            None
        } else {
            let serialized = serde_json::to_string(&input.questions)?;
            check_byte_cap(
                &serialized,
                MAX_MESSAGE_DATA_BYTES,
                "user message questions",
            )?;
            Some(serialized)
        };
        let id = format!("umsg_{}", Uuid::new_v4().simple());
        let now = now();
        {
            let conn = self.lock()?;
            conn.execute(
                "INSERT INTO user_messages
                 (id, repo, run_id, task_id, title, body, questions, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    id,
                    input.repo,
                    input.run_id,
                    input.task_id,
                    input.title,
                    input.body,
                    questions,
                    now,
                ],
            )?;
            // v1 D-10: per-repo retention cap (newest `USER_MESSAGE_RETENTION`
            // per repo) so one busy repo cannot evict another's history.
            self.prune_retention_scoped(
                &conn,
                "user_messages",
                USER_MESSAGE_RETENTION,
                &input.repo,
            )?;
        }
        self.get_user_message(&id)?
            .ok_or_else(|| StoreError::NotFound(format!("user message {id}")))
    }

    pub fn get_user_message(&self, id: &str) -> Result<Option<UserMessage>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, repo, run_id, task_id, title, body,
                    created_at, read_at, notified_at, questions, answers
             FROM user_messages WHERE id = ?1",
            params![id],
            map_user_message,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn list_user_messages(
        &self,
        repo: Option<&str>,
        unread_only: bool,
        limit: usize,
    ) -> Result<Vec<UserMessage>> {
        let limit = limit.clamp(1, 200) as i64;
        let conn = self.lock()?;
        let columns = "SELECT id, repo, run_id, task_id, title, body,
                       created_at, read_at, notified_at, questions, answers
                FROM user_messages";
        let mut statement = match (repo, unread_only) {
            (Some(_), true) => conn.prepare(&format!(
                "{columns} WHERE repo = ?1 AND read_at IS NULL
                 ORDER BY created_at DESC, id DESC LIMIT ?2"
            ))?,
            (Some(_), false) => conn.prepare(&format!(
                "{columns} WHERE repo = ?1
                 ORDER BY created_at DESC, id DESC LIMIT ?2"
            ))?,
            (None, true) => conn.prepare(&format!(
                "{columns} WHERE read_at IS NULL
                 ORDER BY created_at DESC, id DESC LIMIT ?1"
            ))?,
            (None, false) => conn.prepare(&format!(
                "{columns} ORDER BY created_at DESC, id DESC LIMIT ?1"
            ))?,
        };
        let rows = match repo {
            Some(repo) => statement.query_map(params![repo, limit], map_user_message)?,
            None => statement.query_map(params![limit], map_user_message)?,
        };
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn list_unnotified_user_messages(&self, limit: usize) -> Result<Vec<UserMessage>> {
        let limit = limit.clamp(1, 100) as i64;
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, repo, run_id, task_id, title, body,
                    created_at, read_at, notified_at, questions, answers
             FROM user_messages
             WHERE notified_at IS NULL
             ORDER BY created_at ASC, id ASC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![limit], map_user_message)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn mark_user_message_read(&self, id: &str) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE user_messages SET read_at = ?1 WHERE id = ?2 AND read_at IS NULL",
            params![now(), id],
        )?;
        Ok(changed > 0)
    }

    pub fn mark_user_message_notified(&self, id: &str) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE user_messages SET notified_at = ?1 WHERE id = ?2 AND notified_at IS NULL",
            params![now(), id],
        )?;
        Ok(changed > 0)
    }

    /// Record the user's answers to an inbox message's questions and mark the
    /// message read (answering implies the user has seen it). `answers` is a
    /// JSON object mapping question id -> the user's answer (a preset option
    /// or custom text). Returns the updated message, or `None` when the id
    /// does not exist. The serialized answers are capped like the rest of the
    /// message payload.
    pub fn answer_user_message(
        &self,
        id: &str,
        answers: serde_json::Value,
    ) -> Result<Option<UserMessage>> {
        let answers_json = serde_json::to_string(&answers)?;
        check_byte_cap(
            &answers_json,
            MAX_MESSAGE_DATA_BYTES,
            "user message answers",
        )?;
        {
            let conn = self.lock()?;
            let changed = conn.execute(
                "UPDATE user_messages
                 SET answers = ?1, read_at = COALESCE(read_at, ?2)
                 WHERE id = ?3",
                params![answers_json, now(), id],
            )?;
            if changed == 0 {
                return Ok(None);
            }
        }
        // Read back outside the write lock: `get_user_message` takes the same
        // non-reentrant mutex, so holding the guard across the call would
        // deadlock.
        self.get_user_message(id)
    }

    pub fn recent_user_message_count(&self, repo: &str, since: &str) -> Result<i64> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT COUNT(*) FROM user_messages WHERE repo = ?1 AND created_at >= ?2",
            params![repo, since],
            |row| row.get(0),
        )
        .map_err(StoreError::from)
    }

    pub fn create_operator_agent_message(
        &self,
        to_task_id: &str,
        repo: &str,
        kind: &str,
        body: &str,
    ) -> Result<AgentMessage> {
        let task = self
            .get_task(to_task_id)?
            .ok_or_else(|| StoreError::NotFound(format!("task {to_task_id}")))?;
        let run = self
            .get_run(&task.run_id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {}", task.run_id)))?;
        if run.repo != repo {
            return Err(StoreError::Conflict(
                "operator message target belongs to another repository".into(),
            ));
        }
        let id = format!("msg_{}", Uuid::new_v4().simple());
        let now = now();
        {
            let conn = self.lock()?;
            conn.execute(
                "INSERT INTO agent_messages
                 (id, run_id, from_task_id, from_session_id, to_task_id, kind, body, created_at, from_operator)
                 VALUES (?1, ?2, ?3, 'operator', ?4, ?5, ?6, ?7, 1)",
                params![id, task.run_id, to_task_id, to_task_id, kind, body, now],
            )?;
            self.prune_retention(
                &conn,
                "agent_messages",
                "created_at",
                AGENT_MESSAGE_RETENTION,
            )?;
        }
        self.get_agent_message(&id)?
            .ok_or_else(|| StoreError::NotFound(format!("message {id}")))
    }

    /// Mark a message read only when the task is the intended recipient.
    pub fn mark_agent_message_read(&self, id: &str, task_id: &str) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE agent_messages SET read_at = ?1
             WHERE id = ?2 AND to_task_id = ?3 AND read_at IS NULL",
            params![now(), id, task_id],
        )?;
        Ok(changed > 0)
    }

    pub fn create_merge_conflict(
        &self,
        run_id: &str,
        task_id: &str,
        run_head: &str,
        task_head: &str,
        files: &[String],
    ) -> Result<MergeConflict> {
        let id = format!("mcf_{}", Uuid::new_v4().simple());
        let now = now();
        let files = serde_json::to_string(files)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO merge_conflicts
             (id, run_id, task_id, resolution_task_id, run_head, task_head, files, status, created_at, updated_at)
             VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?6, 'resolving', ?7, ?7)",
            params![id, run_id, task_id, run_head, task_head, files, now],
        )?;
        drop(conn);
        self.get_merge_conflict(&id)?
            .ok_or_else(|| StoreError::NotFound(format!("merge conflict {id}")))
    }

    pub fn get_merge_conflict(&self, id: &str) -> Result<Option<MergeConflict>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, run_id, task_id, resolution_task_id, run_head, task_head,
                    files, status, created_at, updated_at
             FROM merge_conflicts WHERE id = ?1",
            params![id],
            map_merge_conflict,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn active_merge_conflict_for_task(&self, task_id: &str) -> Result<Option<MergeConflict>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, run_id, task_id, resolution_task_id, run_head, task_head,
                    files, status, created_at, updated_at
             FROM merge_conflicts
             WHERE task_id = ?1 AND status IN ('resolving', 'manual')
             ORDER BY created_at DESC LIMIT 1",
            params![task_id],
            map_merge_conflict,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn merge_conflict_for_resolution(
        &self,
        resolution_task_id: &str,
    ) -> Result<Option<MergeConflict>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, run_id, task_id, resolution_task_id, run_head, task_head,
                    files, status, created_at, updated_at
             FROM merge_conflicts
             WHERE resolution_task_id = ?1 AND status IN ('resolving', 'manual')
             ORDER BY created_at DESC LIMIT 1",
            params![resolution_task_id],
            map_merge_conflict,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn list_resolving_merge_conflicts(&self) -> Result<Vec<MergeConflict>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, run_id, task_id, resolution_task_id, run_head, task_head,
                    files, status, created_at, updated_at
             FROM merge_conflicts WHERE status IN ('resolving', 'manual')
             ORDER BY created_at ASC",
        )?;
        let rows = statement.query_map([], map_merge_conflict)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn set_merge_conflict_resolution(&self, id: &str, resolution_task_id: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE merge_conflicts SET resolution_task_id = ?1, updated_at = ?2 WHERE id = ?3",
            params![resolution_task_id, now(), id],
        )?;
        Ok(())
    }

    pub fn set_merge_conflict_status(&self, id: &str, status: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE merge_conflicts SET status = ?1, updated_at = ?2 WHERE id = ?3",
            params![status, now(), id],
        )?;
        Ok(())
    }

    /// Re-point a conflict at a freshly respawned resolver task and put it
    /// back into `resolving`. Used by the reconcile pass when the previous
    /// resolver was cancelled or vanished.
    pub fn reassign_merge_conflict_resolution(
        &self,
        id: &str,
        resolution_task_id: &str,
        run_head: &str,
        task_head: &str,
        files: &[String],
    ) -> Result<()> {
        let conn = self.lock()?;
        let files = serde_json::to_string(files)?;
        conn.execute(
            "UPDATE merge_conflicts
             SET resolution_task_id = ?1, run_head = ?2, task_head = ?3, files = ?4,
                 status = 'resolving', updated_at = ?5
             WHERE id = ?6",
            params![resolution_task_id, run_head, task_head, files, now(), id],
        )?;
        Ok(())
    }

    pub fn create_broker_lease(
        &self,
        host: &str,
        run_id: Option<&str>,
        task_id: Option<&str>,
        expires_at: &str,
    ) -> Result<BrokerLease> {
        // SD-06: normalize the caller-supplied expiry so lexicographic
        // expiry checks (`expires_at <= now`) stay correct.
        let expires_at = normalize_timestamp(expires_at, "broker lease expires_at")?;
        let id = format!("lease_{}", Uuid::new_v4().simple());
        let issued_at = now();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO broker_leases
             (id, host, run_id, task_id, issued_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, host, run_id, task_id, issued_at, expires_at],
        )?;
        // SD-02: drop revoked-and-expired leases, then cap total rows.
        let now = now();
        conn.execute(
            "DELETE FROM broker_leases
             WHERE revoked_at IS NOT NULL AND expires_at <= ?1",
            params![now],
        )?;
        self.prune_retention(&conn, "broker_leases", "issued_at", BROKER_LEASE_RETENTION)?;
        drop(conn);
        self.get_broker_lease(&id)?
            .ok_or_else(|| StoreError::NotFound(format!("broker lease {id}")))
    }

    pub fn get_broker_lease(&self, id: &str) -> Result<Option<BrokerLease>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, host, run_id, task_id, issued_at, expires_at, revoked_at
             FROM broker_leases WHERE id = ?1",
            params![id],
            map_broker_lease,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn revoke_broker_lease(&self, id: &str, host: &str) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE broker_leases SET revoked_at = ?1
             WHERE id = ?2 AND host = ?3 AND revoked_at IS NULL",
            params![now(), id, host],
        )?;
        Ok(changed > 0)
    }

    pub fn list_broker_leases(&self, limit: usize) -> Result<Vec<BrokerLease>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, host, run_id, task_id, issued_at, expires_at, revoked_at
             FROM broker_leases ORDER BY issued_at DESC, id DESC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![limit.clamp(1, 500) as i64], map_broker_lease)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn create_broker_request(
        &self,
        host: &str,
        provider: &str,
        model: Option<&str>,
        status: i64,
        latency_ms: i64,
    ) -> Result<BrokerRequest> {
        let id = format!("req_{}", Uuid::new_v4().simple());
        let created_at = now();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO broker_requests
             (id, host, provider, model, status, latency_ms, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![id, host, provider, model, status, latency_ms, created_at],
        )?;
        // SD-02: newest-N retention cap (like console_audit) so a busy broker
        // or a caller in a hot loop cannot grow the DB without bound.
        self.prune_retention(
            &conn,
            "broker_requests",
            "created_at",
            BROKER_REQUEST_RETENTION,
        )?;
        drop(conn);
        self.get_broker_request(&id)?
            .ok_or_else(|| StoreError::NotFound(format!("broker request {id}")))
    }

    pub fn get_broker_request(&self, id: &str) -> Result<Option<BrokerRequest>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, host, provider, model, status, latency_ms, created_at
             FROM broker_requests WHERE id = ?1",
            params![id],
            map_broker_request,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn list_broker_requests(&self, limit: usize) -> Result<Vec<BrokerRequest>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, host, provider, model, status, latency_ms, created_at
             FROM broker_requests ORDER BY created_at DESC, id DESC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![limit.clamp(1, 500) as i64], map_broker_request)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Persist one serialized `kongchi::telemetry::TelemetryEvent`.
    ///
    /// The event value is the exact wire JSON (`at`, optional `run_id`/
    /// `task_id`, `kind` tag, kind fields). Events are append-only and pruned
    /// to the newest [`USAGE_EVENT_RETENTION`] live rows on every insert;
    /// explicitly archived rows and rows of archived runs are exempt.
    pub fn record_usage_event(&self, input: NewUsageEvent) -> Result<UsageEvent> {
        let NewUsageEvent { mut event } = input;
        let now = now();
        let (at, run_id, task_id) = {
            let object = event
                .as_object_mut()
                .ok_or_else(|| StoreError::Invalid("usage event must be a JSON object".into()))?;
            if object.get("at").is_none_or(|value| value.is_null()) {
                object.insert("at".into(), serde_json::Value::String(now.clone()));
            }
            let at = object
                .get("at")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    StoreError::Invalid("usage event at must be a non-empty string".into())
                })?
                .to_owned();
            // Red-team F2: require a real RFC3339 timestamp so malformed or
            // adversarial `at` values cannot corrupt time-ordered telemetry.
            if chrono::DateTime::parse_from_rfc3339(&at).is_err() {
                return Err(StoreError::Invalid(
                    "usage event at must be an RFC3339 timestamp".into(),
                ));
            }
            let run_id = optional_event_string(object, "run_id")?;
            let task_id = optional_event_string(object, "task_id")?;
            (at, run_id, task_id)
        };
        let kind = telemetry_kind(&event)
            .ok_or_else(|| StoreError::Invalid("usage event kind is missing".into()))?
            .to_owned();
        if !TELEMETRY_EVENT_KINDS.contains(&kind.as_str()) {
            return Err(StoreError::Invalid(format!(
                "usage event kind {kind:?} is not a known telemetry kind"
            )));
        }
        let event_json = serde_json::to_string(&event)?;
        if event_json.len() > MAX_TELEMETRY_EVENT_BYTES {
            return Err(StoreError::Invalid(format!(
                "usage event must be {MAX_TELEMETRY_EVENT_BYTES} bytes or smaller"
            )));
        }
        let mut run_id = run_id;
        if let Some(task_id) = task_id.as_deref() {
            let task = self
                .get_task(task_id)?
                .ok_or_else(|| StoreError::NotFound(format!("task {task_id}")))?;
            match run_id.as_deref() {
                Some(run_id) if run_id != task.run_id => {
                    return Err(StoreError::Conflict(
                        "usage event task does not belong to the requested run".into(),
                    ));
                }
                Some(_) => {}
                None => run_id = Some(task.run_id),
            }
        }
        if let Some(run_id) = run_id.as_deref() {
            if self.get_run(run_id)?.is_none() {
                return Err(StoreError::NotFound(format!("run {run_id}")));
            }
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO usage_events (at, run_id, task_id, kind, event_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![at, run_id, task_id, kind, event_json, now],
        )?;
        let id = tx.last_insert_rowid();
        // Keep the newest N active rows by count, not by an id offset; ids are
        // not guaranteed to be contiguous, so an offset can over-prune.
        // Archived rows and rows belonging to archived runs are intentionally
        // exempt so archiving preserves history beyond the live retention cap.
        tx.execute(
            "DELETE FROM usage_events
             WHERE archived_at IS NULL
               AND NOT EXISTS (
                   SELECT 1 FROM archived_runs a
                   WHERE a.run_id = usage_events.run_id
               )
               AND id NOT IN (
                   SELECT id FROM usage_events
                   WHERE archived_at IS NULL
                     AND NOT EXISTS (
                         SELECT 1 FROM archived_runs a
                         WHERE a.run_id = usage_events.run_id
                     )
                   ORDER BY id DESC LIMIT ?1
               )",
            params![USAGE_EVENT_RETENTION],
        )?;
        tx.commit()?;
        drop(conn);
        self.get_usage_event(id)?
            .ok_or_else(|| StoreError::NotFound(format!("usage event {id}")))
    }

    /// Direct lookup by id includes archived rows so archive history stays
    /// readable.
    pub fn get_usage_event(&self, id: i64) -> Result<Option<UsageEvent>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, at, run_id, task_id, kind, event_json, created_at,
                    archived_at, archived_by
             FROM usage_events WHERE id = ?1",
            params![id],
            map_usage_event,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Newest events excluding archived events and events from archived runs.
    /// Use [`Store::list_usage_events_including_archived`] for the archive view.
    pub fn list_usage_events(&self, run_id: Option<&str>, limit: usize) -> Result<Vec<UsageEvent>> {
        self.list_usage_events_with_archived(run_id, limit, false)
    }

    pub fn list_usage_events_including_archived(
        &self,
        run_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<UsageEvent>> {
        self.list_usage_events_with_archived(run_id, limit, true)
    }

    fn list_usage_events_with_archived(
        &self,
        run_id: Option<&str>,
        limit: usize,
        include_archived: bool,
    ) -> Result<Vec<UsageEvent>> {
        let limit = limit.clamp(1, 1000) as i64;
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, at, run_id, task_id, kind, event_json, created_at,
                    archived_at, archived_by
             FROM usage_events
             WHERE (?1 IS NULL OR run_id = ?1)
               AND (?3 = 1 OR (
                   archived_at IS NULL
                   AND NOT EXISTS (
                       SELECT 1 FROM archived_runs a WHERE a.run_id = usage_events.run_id
                   )
               ))
             ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = statement.query_map(
            params![run_id, limit, include_archived as i64],
            map_usage_event,
        )?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Rows hidden by archiving, using the same predicate as
    /// [`Store::archived_usage_event_count`]: explicitly archived events plus
    /// live events whose run is archived. Ordered newest first.
    pub fn list_archived_usage_events(&self, limit: usize) -> Result<Vec<UsageEvent>> {
        let limit = limit.clamp(1, 1000) as i64;
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, at, run_id, task_id, kind, event_json, created_at,
                    archived_at, archived_by
             FROM usage_events e
             WHERE e.archived_at IS NOT NULL
                OR EXISTS (SELECT 1 FROM archived_runs a WHERE a.run_id = e.run_id)
             ORDER BY e.id DESC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![limit], map_usage_event)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Archived usage rows for one repository, filtered in SQL before the
    /// limit so a repo-scoped view cannot be silently truncated by another
    /// repo's events.
    pub fn list_archived_usage_events_for_repo(
        &self,
        repo: &str,
        limit: usize,
    ) -> Result<Vec<UsageEvent>> {
        let limit = limit.clamp(1, 1000) as i64;
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT e.id, e.at, e.run_id, e.task_id, e.kind, e.event_json, e.created_at,
                    e.archived_at, e.archived_by
             FROM usage_events e
             JOIN runs r ON r.id = e.run_id
             WHERE r.repo = ?1
               AND (e.archived_at IS NOT NULL
                    OR EXISTS (SELECT 1 FROM archived_runs a WHERE a.run_id = e.run_id))
             ORDER BY e.id DESC LIMIT ?2",
        )?;
        let rows = statement.query_map(params![repo, limit], map_usage_event)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Archive one retained usage event. Idempotent; returns the original
    /// archive metadata on repeat calls.
    pub fn archive_usage_event(&self, id: i64, actor: &str) -> Result<UsageEvent> {
        let actor = if actor.trim().is_empty() {
            "operator"
        } else {
            actor.trim()
        };
        let now = now();
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE usage_events
             SET archived_at = COALESCE(archived_at, ?1),
                 archived_by = COALESCE(archived_by, ?2)
             WHERE id = ?3",
            params![now, actor, id],
        )?;
        drop(conn);
        if changed == 0 {
            return Err(StoreError::NotFound(format!("usage event {id}")));
        }
        self.get_usage_event(id)?
            .ok_or_else(|| StoreError::NotFound(format!("usage event {id}")))
    }

    pub fn unarchive_usage_event(&self, id: i64) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE usage_events
             SET archived_at = NULL, archived_by = NULL
             WHERE id = ?1 AND archived_at IS NOT NULL",
            params![id],
        )?;
        Ok(changed > 0)
    }

    /// Newest live events. The cap applies to rows that are neither explicitly
    /// archived nor part of an archived run.
    pub fn retained_usage_event_count(&self) -> Result<i64> {
        self.active_usage_event_count()
    }

    /// Every stored usage row, including explicitly archived events and events
    /// of archived runs.
    pub fn total_usage_event_count(&self) -> Result<i64> {
        let conn = self.lock()?;
        conn.query_row("SELECT COUNT(*) FROM usage_events", [], |row| row.get(0))
            .map_err(StoreError::from)
    }

    pub fn active_usage_event_count(&self) -> Result<i64> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT COUNT(*) FROM usage_events e
             WHERE e.archived_at IS NULL
               AND NOT EXISTS (
                   SELECT 1 FROM archived_runs a WHERE a.run_id = e.run_id
               )",
            [],
            |row| row.get(0),
        )
        .map_err(StoreError::from)
    }

    /// Rows hidden by archiving, either explicitly or because their run is
    /// archived. Excludes live rows of active runs.
    pub fn archived_usage_event_count(&self) -> Result<i64> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT COUNT(*) FROM usage_events e
             WHERE e.archived_at IS NOT NULL
                OR EXISTS (SELECT 1 FROM archived_runs a WHERE a.run_id = e.run_id)",
            [],
            |row| row.get(0),
        )
        .map_err(StoreError::from)
    }

    pub fn archive_counts(&self) -> Result<ArchiveCounts> {
        let conn = self.lock()?;
        let runs = conn.query_row("SELECT COUNT(*) FROM archived_runs", [], |row| row.get(0))?;
        let tasks = conn.query_row(
            "SELECT COUNT(*) FROM tasks t
             WHERE EXISTS (SELECT 1 FROM archived_tasks a WHERE a.task_id = t.id)
                OR EXISTS (SELECT 1 FROM archived_runs a WHERE a.run_id = t.run_id)",
            [],
            |row| row.get(0),
        )?;
        let usage_events = conn.query_row(
            "SELECT COUNT(*) FROM usage_events e
             WHERE e.archived_at IS NOT NULL
                OR EXISTS (SELECT 1 FROM archived_runs a WHERE a.run_id = e.run_id)",
            [],
            |row| row.get(0),
        )?;
        Ok(ArchiveCounts {
            runs,
            tasks,
            usage_events,
        })
    }

    /// Default totals exclude archived events and archived runs.
    pub fn usage_totals(&self, since: Option<&str>, repo: Option<&str>) -> Result<UsageTotals> {
        self.usage_totals_with_archived(since, repo, false)
    }

    pub fn usage_totals_including_archived(
        &self,
        since: Option<&str>,
        repo: Option<&str>,
    ) -> Result<UsageTotals> {
        self.usage_totals_with_archived(since, repo, true)
    }

    fn usage_totals_with_archived(
        &self,
        since: Option<&str>,
        repo: Option<&str>,
        include_archived: bool,
    ) -> Result<UsageTotals> {
        let conn = self.lock()?;
        let events = usage_events_query(
            &conn,
            None,
            since,
            repo,
            USAGE_EVENT_RETENTION,
            include_archived,
        )?;
        Ok(aggregate_usage(&events))
    }

    pub fn usage_by_run(
        &self,
        since: Option<&str>,
        repo: Option<&str>,
        limit: usize,
    ) -> Result<Vec<UsageRunSummary>> {
        self.usage_by_run_with_archived(since, repo, limit, false)
    }

    pub fn usage_by_run_including_archived(
        &self,
        since: Option<&str>,
        repo: Option<&str>,
        limit: usize,
    ) -> Result<Vec<UsageRunSummary>> {
        self.usage_by_run_with_archived(since, repo, limit, true)
    }

    fn usage_by_run_with_archived(
        &self,
        since: Option<&str>,
        repo: Option<&str>,
        limit: usize,
        include_archived: bool,
    ) -> Result<Vec<UsageRunSummary>> {
        let conn = self.lock()?;
        let events = usage_events_query(
            &conn,
            None,
            since,
            repo,
            USAGE_EVENT_RETENTION,
            include_archived,
        )?;
        Ok(group_usage_runs(&events, limit.clamp(1, 200)))
    }

    pub fn usage_report(
        &self,
        since: Option<&str>,
        repo: Option<&str>,
        run_limit: usize,
    ) -> Result<UsageReport> {
        self.usage_report_with_archived(since, repo, run_limit, false)
    }

    pub fn usage_report_including_archived(
        &self,
        since: Option<&str>,
        repo: Option<&str>,
        run_limit: usize,
    ) -> Result<UsageReport> {
        self.usage_report_with_archived(since, repo, run_limit, true)
    }

    fn usage_report_with_archived(
        &self,
        since: Option<&str>,
        repo: Option<&str>,
        run_limit: usize,
        include_archived: bool,
    ) -> Result<UsageReport> {
        let events = {
            let conn = self.lock()?;
            usage_events_query(
                &conn,
                None,
                since,
                repo,
                USAGE_EVENT_RETENTION,
                include_archived,
            )?
        };
        // Describe exactly the rows that produced `totals`/`runs`: the same
        // `since`/`repo` filter, archive mode, and retention window. Global
        // row counts would diverge whenever a filter is present or archived
        // runs preserve rows beyond `USAGE_EVENT_RETENTION`.
        let retained_events = events.len() as i64;
        Ok(UsageReport {
            since: since.map(str::to_owned),
            repo: repo.map(str::to_owned),
            retained_events,
            totals: aggregate_usage(&events),
            runs: group_usage_runs(&events, run_limit.clamp(1, 200)),
        })
    }

    /// Spend attached to tasks that ended cancelled or blocked. Archived tasks
    /// and archived runs are excluded from the default reconciliation.
    ///
    /// This is a database reconciliation helper; the event-backed
    /// `abandoned_micros_usd` total dedupes by `(run_id, task_id)` and is what
    /// `/api/v1/usage` should use.
    pub fn abandoned_spend_usd(&self, repo: Option<&str>) -> Result<f64> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT COALESCE(SUM(t.spent_usd), 0.0)
             FROM tasks t JOIN runs r ON r.id = t.run_id
             WHERE t.state IN ('cancelled', 'blocked')
               AND (?1 IS NULL OR r.repo = ?1)
               AND NOT EXISTS (
                   SELECT 1 FROM archived_tasks a WHERE a.task_id = t.id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM archived_runs a WHERE a.run_id = t.run_id
               )",
            params![repo],
            |row| row.get(0),
        )
        .map_err(StoreError::from)
    }

    /// Verdict changes per change set plus `changes_requested` rounds.
    ///
    /// Computed from the review table for reconciliation; event telemetry
    /// provides `review_verdict_changes`/`review_changes_requested`. Archived
    /// tasks and runs are excluded.
    pub fn review_churn(&self, repo: Option<&str>) -> Result<ReviewChurn> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT rv.changeset_id, rv.verdict
             FROM reviews rv
             JOIN tasks t ON t.id = rv.task_id
             JOIN runs r ON r.id = t.run_id
             WHERE (?1 IS NULL OR r.repo = ?1)
               AND rv.verdict != 'review_error'
               AND NOT EXISTS (
                   SELECT 1 FROM archived_tasks a WHERE a.task_id = t.id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM archived_runs a WHERE a.run_id = t.run_id
               )
             ORDER BY rv.changeset_id ASC, rv.created_at ASC, rv.rowid ASC",
        )?;
        let rows = statement.query_map(params![repo], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut churn = ReviewChurn::default();
        let mut current_changeset: Option<String> = None;
        let mut previous_verdict: Option<String> = None;
        for row in rows {
            let (changeset, verdict) = row?;
            if current_changeset.as_deref() != Some(changeset.as_str()) {
                current_changeset = Some(changeset);
                previous_verdict = None;
            }
            if verdict == review_verdicts::REQUEST_CHANGES {
                churn.changes_requested_rounds += 1;
            }
            if previous_verdict
                .as_deref()
                .is_some_and(|previous| previous != verdict.as_str())
            {
                churn.verdict_changes += 1;
            }
            previous_verdict = Some(verdict);
        }
        Ok(churn)
    }

    /// Most-failed verification checks: counts of `verify` evidence with a
    /// non-zero exit code, grouped by the check command (falling back to the
    /// evidence name when no command was recorded). `since` is an inclusive
    /// RFC 3339 lower bound on `created_at`; archived tasks and runs are
    /// excluded.
    pub fn failed_check_counts(
        &self,
        repo: Option<&str>,
        since: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, i64)>> {
        let conn = self.lock()?;
        let limit = limit.clamp(1, 100);
        let mut statement = conn.prepare(
            "SELECT COALESCE(e.command, e.name) AS label, COUNT(*) AS failures
             FROM evidence e
             JOIN tasks t ON t.id = e.task_id
             JOIN runs r ON r.id = t.run_id
             WHERE e.kind = 'verify'
               AND e.exit_code IS NOT NULL
               AND e.exit_code <> 0
               AND (?1 IS NULL OR r.repo = ?1)
               AND (?2 IS NULL OR julianday(e.created_at) >= julianday(?2))
               AND NOT EXISTS (
                   SELECT 1 FROM archived_tasks a WHERE a.task_id = t.id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM archived_runs a WHERE a.run_id = t.run_id
               )
             GROUP BY label
             ORDER BY failures DESC, label ASC
             LIMIT ?3",
        )?;
        let rows = statement.query_map(params![repo, since, limit as i64], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Conflict-prone files: counts of merge-conflict file entries across
    /// all recorded conflicts, grouped by path. `since` bounds
    /// `merge_conflicts.created_at`; archived tasks and runs are excluded,
    /// matching the sibling analytics aggregates.
    pub fn conflict_file_counts(
        &self,
        repo: Option<&str>,
        since: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, i64)>> {
        let conn = self.lock()?;
        let limit = limit.clamp(1, 100);
        let mut statement = conn.prepare(
            "SELECT j.value AS file, COUNT(*) AS conflicts
             FROM merge_conflicts mc
             JOIN runs r ON r.id = mc.run_id
             JOIN json_each(mc.files) AS j
             WHERE (?1 IS NULL OR r.repo = ?1)
               AND (?2 IS NULL OR julianday(mc.created_at) >= julianday(?2))
               AND NOT EXISTS (
                   SELECT 1 FROM archived_runs a WHERE a.run_id = mc.run_id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM archived_tasks a WHERE a.task_id = mc.task_id
               )
             GROUP BY j.value
             ORDER BY conflicts DESC, j.value ASC
             LIMIT ?3",
        )?;
        let rows = statement.query_map(params![repo, since, limit as i64], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Failure-class summary of the circuit-breaker state table: how many
    /// tasks carry each failure class, and how many of those tripped the
    /// breaker. Archived tasks and runs are excluded.
    pub fn failure_class_counts(&self, repo: Option<&str>) -> Result<Vec<(String, i64, i64)>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT tfs.failure_class, COUNT(*) AS tasks,
                    COALESCE(SUM(tfs.tripped), 0) AS tripped
             FROM task_failure_state tfs
             JOIN tasks t ON t.id = tfs.task_id
             JOIN runs r ON r.id = t.run_id
             WHERE (?1 IS NULL OR r.repo = ?1)
               AND NOT EXISTS (
                   SELECT 1 FROM archived_tasks a WHERE a.task_id = t.id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM archived_runs a WHERE a.run_id = t.run_id
               )
             GROUP BY tfs.failure_class
             ORDER BY tasks DESC, tfs.failure_class ASC",
        )?;
        let rows = statement.query_map(params![repo], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Abandoned spend (cancelled or blocked tasks) grouped by repository,
    /// so the Usage tab can show where dropped work concentrates. Mirrors
    /// `abandoned_spend_usd`'s state and archive filters.
    pub fn abandoned_spend_by_repo(&self) -> Result<Vec<(String, f64)>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT r.repo, SUM(t.spent_usd) AS spend
             FROM tasks t JOIN runs r ON r.id = t.run_id
             WHERE t.state IN ('cancelled', 'blocked')
               AND NOT EXISTS (
                   SELECT 1 FROM archived_tasks a WHERE a.task_id = t.id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM archived_runs a WHERE a.run_id = t.run_id
               )
             GROUP BY r.repo
             ORDER BY spend DESC, r.repo ASC",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, f64>(1)?))
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn create_worktree_record(
        &self,
        task_id: &str,
        path: &str,
        branch: &str,
        base_sha: Option<&str>,
    ) -> Result<Worktree> {
        let id = format!("wt_{}", Uuid::new_v4().simple());
        let now = now();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO worktrees
             (id, task_id, path, branch, base_sha, head_sha, state, created_at, removed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, 'active', ?6, NULL)
             ON CONFLICT(task_id) DO UPDATE SET
                path = excluded.path,
                branch = excluded.branch,
                base_sha = excluded.base_sha,
                head_sha = NULL,
                state = 'active',
                created_at = excluded.created_at,
                removed_at = NULL",
            params![id, task_id, path, branch, base_sha, now],
        )?;
        conn.execute(
            "UPDATE tasks SET state = 'assigned', updated_at = ?1
             WHERE id = ?2 AND state IN ('ready', 'changes_requested')",
            params![now, task_id],
        )?;
        drop(conn);
        self.get_worktree(task_id)?
            .ok_or_else(|| StoreError::NotFound(format!("worktree for task {task_id}")))
    }

    pub fn get_worktree(&self, task_id: &str) -> Result<Option<Worktree>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, task_id, path, branch, base_sha, head_sha, state, created_at
             FROM worktrees WHERE task_id = ?1 AND state = 'active'",
            params![task_id],
            map_worktree,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn update_worktree_head(&self, task_id: &str, head_sha: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE worktrees SET head_sha = ?1 WHERE task_id = ?2 AND state = 'active'",
            params![head_sha, task_id],
        )?;
        Ok(())
    }

    pub fn remove_worktree_record(&self, task_id: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE worktrees SET state = 'removed' WHERE task_id = ?1 AND state = 'active'",
            params![task_id],
        )?;
        Ok(())
    }

    pub fn create_changeset(
        &self,
        task_id: &str,
        base_sha: &str,
        head_sha: &str,
        summary: &str,
        diff_sha256: &str,
        files: &[String],
    ) -> Result<ChangeSet> {
        // SD-04: validate/cap changeset fields at the store boundary.
        validate_sha_like(base_sha, "changeset base_sha")?;
        validate_sha_like(head_sha, "changeset head_sha")?;
        validate_sha_like(diff_sha256, "changeset diff_sha256")?;
        check_byte_cap(summary, MAX_SHORT_FIELD_BYTES, "changeset summary")?;
        let id = format!("chg_{}", Uuid::new_v4().simple());
        let now = now();
        // SD-13: propagate serialization failures instead of defaulting to
        // an empty file list (a silent scope-loss bug otherwise).
        let files_json = serde_json::to_string(files)?;
        check_byte_cap(&files_json, MAX_LIST_JSON_BYTES, "changeset files_json")?;
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let state: Option<String> = tx
            .query_row(
                "SELECT state FROM tasks WHERE id = ?1",
                params![task_id],
                |row| row.get(0),
            )
            .optional()?;
        if matches!(state.as_deref(), Some("cancelled") | Some("merged")) {
            return Err(StoreError::Conflict(format!(
                "task {task_id} is {}; submissions are closed",
                state.as_deref().unwrap_or("missing")
            )));
        }
        tx.execute(
            "INSERT INTO changesets
             (id, task_id, base_sha, head_sha, summary, diff_sha256, files_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                id,
                task_id,
                base_sha,
                head_sha,
                summary,
                diff_sha256,
                files_json,
                now
            ],
        )?;
        let changed = tx.execute(
            "UPDATE tasks SET state = 'submitted', updated_at = ?1
             WHERE id = ?2 AND state NOT IN ('cancelled', 'merged')",
            params![now, task_id],
        )?;
        if changed == 0 {
            return Err(StoreError::Conflict(format!(
                "task {task_id} was cancelled before its change set was recorded"
            )));
        }
        tx.execute(
            "DELETE FROM task_dispatch_state WHERE task_id = ?1",
            params![task_id],
        )?;
        tx.commit()?;
        drop(conn);
        self.get_changeset(task_id)?
            .ok_or_else(|| StoreError::NotFound(format!("changeset for task {task_id}")))
    }

    pub fn get_changeset(&self, task_id: &str) -> Result<Option<ChangeSet>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, task_id, base_sha, head_sha, summary, diff_sha256, files_json, created_at
             FROM changesets WHERE task_id = ?1 ORDER BY created_at DESC LIMIT 1",
            params![task_id],
            map_changeset,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Re-enter a task that already has a changeset into the verification
    /// cycle without recording a new changeset. Used when an implementer
    /// confirms an intact worktree instead of adding commits: the
    /// changeset's verification evidence and the reviews of its head are
    /// cleared so checks and review run afresh, the task moves to
    /// `submitted`, and dispatch state is cleared.
    pub fn resubmit_changeset(
        &self,
        id: &str,
        changeset_id: &str,
        head_sha: &str,
    ) -> Result<Option<Task>> {
        let mut conn = self.lock()?;
        ensure_task_mutable(&conn, id)?;
        let tx = conn.transaction()?;
        let changed = tx.execute(
            "UPDATE tasks SET state = 'submitted', updated_at = ?1
             WHERE id = ?2 AND state NOT IN ('cancelled', 'merged')",
            params![now(), id],
        )?;
        if changed == 0 {
            return Err(StoreError::Conflict(format!(
                "task {id} was cancelled before its confirmation could be resubmitted"
            )));
        }
        tx.execute(
            "DELETE FROM task_dispatch_state WHERE task_id = ?1",
            params![id],
        )?;
        tx.execute(
            "DELETE FROM evidence WHERE task_id = ?1 AND changeset_id = ?2 AND kind = 'verify'",
            params![id, changeset_id],
        )?;
        tx.execute(
            "DELETE FROM reviews WHERE task_id = ?1 AND head_sha = ?2",
            params![id, head_sha],
        )?;
        tx.commit()?;
        drop(conn);
        self.get_task_including_archived(id)
    }

    pub fn create_evidence(&self, input: NewEvidence) -> Result<Evidence> {
        if self.get_task(&input.task_id)?.is_none() {
            return Err(StoreError::NotFound(format!("task {}", input.task_id)));
        }
        // SD-04: validate/cap evidence fields at the store boundary.
        validate_kind(&input.kind, "evidence kind")?;
        check_byte_cap(&input.name, MAX_SHORT_FIELD_BYTES, "evidence name")?;
        if let Some(command) = input.command.as_deref() {
            check_byte_cap(command, MAX_SHORT_FIELD_BYTES, "evidence command")?;
        }
        if let Some(cwd) = input.cwd.as_deref() {
            check_byte_cap(cwd, MAX_SHORT_FIELD_BYTES, "evidence cwd")?;
        }
        if let Some(sha) = input.output_sha256.as_deref() {
            validate_sha_like(sha, "evidence output_sha256")?;
        }
        // SD-11: raw command output often prints tokens; mask secret-like
        // values before persisting. `output_sha256` still identifies the raw
        // output the daemon hashed.
        let output_tail = input
            .output_tail
            .as_deref()
            .map(|tail| -> Result<String> {
                check_byte_cap(tail, MAX_EVIDENCE_OUTPUT_BYTES, "evidence output_tail")?;
                Ok(redact_secret_like(tail))
            })
            .transpose()?;
        let changeset_id = match input.changeset_id.clone() {
            Some(id) => Some(id),
            None => self
                .get_changeset(&input.task_id)?
                .map(|changeset| changeset.id),
        };
        let id = format!("evd_{}", Uuid::new_v4().simple());
        let now = now();
        let attestation = serde_json::to_string(&input.attestation)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO evidence
             (id, task_id, changeset_id, kind, name, command, cwd, exit_code, duration_ms,
              output_sha256, output_tail, attestation_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                id,
                input.task_id,
                changeset_id,
                input.kind,
                input.name,
                input.command,
                input.cwd,
                input.exit_code,
                input.duration_ms,
                input.output_sha256,
                output_tail,
                attestation,
                now,
            ],
        )?;
        self.prune_retention(&conn, "evidence", "created_at", EVIDENCE_RETENTION)?;
        drop(conn);
        self.list_evidence(&input.task_id)?
            .into_iter()
            .find(|evidence| evidence.id == id)
            .ok_or_else(|| StoreError::NotFound(id.clone()))
    }

    pub fn list_evidence(&self, task_id: &str) -> Result<Vec<Evidence>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, task_id, changeset_id, kind, name, command, cwd, exit_code,
                    duration_ms, output_sha256, output_tail, attestation_json, created_at
             FROM evidence WHERE task_id = ?1 ORDER BY created_at ASC, id ASC",
        )?;
        let rows = statement.query_map(params![task_id], map_evidence)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Record a review verdict with the default confidence floor. Approvals
    /// below the floor go to a human instead of straight to approved; use
    /// `create_review_with_floor` to supply a configured floor.
    pub fn create_review(&self, input: NewReview) -> Result<Review> {
        self.create_review_with_floor(input, DEFAULT_REVIEW_CONFIDENCE_FLOOR)
    }

    /// Record a review verdict. `floor` is the minimum approval confidence
    /// that counts as a full pass: an approval below the floor is routed to
    /// a human (`awaiting_human_merge`) rather than straight to `approved`,
    /// because a shaky yes deserves a second look before it lands. The
    /// caller supplies the floor (scheduler config); the store owns the rule.
    pub fn create_review_with_floor(&self, input: NewReview, floor: f64) -> Result<Review> {
        let task = self
            .get_task(&input.task_id)?
            .ok_or_else(|| StoreError::NotFound(format!("task {}", input.task_id)))?;
        let changeset = self
            .get_changeset(&task.id)?
            .ok_or_else(|| StoreError::Conflict("no submitted change set".into()))?;
        if changeset.head_sha != input.head_sha {
            return Err(StoreError::Conflict(format!(
                "review SHA {} does not match change set {}",
                input.head_sha, changeset.head_sha
            )));
        }
        if !matches!(
            input.verdict.as_str(),
            review_verdicts::APPROVE
                | review_verdicts::REQUEST_CHANGES
                | review_verdicts::BLOCK
                | review_verdicts::ABSTAIN
        ) {
            return Err(StoreError::Conflict(format!(
                "invalid verdict {}",
                input.verdict
            )));
        }
        // A change request only earns an implementer retry when it points at
        // a concrete file the task owns. Severity labels are deliberately not
        // consulted: reviewers classify the same issue inconsistently.
        // SD-04: validate/cap review fields at the store boundary.
        validate_sha_like(&input.head_sha, "review head_sha")?;
        check_byte_cap(&input.reviewer, MAX_SHORT_FIELD_BYTES, "review reviewer")?;
        if let Some(notes) = input.notes.as_deref() {
            check_byte_cap(notes, MAX_LIST_JSON_BYTES, "review notes")?;
        }
        let scope = self.task_files(&task.id)?;
        let actionable = input.verdict == review_verdicts::REQUEST_CHANGES
            && review_has_actionable_finding(&scope, &input.findings);
        let findings_json = serde_json::to_string(&input.findings)?;
        check_byte_cap(&findings_json, MAX_LIST_JSON_BYTES, "review findings_json")?;
        let id = format!("rev_{}", Uuid::new_v4().simple());
        let now = now();
        let confidence = input.confidence.clamp(0.0, 1.0);
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO reviews
             (id, task_id, changeset_id, head_sha, reviewer, verdict, confidence,
              notes, findings_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                id,
                task.id,
                changeset.id,
                input.head_sha,
                input.reviewer,
                input.verdict,
                confidence,
                input.notes,
                findings_json,
                now,
            ],
        )?;
        // Append-only trail: every recorded review is kept in
        // `review_history` with its round for the head, so the resubmit
        // cleanup (which clears `reviews` for a head) never loses the
        // verdict trail.
        let round: i64 = conn.query_row(
            "SELECT COUNT(*) + 1 FROM review_history WHERE task_id = ?1 AND head_sha = ?2",
            params![task.id, input.head_sha],
            |row| row.get(0),
        )?;
        conn.execute(
            "INSERT INTO review_history
             (id, task_id, changeset_id, head_sha, reviewer, verdict, confidence,
              notes, findings_json, round, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                id,
                task.id,
                changeset.id,
                input.head_sha,
                input.reviewer,
                input.verdict,
                confidence,
                input.notes,
                findings_json,
                round,
                now,
            ],
        )?;
        let next_state = match input.verdict.as_str() {
            // An unsure approval is not a full pass: a human decides before
            // the change lands.
            review_verdicts::APPROVE if confidence < floor.clamp(0.0, 1.0) => {
                task_states::AWAITING_HUMAN_MERGE
            }
            review_verdicts::APPROVE => "approved",
            review_verdicts::REQUEST_CHANGES if actionable => "changes_requested",
            // No concrete in-scope finding: do not spend an implementer
            // retry on it. A human decides whether the review matters.
            review_verdicts::REQUEST_CHANGES => task_states::AWAITING_HUMAN_MERGE,
            review_verdicts::BLOCK => "blocked",
            _ => "reviewing",
        };
        conn.execute(
            "UPDATE tasks SET state = ?1, updated_at = ?2 WHERE id = ?3",
            params![next_state, now, task.id],
        )?;
        drop(conn);
        if next_state == task_states::AWAITING_HUMAN_MERGE {
            let reason = if input.verdict == review_verdicts::APPROVE {
                "low_confidence_approval"
            } else {
                "review_no_actionable_finding"
            };
            let _ =
                self.set_task_dispatch_reason(&task.id, task_states::AWAITING_HUMAN_MERGE, reason);
        }
        self.list_reviews(&task.id)?
            .into_iter()
            .find(|review| review.id == id)
            .ok_or_else(|| StoreError::NotFound(id.clone()))
    }

    /// Move a task from `changes_requested` to `needs_rework` after its
    /// automatic review retry is exhausted: the task needs a human fix, retry,
    /// or cancel rather than a merge. Conditional on the current state so a
    /// cancellation or merge that won the race is not resurrected.
    pub fn mark_needs_rework(&self, id: &str) -> Result<Option<Task>> {
        let conn = self.lock()?;
        ensure_task_mutable(&conn, id)?;
        let changed = conn.execute(
            "UPDATE tasks SET state = ?1, updated_at = ?2
             WHERE id = ?3 AND state = 'changes_requested'",
            params![task_states::NEEDS_REWORK, now(), id],
        )?;
        drop(conn);
        if changed == 0 {
            return Ok(None);
        }
        self.get_task_including_archived(id)
    }

    /// Record a failed review as a distinct non-decisive outcome.
    ///
    /// The verdict is `review_error` (never `abstain`), the task transitions to
    /// `review_error` only from `reviewing`/`submitted` (or stays there), and no
    /// approval or merge state is ever produced. Returns `None` when a
    /// cancellation or another transition already moved the task, so the caller
    /// can leave that state untouched.
    pub fn record_review_error(
        &self,
        task_id: &str,
        head_sha: &str,
        code: &str,
        notes: &str,
    ) -> Result<Option<Review>> {
        let code = code.trim();
        if code.is_empty() || code.chars().count() > 128 {
            return Err(StoreError::Invalid(
                "review error code must be 1-128 characters".into(),
            ));
        }
        let task = self
            .get_task(task_id)?
            .ok_or_else(|| StoreError::NotFound(format!("task {task_id}")))?;
        let changeset = self
            .get_changeset(&task.id)?
            .ok_or_else(|| StoreError::Conflict("no submitted change set".into()))?;
        if changeset.head_sha != head_sha {
            return Err(StoreError::Conflict(format!(
                "review SHA {head_sha} does not match change set {}",
                changeset.head_sha
            )));
        }
        let id = format!("rev_{}", Uuid::new_v4().simple());
        let now = now();
        let text = if notes.trim().is_empty() {
            code.to_owned()
        } else {
            format!("{code}: {notes}")
        };
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let changed = tx.execute(
            "UPDATE tasks SET state = ?1, updated_at = ?2
             WHERE id = ?3 AND state IN ('reviewing', 'submitted', ?4)",
            params![
                task_states::REVIEW_ERROR,
                now,
                task.id,
                task_states::REVIEW_ERROR
            ],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        tx.execute(
            "INSERT INTO reviews
             (id, task_id, changeset_id, head_sha, reviewer, verdict, confidence,
              notes, findings_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, '[]', ?8)",
            params![
                id,
                task.id,
                changeset.id,
                head_sha,
                "kongchi-reviewer",
                REVIEW_ERROR_VERDICT,
                text,
                now,
            ],
        )?;
        // The trail keeps the error verdict too (rounds are per head).
        let round: i64 = tx.query_row(
            "SELECT COUNT(*) + 1 FROM review_history WHERE task_id = ?1 AND head_sha = ?2",
            params![task.id, head_sha],
            |row| row.get(0),
        )?;
        tx.execute(
            "INSERT INTO review_history
             (id, task_id, changeset_id, head_sha, reviewer, verdict, confidence,
              notes, findings_json, round, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, '[]', ?8, ?9)",
            params![
                id,
                task.id,
                changeset.id,
                head_sha,
                "kongchi-reviewer",
                REVIEW_ERROR_VERDICT,
                text,
                round,
                now,
            ],
        )?;
        tx.commit()?;
        drop(conn);
        self.list_reviews(&task.id)?
            .into_iter()
            .find(|review| review.id == id)
            .map(Some)
            .ok_or_else(|| StoreError::NotFound(id.clone()))
    }

    pub fn discard_abstain_reviews(&self, task_id: &str, head_sha: &str) -> Result<usize> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "DELETE FROM reviews WHERE task_id = ?1 AND head_sha = ?2 AND verdict = 'abstain'",
            params![task_id, head_sha],
        )?;
        Ok(changed)
    }

    /// How many times a task's review has bounced: the count of
    /// `request_changes` verdicts across all of its revisions. Run health
    /// uses this to escalate tasks stuck in a rework loop.
    pub fn review_churn_count(&self, task_id: &str) -> Result<u32> {
        let conn = self.lock()?;
        // Count from the append-only `review_history`, not `reviews`: a
        // resubmit clears the `reviews` rows for a head, and those cleared
        // bounces still count toward review-churn escalation.
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM review_history WHERE task_id = ?1 AND verdict = ?2",
            params![task_id, review_verdicts::REQUEST_CHANGES],
            |row| row.get(0),
        )?;
        Ok(count as u32)
    }

    pub fn list_reviews(&self, task_id: &str) -> Result<Vec<Review>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, task_id, changeset_id, head_sha, reviewer, verdict,
                    confidence, notes, findings_json, created_at
             FROM reviews WHERE task_id = ?1 ORDER BY created_at ASC, id ASC",
        )?;
        let rows = statement.query_map(params![task_id], map_review)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// The append-only review trail for a task: every review ever recorded,
    /// oldest first, including rounds that `resubmit_changeset` cleared from
    /// `reviews`. `round` counts the reviews recorded for a head.
    pub fn list_review_history(&self, task_id: &str) -> Result<Vec<ReviewHistory>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, task_id, changeset_id, head_sha, reviewer, verdict,
                    confidence, notes, findings_json, round, recorded_at
             FROM review_history WHERE task_id = ?1
             ORDER BY recorded_at ASC, id ASC",
        )?;
        let rows = statement.query_map(params![task_id], map_review_history)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Record a non-productive outcome for the task's circuit breaker.
    ///
    /// Repeated identical signatures increment the streak; a distinct
    /// signature resets the streak to one unless the breaker already tripped.
    pub fn record_task_failure(
        &self,
        task_id: &str,
        failure_class: &str,
        fingerprint: &str,
        threshold: i64,
    ) -> Result<TaskFailureState> {
        let task = self
            .get_task(task_id)?
            .ok_or_else(|| StoreError::NotFound(format!("task {task_id}")))?;
        let failure_class = failure_class.trim();
        if failure_class.is_empty() || failure_class.chars().count() > MAX_FAILURE_CLASS_CHARS {
            return Err(StoreError::Invalid(format!(
                "failure class must be 1-{MAX_FAILURE_CLASS_CHARS} characters"
            )));
        }
        let fingerprint = fingerprint.trim();
        if fingerprint.is_empty() || fingerprint.chars().count() > MAX_FAILURE_FINGERPRINT_CHARS {
            return Err(StoreError::Invalid(format!(
                "failure fingerprint must be 1-{MAX_FAILURE_FINGERPRINT_CHARS} characters"
            )));
        }
        let threshold = if threshold > 0 {
            threshold
        } else {
            CIRCUIT_BREAKER_DEFAULT_THRESHOLD
        };
        let now = now();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let existing = tx
            .query_row(
                "SELECT task_id, failure_class, fingerprint, streak, tripped, reason,
                        last_at, updated_at
                 FROM task_failure_state WHERE task_id = ?1",
                params![task_id],
                map_task_failure_state,
            )
            .optional()?;
        let previous_tripped = existing.as_ref().is_some_and(|state| state.tripped);
        let same_signature = existing.as_ref().is_some_and(|state| {
            state.failure_class.as_str() == failure_class
                && state.fingerprint.as_str() == fingerprint
        });
        let streak = if same_signature {
            existing.as_ref().map(|state| state.streak).unwrap_or(0) + 1
        } else {
            1
        };
        let tripped = previous_tripped || streak >= threshold;
        let reason = if tripped {
            Some(CIRCUIT_BREAKER_REASON.to_owned())
        } else {
            None
        };
        tx.execute(
            "INSERT INTO task_failure_state
                (task_id, failure_class, fingerprint, streak, tripped, reason, last_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)
             ON CONFLICT(task_id) DO UPDATE SET
                failure_class = excluded.failure_class,
                fingerprint = excluded.fingerprint,
                streak = excluded.streak,
                tripped = excluded.tripped,
                reason = excluded.reason,
                last_at = excluded.last_at,
                updated_at = excluded.updated_at",
            params![
                task_id,
                failure_class,
                fingerprint,
                streak,
                if tripped { 1i64 } else { 0i64 },
                reason,
                now
            ],
        )?;
        if tripped && !previous_tripped {
            let payload = serde_json::json!({
                "task_id": task_id,
                "code": CIRCUIT_BREAKER_REASON,
                "reason": CIRCUIT_BREAKER_REASON,
                "failure": failure_class,
                "attempts": streak,
                "fingerprint": fingerprint,
                "threshold": threshold,
            });
            append_event(
                &tx,
                Some(task.run_id.as_str()),
                "task.circuit_breaker_tripped",
                &payload,
                &now,
            )?;
        }
        tx.commit()?;
        drop(conn);
        self.task_failure_state(task_id)?
            .ok_or_else(|| StoreError::NotFound(format!("task failure state for {task_id}")))
    }

    pub fn task_failure_state(&self, task_id: &str) -> Result<Option<TaskFailureState>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT task_id, failure_class, fingerprint, streak, tripped, reason,
                    last_at, updated_at
             FROM task_failure_state WHERE task_id = ?1",
            params![task_id],
            map_task_failure_state,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Operator reset: clear the streak and fingerprint so retries are fresh.
    pub fn reset_task_failure_state(&self, task_id: &str) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "DELETE FROM task_failure_state WHERE task_id = ?1",
            params![task_id],
        )?;
        Ok(changed > 0)
    }

    pub fn circuit_breaker_open(&self, task_id: &str) -> Result<bool> {
        Ok(self
            .task_failure_state(task_id)?
            .is_some_and(|state| state.tripped))
    }

    pub fn update_run_state(&self, id: &str, state: &str) -> Result<Run> {
        // Red-team E1: whitelist run states so callers cannot write arbitrary
        // state strings into the runs table.
        if !RUN_STATES.contains(&state) {
            return Err(StoreError::Conflict(format!(
                "run state {state:?} is not valid; expected one of {}",
                RUN_STATES.join(", ")
            )));
        }
        let now = now();
        let conn = self.lock()?;
        ensure_run_mutable(&conn, id)?;
        let changed = conn.execute(
            "UPDATE runs SET state = ?1, updated_at = ?2 WHERE id = ?3",
            params![state, now, id],
        )?;
        drop(conn);
        if changed == 0 {
            return Err(StoreError::NotFound(format!("run {id}")));
        }
        self.get_run_including_archived(id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {id}")))
    }

    pub fn update_task_state(&self, id: &str, state: &str) -> Result<Task> {
        // Mirror update_run_state: whitelist task states so callers cannot
        // write arbitrary state strings into the tasks table.
        if !TASK_STATES.contains(&state) {
            return Err(StoreError::Conflict(format!(
                "task state {state:?} is not valid; expected one of {}",
                TASK_STATES.join(", ")
            )));
        }
        let now = now();
        let conn = self.lock()?;
        ensure_task_mutable(&conn, id)?;
        let changed = conn.execute(
            "UPDATE tasks SET state = ?1, updated_at = ?2 WHERE id = ?3",
            params![state, now, id],
        )?;
        drop(conn);
        if changed == 0 {
            return Err(StoreError::NotFound(format!("task {id}")));
        }
        self.get_task_including_archived(id)?
            .ok_or_else(|| StoreError::NotFound(format!("task {id}")))
    }

    pub fn cancel_task(&self, id: &str) -> Result<Option<Task>> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        ensure_task_mutable(&tx, id)?;
        let changed = tx.execute(
            "UPDATE tasks SET state = 'cancelled', updated_at = ?1
             WHERE id = ?2 AND state NOT IN ('merged', 'cancelled')",
            params![now(), id],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        tx.execute(
            "DELETE FROM task_dispatch_state WHERE task_id = ?1",
            params![id],
        )?;
        tx.commit()?;
        drop(conn);
        self.get_task_including_archived(id)
    }

    /// Set a run's end of working window (RFC3339). Wrap-up actions move it to
    /// the present to stop new dispatch; persistent runs set it at creation.
    pub fn set_run_ends_at(&self, run_id: &str, ends_at: &str) -> Result<Run> {
        // SD-06: normalize the caller-supplied deadline to the canonical
        // RFC3339 millis-`Z` form so lexicographic expiry comparisons stay
        // correct (same rule as `create_run`).
        let ends_at = normalize_timestamp(ends_at, "run ends_at")?;
        let conn = self.lock()?;
        ensure_run_mutable(&conn, run_id)?;
        conn.execute(
            "UPDATE runs SET ends_at = ?1, updated_at = ?2 WHERE id = ?3",
            params![ends_at, now(), run_id],
        )?;
        drop(conn);
        self.get_run_including_archived(run_id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))
    }

    /// Cancel the tasks in a run that have not started yet (`draft`, `ready`,
    /// `blocked`) and clear their dispatch state, leaving in-flight tasks alone
    /// so a run can wrap up around them. The scheduler-queued completion roles
    /// (`integrator`, `redteam`) are kept so the run can still land. Returns how
    /// many were cancelled. Idempotent.
    pub fn cancel_unstarted_tasks(&self, run_id: &str) -> Result<usize> {
        let now = now();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        ensure_run_mutable(&tx, run_id)?;
        let mut statement = tx.prepare(
            "SELECT id FROM tasks WHERE run_id = ?1 \
             AND state IN ('draft', 'ready', 'blocked') \
             AND role NOT IN ('integrator', 'redteam', 'conflict')",
        )?;
        let ids: Vec<String> = statement
            .query_map(params![run_id], |row| row.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        drop(statement);
        for id in &ids {
            tx.execute(
                "UPDATE tasks SET state = 'cancelled', updated_at = ?1 WHERE id = ?2",
                params![now, id],
            )?;
            tx.execute(
                "DELETE FROM task_dispatch_state WHERE task_id = ?1",
                params![id],
            )?;
        }
        tx.commit()?;
        drop(conn);
        Ok(ids.len())
    }

    pub fn assign_task(&self, id: &str) -> Result<Option<Task>> {
        let conn = self.lock()?;
        ensure_task_mutable(&conn, id)?;
        let changed = conn.execute(
            "UPDATE tasks SET state = 'assigned', updated_at = ?1
             WHERE id = ?2 AND state IN ('ready', 'changes_requested')",
            params![now(), id],
        )?;
        drop(conn);
        if changed == 0 {
            return Ok(None);
        }
        self.get_task_including_archived(id)
    }

    pub fn set_task_running(&self, id: &str) -> Result<Option<Task>> {
        let conn = self.lock()?;
        ensure_task_mutable(&conn, id)?;
        let changed = conn.execute(
            "UPDATE tasks SET state = 'running', updated_at = ?1
             WHERE id = ?2 AND state IN ('assigned', 'ready', 'changes_requested')",
            params![now(), id],
        )?;
        drop(conn);
        if changed == 0 {
            return Ok(None);
        }
        self.get_task_including_archived(id)
    }

    pub fn list_tasks(&self, run_id: &str) -> Result<Vec<Task>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, run_id, title, name, role, state, priority,
                    budget_usd, spent_usd, created_at, updated_at
             FROM tasks
             WHERE run_id = ?1
               AND NOT EXISTS (
                   SELECT 1 FROM archived_tasks a WHERE a.task_id = tasks.id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM archived_runs a WHERE a.run_id = tasks.run_id
               )
             ORDER BY priority DESC, created_at ASC",
        )?;
        let rows = statement.query_map(params![run_id], map_task)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Every task in a run, including archived tasks and tasks of an archived
    /// run. Default [`Store::list_tasks`] hides those rows.
    pub fn list_tasks_including_archived(&self, run_id: &str) -> Result<Vec<Task>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, run_id, title, name, role, state, priority,
                    budget_usd, spent_usd, created_at, updated_at
             FROM tasks
             WHERE run_id = ?1
             ORDER BY priority DESC, created_at ASC",
        )?;
        let rows = statement.query_map(params![run_id], map_task)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Load a bounded set of tasks by id in one query, preserving the same
    /// archived-row exclusion as the default task reads.
    pub fn list_tasks_by_ids(&self, ids: &[String]) -> Result<Vec<Task>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let placeholders = std::iter::repeat_n("?", ids.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "SELECT id, run_id, title, name, role, state, priority,
                    budget_usd, spent_usd, created_at, updated_at
             FROM tasks
             WHERE id IN ({placeholders})
               AND NOT EXISTS (
                   SELECT 1 FROM archived_tasks a WHERE a.task_id = tasks.id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM archived_runs a WHERE a.run_id = tasks.run_id
               )"
        );
        let conn = self.lock()?;
        let mut statement = conn.prepare(&sql)?;
        let rows = statement.query_map(rusqlite::params_from_iter(ids), map_task)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn list_all_tasks(&self, limit: usize) -> Result<Vec<Task>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, run_id, title, name, role, state, priority,
                    budget_usd, spent_usd, created_at, updated_at
             FROM tasks
             WHERE NOT EXISTS (
                 SELECT 1 FROM archived_tasks a WHERE a.task_id = tasks.id
             )
               AND NOT EXISTS (
                 SELECT 1 FROM archived_runs a WHERE a.run_id = tasks.run_id
             )
             ORDER BY created_at DESC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![limit as i64], map_task)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn list_recent_agent_sessions(&self, limit: usize) -> Result<Vec<AgentSession>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT s.id, s.task_id, s.role, s.session_id, s.host, s.state, s.created_at, s.ended_at
             FROM agent_sessions s
             WHERE NOT EXISTS (
                 SELECT 1 FROM archived_tasks a WHERE a.task_id = s.task_id
             )
               AND NOT EXISTS (
                 SELECT 1 FROM tasks t JOIN archived_runs a ON a.run_id = t.run_id
                 WHERE t.id = s.task_id
             )
             ORDER BY s.created_at DESC, s.id DESC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![limit as i64], map_agent)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn list_repos(&self) -> Result<Vec<RepoEntry>> {
        let conn = self.lock()?;
        let mut statement =
            conn.prepare("SELECT path, name, added_at FROM repos ORDER BY name ASC")?;
        let rows = statement.query_map([], |row| {
            Ok(RepoEntry {
                path: row.get(0)?,
                name: row.get(1)?,
                added_at: row.get(2)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn add_repo(&self, path: &str, name: &str) -> Result<RepoEntry> {
        let entry = RepoEntry {
            path: path.to_owned(),
            name: name.to_owned(),
            added_at: now(),
        };
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM removed_repos WHERE path = ?1",
            params![entry.path],
        )?;
        conn.execute(
            "INSERT INTO repos (path, name, added_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(path) DO UPDATE SET name = excluded.name",
            params![entry.path, entry.name, entry.added_at],
        )?;
        Ok(entry)
    }

    /// Repository-level Kongchi settings (the daemon-managed knobs), or `None`
    /// when the repo has never been configured. Callers fall back to defaults
    /// (and may migrate a legacy `.kongchi/repo.toml`). Repo-level *checks*
    /// are not part of this: they live in the tracked `kongchi_checks.toml`.
    pub fn get_repo_settings(&self, repo: &str) -> Result<Option<RepoSettings>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT base_branch, landing_mode, paths_json, deny_paths_json,
                    agent_timeout_enabled, agent_timeout_minutes,
                    implementer_retry_enabled, implementer_retry_budget
             FROM repo_settings WHERE repo = ?1",
            params![repo],
            |row| {
                let paths_json: String = row.get(2)?;
                let deny_paths_json: String = row.get(3)?;
                Ok(RepoSettings {
                    base_branch: row.get(0)?,
                    landing_mode: row.get(1)?,
                    paths: serde_json::from_str(&paths_json).unwrap_or_default(),
                    deny_paths: serde_json::from_str(&deny_paths_json).unwrap_or_default(),
                    agent_timeout_enabled: row.get(4)?,
                    agent_timeout_minutes: row.get(5)?,
                    implementer_retry_enabled: row.get(6)?,
                    implementer_retry_budget: row.get(7)?,
                })
            },
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Persist repository-level Kongchi settings (upsert keyed by repo path).
    pub fn upsert_repo_settings(&self, repo: &str, settings: &RepoSettings) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO repo_settings
                (repo, base_branch, landing_mode, paths_json, deny_paths_json,
                 agent_timeout_enabled, agent_timeout_minutes,
                 implementer_retry_enabled, implementer_retry_budget, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(repo) DO UPDATE SET
                base_branch = excluded.base_branch,
                landing_mode = excluded.landing_mode,
                paths_json = excluded.paths_json,
                deny_paths_json = excluded.deny_paths_json,
                agent_timeout_enabled = excluded.agent_timeout_enabled,
                agent_timeout_minutes = excluded.agent_timeout_minutes,
                implementer_retry_enabled = excluded.implementer_retry_enabled,
                implementer_retry_budget = excluded.implementer_retry_budget,
                updated_at = excluded.updated_at",
            params![
                repo,
                settings.base_branch,
                settings.landing_mode,
                serde_json::to_string(&settings.paths)?,
                serde_json::to_string(&settings.deny_paths)?,
                settings.agent_timeout_enabled,
                settings.agent_timeout_minutes,
                settings.implementer_retry_enabled,
                settings.implementer_retry_budget,
                now(),
            ],
        )?;
        Ok(())
    }

    pub fn remove_repo(&self, path: &str) -> Result<bool> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO removed_repos (path, removed_at) VALUES (?1, ?2)
             ON CONFLICT(path) DO UPDATE SET removed_at = excluded.removed_at",
            params![path, now()],
        )?;
        let changed = conn.execute("DELETE FROM repos WHERE path = ?1", params![path])?;
        Ok(changed > 0)
    }

    /// Paths hidden from the sidebar. Removing a repo keeps its runs and tasks
    /// but must not let `seed_repos` add it back on the next refresh.
    pub fn removed_repos(&self) -> Result<Vec<String>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare("SELECT path FROM removed_repos")?;
        let rows = statement.query_map([], |row| row.get(0))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn write_repo_note(&self, input: RepoNoteWrite<'_>) -> Result<RepoNote> {
        let RepoNoteWrite {
            repo,
            path,
            title,
            body,
            tags,
            author_kind,
            author_task_id,
            author_role,
            expected_revision,
            pinned,
        } = input;
        let path = normalize_note_path(path)?;
        validate_note_body(body)?;
        let tags = normalize_tags(tags)?;
        let tags_json = serde_json::to_string(&tags)?;
        let now = now();
        let conn = self.lock()?;
        let existing = conn
            .query_row(
                "SELECT id, repo, path, title, body, tags, pinned, author_kind,
                        author_task_id, author_role, revision, created_at, updated_at, deleted_at
                 FROM repo_notes WHERE repo = ?1 AND path = ?2",
                params![repo, path],
                map_repo_note,
            )
            .optional()?;
        let active_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM repo_notes WHERE repo = ?1 AND deleted_at IS NULL",
            params![repo],
            |row| row.get(0),
        )?;
        let active = existing
            .as_ref()
            .is_some_and(|note| note.deleted_at.is_none());
        if !active && active_count as usize >= NOTES_PER_REPO_MAX {
            return Err(StoreError::Invalid(format!(
                "repository already has {NOTES_PER_REPO_MAX} active notes"
            )));
        }
        let title = title
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| value.chars().take(120).collect::<String>())
            .unwrap_or_else(|| default_note_title(&path));

        let (id, revision, created_at, next_pinned) = match &existing {
            Some(note) if note.deleted_at.is_none() => {
                let expected = expected_revision.ok_or_else(|| {
                    StoreError::Conflict(format!(
                        "note {path} exists at revision {}; pass expected_revision",
                        note.revision
                    ))
                })?;
                if expected != note.revision {
                    return Err(StoreError::Conflict(format!(
                        "note {path} changed: expected revision {expected}, current {}",
                        note.revision
                    )));
                }
                (
                    note.id.clone(),
                    note.revision + 1,
                    note.created_at.clone(),
                    pinned.unwrap_or(note.pinned),
                )
            }
            Some(note) => {
                if author_kind == "agent" && (note.author_kind != "agent" || note.pinned) {
                    return Err(StoreError::Conflict(
                        "deleted note is owned by the operator/human".into(),
                    ));
                }
                (
                    note.id.clone(),
                    note.revision + 1,
                    note.created_at.clone(),
                    pinned.unwrap_or(false),
                )
            }
            None => (
                format!("note_{}", Uuid::new_v4().simple()),
                1,
                now.clone(),
                pinned.unwrap_or(false),
            ),
        };
        match &existing {
            Some(_) => {
                conn.execute(
                    "UPDATE repo_notes SET title = ?1, body = ?2, tags = ?3, pinned = ?4,
                            author_kind = ?5, author_task_id = ?6, author_role = ?7,
                            revision = ?8, updated_at = ?9, deleted_at = NULL
                     WHERE id = ?10",
                    params![
                        title,
                        body,
                        tags_json,
                        next_pinned as i64,
                        author_kind,
                        author_task_id,
                        author_role,
                        revision,
                        now,
                        id
                    ],
                )?;
            }
            None => {
                conn.execute(
                    "INSERT INTO repo_notes
                     (id, repo, path, title, body, tags, pinned, author_kind,
                      author_task_id, author_role, revision, created_at, updated_at, deleted_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, NULL)",
                    params![
                        id,
                        repo,
                        path,
                        title,
                        body,
                        tags_json,
                        next_pinned as i64,
                        author_kind,
                        author_task_id,
                        author_role,
                        revision,
                        created_at,
                        now
                    ],
                )?;
            }
        }
        conn.query_row(
            "SELECT id, repo, path, title, body, tags, pinned, author_kind,
                    author_task_id, author_role, revision, created_at, updated_at, deleted_at
             FROM repo_notes WHERE id = ?1",
            params![id],
            map_repo_note,
        )
        .map_err(StoreError::from)
    }

    pub fn list_repo_notes(
        &self,
        repo: &str,
        prefix: Option<&str>,
        limit: usize,
    ) -> Result<Vec<RepoNote>> {
        let prefix = match prefix.map(str::trim).filter(|value| !value.is_empty()) {
            Some(value) => normalize_note_path(value)?,
            None => String::new(),
        };
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, repo, path, title, body, tags, pinned, author_kind,
                    author_task_id, author_role, revision, created_at, updated_at, deleted_at
             FROM repo_notes
             WHERE repo = ?1 AND deleted_at IS NULL
               AND (?2 = '' OR path = ?2 OR substr(path, 1, length(?2) + 1) = ?2 || '/')
             ORDER BY pinned DESC, path ASC
             LIMIT ?3",
        )?;
        let rows = statement.query_map(
            params![repo, prefix, limit.clamp(1, 500) as i64],
            map_repo_note,
        )?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn get_repo_note(&self, repo: &str, path: &str) -> Result<Option<RepoNote>> {
        let path = normalize_note_path(path)?;
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, repo, path, title, body, tags, pinned, author_kind,
                    author_task_id, author_role, revision, created_at, updated_at, deleted_at
             FROM repo_notes WHERE repo = ?1 AND path = ?2 AND deleted_at IS NULL",
            params![repo, path],
            map_repo_note,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn move_repo_note(&self, input: RepoNoteMove<'_>) -> Result<RepoNote> {
        let RepoNoteMove {
            repo,
            from,
            to,
            expected_revision,
            author_kind,
            author_task_id,
            author_role,
        } = input;
        let from = normalize_note_path(from)?;
        let to = normalize_note_path(to)?;
        if from == to {
            return self
                .get_repo_note(repo, &from)?
                .ok_or_else(|| StoreError::NotFound(format!("note {from}")));
        }
        let conn = self.lock()?;
        let note = conn
            .query_row(
                "SELECT id, repo, path, title, body, tags, pinned, author_kind,
                        author_task_id, author_role, revision, created_at, updated_at, deleted_at
                 FROM repo_notes WHERE repo = ?1 AND path = ?2 AND deleted_at IS NULL",
                params![repo, from],
                map_repo_note,
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("note {from}")))?;
        if note.revision != expected_revision {
            return Err(StoreError::Conflict(format!(
                "note {from} changed: expected revision {expected_revision}, current {}",
                note.revision
            )));
        }
        let target = conn
            .query_row(
                "SELECT id, deleted_at FROM repo_notes WHERE repo = ?1 AND path = ?2",
                params![repo, to],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
            )
            .optional()?;
        if let Some((_, deleted_at)) = &target {
            if deleted_at.is_none() {
                return Err(StoreError::Conflict(format!("note {to} already exists")));
            }
            conn.execute(
                "DELETE FROM repo_notes WHERE repo = ?1 AND path = ?2 AND deleted_at IS NOT NULL",
                params![repo, to],
            )?;
        }
        conn.execute(
            "UPDATE repo_notes SET path = ?1, revision = revision + 1, updated_at = ?2,
                    author_kind = ?3, author_task_id = ?4, author_role = ?5
             WHERE id = ?6",
            params![to, now(), author_kind, author_task_id, author_role, note.id],
        )?;
        conn.query_row(
            "SELECT id, repo, path, title, body, tags, pinned, author_kind,
                    author_task_id, author_role, revision, created_at, updated_at, deleted_at
             FROM repo_notes WHERE id = ?1",
            params![note.id],
            map_repo_note,
        )
        .map_err(StoreError::from)
    }

    pub fn delete_repo_note(
        &self,
        repo: &str,
        path: &str,
        expected_revision: Option<i64>,
    ) -> Result<bool> {
        let path = normalize_note_path(path)?;
        let conn = self.lock()?;
        let note = conn
            .query_row(
                "SELECT id, repo, path, title, body, tags, pinned, author_kind,
                        author_task_id, author_role, revision, created_at, updated_at, deleted_at
                 FROM repo_notes WHERE repo = ?1 AND path = ?2 AND deleted_at IS NULL",
                params![repo, path],
                map_repo_note,
            )
            .optional()?;
        let Some(note) = note else {
            return Ok(false);
        };
        if let Some(expected) = expected_revision {
            if expected != note.revision {
                return Err(StoreError::Conflict(format!(
                    "note {path} changed: expected revision {expected}, current {}",
                    note.revision
                )));
            }
        }
        conn.execute(
            "UPDATE repo_notes SET deleted_at = ?1, revision = revision + 1, updated_at = ?1
             WHERE id = ?2",
            params![now(), note.id],
        )?;
        // SD-07: hard-purge tombstones older than the retention window so
        // deleted notes (a known secret-carrier surface) do not persist in
        // the DB file indefinitely, and so the UNIQUE(repo, path) slot is
        // freed for a later note at the same path. Inlined on the held
        // connection (the mutex is not reentrant; `purge_deleted_notes`
        // below covers scheduler-tick callers).
        let cutoff = retention_cutoff(NOTE_PURGE_AFTER_DAYS);
        conn.execute(
            "DELETE FROM repo_notes
             WHERE deleted_at IS NOT NULL AND deleted_at <= ?1",
            params![cutoff],
        )?;
        Ok(true)
    }

    /// SD-07: hard-delete soft-deleted notes whose `deleted_at` is at least
    /// [`NOTE_PURGE_AFTER_DAYS`] old. Idempotent; safe to call on an idle
    /// scheduler tick (wiring point for the auto-integrator) in addition to
    /// the on-write purge inside [`Store::delete_repo_note`]. Returns the
    /// number of tombstones removed.
    pub fn purge_deleted_notes(&self) -> Result<usize> {
        let cutoff = retention_cutoff(NOTE_PURGE_AFTER_DAYS);
        let conn = self.lock()?;
        let removed = conn.execute(
            "DELETE FROM repo_notes
             WHERE deleted_at IS NOT NULL AND deleted_at <= ?1",
            params![cutoff],
        )?;
        Ok(removed)
    }

    pub fn set_repo_note_pinned(
        &self,
        repo: &str,
        path: &str,
        pinned: bool,
        expected_revision: Option<i64>,
    ) -> Result<RepoNote> {
        let path = normalize_note_path(path)?;
        let conn = self.lock()?;
        let note = conn
            .query_row(
                "SELECT id, repo, path, title, body, tags, pinned, author_kind,
                        author_task_id, author_role, revision, created_at, updated_at, deleted_at
                 FROM repo_notes WHERE repo = ?1 AND path = ?2 AND deleted_at IS NULL",
                params![repo, path],
                map_repo_note,
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("note {path}")))?;
        if let Some(expected) = expected_revision {
            if expected != note.revision {
                return Err(StoreError::Conflict(format!(
                    "note {path} changed: expected revision {expected}, current {}",
                    note.revision
                )));
            }
        }
        conn.execute(
            "UPDATE repo_notes SET pinned = ?1, revision = revision + 1, updated_at = ?2
             WHERE id = ?3",
            params![pinned as i64, now(), note.id],
        )?;
        conn.query_row(
            "SELECT id, repo, path, title, body, tags, pinned, author_kind,
                    author_task_id, author_role, revision, created_at, updated_at, deleted_at
             FROM repo_notes WHERE id = ?1",
            params![note.id],
            map_repo_note,
        )
        .map_err(StoreError::from)
    }

    pub fn get_repo_playbook(&self, repo: &str) -> Result<Option<RepoPlaybook>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT repo, body, revision, updated_by_kind, updated_by_id, updated_at
             FROM repo_playbooks WHERE repo = ?1",
            params![repo],
            map_repo_playbook,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn write_repo_playbook(
        &self,
        repo: &str,
        body: &str,
        expected_revision: i64,
        author_kind: &str,
        author_id: Option<&str>,
    ) -> Result<RepoPlaybook> {
        validate_playbook_body(body)?;
        let conn = self.lock()?;
        let current_revision: i64 = conn
            .query_row(
                "SELECT revision FROM repo_playbooks WHERE repo = ?1",
                params![repo],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(0);
        if current_revision != expected_revision {
            return Err(StoreError::Conflict(format!(
                "playbook changed: expected revision {expected_revision}, current {current_revision}"
            )));
        }
        let revision = current_revision + 1;
        let now = now();
        conn.execute(
            "INSERT INTO repo_playbooks
             (repo, body, revision, updated_by_kind, updated_by_id, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(repo) DO UPDATE SET
                body = excluded.body,
                revision = excluded.revision,
                updated_by_kind = excluded.updated_by_kind,
                updated_by_id = excluded.updated_by_id,
                updated_at = excluded.updated_at",
            params![repo, body, revision, author_kind, author_id, now],
        )?;
        conn.execute(
            "INSERT INTO repo_playbook_versions
             (id, repo, revision, body, author_kind, author_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                format!("pbv_{}", Uuid::new_v4().simple()),
                repo,
                revision,
                body,
                author_kind,
                author_id,
                now
            ],
        )?;
        conn.execute(
            "DELETE FROM repo_playbook_versions
             WHERE repo = ?1 AND id NOT IN (
                 SELECT id FROM repo_playbook_versions
                 WHERE repo = ?1 ORDER BY revision DESC LIMIT ?2
             )",
            params![repo, PLAYBOOK_VERSIONS_KEPT],
        )?;
        conn.query_row(
            "SELECT repo, body, revision, updated_by_kind, updated_by_id, updated_at
             FROM repo_playbooks WHERE repo = ?1",
            params![repo],
            map_repo_playbook,
        )
        .map_err(StoreError::from)
    }

    pub fn list_repo_playbook_versions(
        &self,
        repo: &str,
        limit: usize,
    ) -> Result<Vec<RepoPlaybookVersion>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, repo, revision, body, author_kind, author_id, created_at
             FROM repo_playbook_versions WHERE repo = ?1
             ORDER BY revision DESC LIMIT ?2",
        )?;
        let rows = statement.query_map(
            params![repo, limit.clamp(1, 200) as i64],
            map_repo_playbook_version,
        )?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn list_pending_playbook_proposals(
        &self,
        limit: usize,
    ) -> Result<Vec<RepoPlaybookProposal>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, repo, body, base_revision, status, proposed_by_kind, proposed_by_id,
                    created_at, decided_at, decided_by, decision_note
             FROM repo_playbook_proposals WHERE status = 'pending'
             ORDER BY created_at DESC LIMIT ?1",
        )?;
        let rows = statement.query_map(
            params![limit.clamp(1, 200) as i64],
            map_repo_playbook_proposal,
        )?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn create_repo_playbook_proposal(
        &self,
        repo: &str,
        body: &str,
        base_revision: i64,
        proposed_by_id: Option<&str>,
    ) -> Result<RepoPlaybookProposal> {
        validate_playbook_body(body)?;
        let conn = self.lock()?;
        let current_revision: i64 = conn
            .query_row(
                "SELECT revision FROM repo_playbooks WHERE repo = ?1",
                params![repo],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(0);
        if current_revision != base_revision {
            return Err(StoreError::Conflict(format!(
                "playbook changed: proposal base {base_revision}, current {current_revision}"
            )));
        }
        let now = now();
        conn.execute(
            "UPDATE repo_playbook_proposals
             SET status = 'superseded', decided_at = ?1
             WHERE repo = ?2 AND status = 'pending'",
            params![now, repo],
        )?;
        let id = format!("pbp_{}", Uuid::new_v4().simple());
        conn.execute(
            "INSERT INTO repo_playbook_proposals
             (id, repo, body, base_revision, status, proposed_by_kind, proposed_by_id,
              created_at, decided_at, decided_by, decision_note)
             VALUES (?1, ?2, ?3, ?4, 'pending', 'operator', ?5, ?6, NULL, NULL, NULL)",
            params![id, repo, body, base_revision, proposed_by_id, now],
        )?;
        conn.query_row(
            "SELECT id, repo, body, base_revision, status, proposed_by_kind, proposed_by_id,
                    created_at, decided_at, decided_by, decision_note
             FROM repo_playbook_proposals WHERE id = ?1",
            params![id],
            map_repo_playbook_proposal,
        )
        .map_err(StoreError::from)
    }

    /// Fetch a single playbook proposal by id, so HTTP handlers can resolve
    /// the proposal's repo for authorization before mutating it.
    pub fn get_repo_playbook_proposal(&self, id: &str) -> Result<Option<RepoPlaybookProposal>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, repo, body, base_revision, status, proposed_by_kind, proposed_by_id,
                    created_at, decided_at, decided_by, decision_note
             FROM repo_playbook_proposals WHERE id = ?1",
            params![id],
            map_repo_playbook_proposal,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn list_repo_playbook_proposals(
        &self,
        repo: &str,
        status: Option<&str>,
        limit: usize,
    ) -> Result<Vec<RepoPlaybookProposal>> {
        let status = status.unwrap_or("").trim();
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, repo, body, base_revision, status, proposed_by_kind, proposed_by_id,
                    created_at, decided_at, decided_by, decision_note
             FROM repo_playbook_proposals
             WHERE repo = ?1 AND (?2 = '' OR status = ?2)
             ORDER BY created_at DESC LIMIT ?3",
        )?;
        let rows = statement.query_map(
            params![repo, status, limit.clamp(1, 200) as i64],
            map_repo_playbook_proposal,
        )?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn decide_repo_playbook_proposal(
        &self,
        id: &str,
        approve: bool,
        decided_by: Option<&str>,
        decision_note: Option<&str>,
    ) -> Result<RepoPlaybookProposal> {
        let conn = self.lock()?;
        let proposal = conn
            .query_row(
                "SELECT id, repo, body, base_revision, status, proposed_by_kind, proposed_by_id,
                        created_at, decided_at, decided_by, decision_note
                 FROM repo_playbook_proposals WHERE id = ?1",
                params![id],
                map_repo_playbook_proposal,
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("playbook proposal {id}")))?;
        if proposal.status != "pending" {
            return Err(StoreError::Conflict(format!(
                "playbook proposal is {}",
                proposal.status
            )));
        }
        let now = now();
        if approve {
            let current_revision: i64 = conn
                .query_row(
                    "SELECT revision FROM repo_playbooks WHERE repo = ?1",
                    params![proposal.repo],
                    |row| row.get(0),
                )
                .optional()?
                .unwrap_or(0);
            if current_revision != proposal.base_revision {
                return Err(StoreError::Conflict(format!(
                    "proposal is stale: base revision {}, current {current_revision}",
                    proposal.base_revision
                )));
            }
            let revision = current_revision + 1;
            conn.execute(
                "INSERT INTO repo_playbooks
                 (repo, body, revision, updated_by_kind, updated_by_id, updated_at)
                 VALUES (?1, ?2, ?3, 'human', ?4, ?5)
                 ON CONFLICT(repo) DO UPDATE SET
                    body = excluded.body,
                    revision = excluded.revision,
                    updated_by_kind = excluded.updated_by_kind,
                    updated_by_id = excluded.updated_by_id,
                    updated_at = excluded.updated_at",
                params![proposal.repo, proposal.body, revision, decided_by, now],
            )?;
            conn.execute(
                "INSERT INTO repo_playbook_versions
                 (id, repo, revision, body, author_kind, author_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, 'human', ?5, ?6)",
                params![
                    format!("pbv_{}", Uuid::new_v4().simple()),
                    proposal.repo,
                    revision,
                    proposal.body,
                    decided_by,
                    now
                ],
            )?;
            conn.execute(
                "DELETE FROM repo_playbook_versions
                 WHERE repo = ?1 AND id NOT IN (
                     SELECT id FROM repo_playbook_versions
                     WHERE repo = ?1 ORDER BY revision DESC LIMIT ?2
                 )",
                params![proposal.repo, PLAYBOOK_VERSIONS_KEPT],
            )?;
        }
        let status = if approve { "approved" } else { "rejected" };
        conn.execute(
            "UPDATE repo_playbook_proposals
             SET status = ?1, decided_at = ?2, decided_by = ?3, decision_note = ?4
             WHERE id = ?5",
            params![status, now, decided_by, decision_note, id],
        )?;
        conn.query_row(
            "SELECT id, repo, body, base_revision, status, proposed_by_kind, proposed_by_id,
                    created_at, decided_at, decided_by, decision_note
             FROM repo_playbook_proposals WHERE id = ?1",
            params![id],
            map_repo_playbook_proposal,
        )
        .map_err(StoreError::from)
    }

    pub fn revert_repo_playbook(
        &self,
        repo: &str,
        revision: i64,
        decided_by: Option<&str>,
    ) -> Result<RepoPlaybook> {
        let body: String = {
            let conn = self.lock()?;
            conn.query_row(
                "SELECT body FROM repo_playbook_versions WHERE repo = ?1 AND revision = ?2",
                params![repo, revision],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| {
                StoreError::NotFound(format!("playbook revision {revision} for {repo}"))
            })?
        };
        let current = self
            .get_repo_playbook(repo)?
            .map(|playbook| playbook.revision)
            .unwrap_or(0);
        self.write_repo_playbook(repo, &body, current, "human", decided_by)
    }

    pub fn get_operator_session(&self, repo: &str) -> Result<Option<String>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT session_id FROM operator_sessions WHERE id = ?1",
            params![repo],
            |row| row.get(0),
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn set_operator_session(&self, repo: &str, session_id: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO operator_sessions (id, session_id, created_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET session_id = excluded.session_id,
                                          created_at = excluded.created_at",
            params![repo, session_id, now()],
        )?;
        Ok(())
    }

    pub fn clear_operator_session(&self, repo: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute("DELETE FROM operator_sessions WHERE id = ?1", params![repo])?;
        Ok(())
    }

    pub fn clear_all_operator_sessions(&self) -> Result<()> {
        let conn = self.lock()?;
        conn.execute("DELETE FROM operator_sessions", params![])?;
        Ok(())
    }

    /// Return the repository an operator session is bound to.
    pub fn operator_repo_for_session(&self, session_id: &str) -> Result<Option<String>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id FROM operator_sessions WHERE session_id = ?1 AND id != 'operator' LIMIT 1",
            params![session_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn is_operator_session(&self, session_id: &str) -> Result<bool> {
        let conn = self.lock()?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM operator_sessions WHERE session_id = ?1",
            params![session_id],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    /* ------------------------------------------------ web push subscriptions */

    /// Insert or refresh a Web Push subscription keyed by its endpoint URL.
    /// Re-subscribing the same device updates the keys in place instead of
    /// duplicating rows (the console may re-register after a key rotation).
    pub fn upsert_push_subscription(&self, input: NewPushSubscription) -> Result<PushSubscription> {
        let endpoint = input.endpoint.trim();
        if endpoint.is_empty() {
            return Err(StoreError::Invalid(
                "push subscription endpoint must not be empty".into(),
            ));
        }
        if endpoint.len() > MAX_PUSH_ENDPOINT_CHARS {
            return Err(StoreError::Invalid(format!(
                "push subscription endpoint exceeds {MAX_PUSH_ENDPOINT_CHARS} characters"
            )));
        }
        for (label, key) in [("p256dh", input.p256dh.trim()), ("auth", input.auth.trim())] {
            if key.is_empty() {
                return Err(StoreError::Invalid(format!(
                    "push subscription {label} key must not be empty"
                )));
            }
            if key.len() > MAX_PUSH_KEY_CHARS {
                return Err(StoreError::Invalid(format!(
                    "push subscription {label} key exceeds {MAX_PUSH_KEY_CHARS} characters"
                )));
            }
        }
        let now = now();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO push_subscriptions (endpoint, p256dh, auth, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?4)
             ON CONFLICT(endpoint) DO UPDATE SET
                 p256dh = excluded.p256dh,
                 auth = excluded.auth,
                 updated_at = excluded.updated_at",
            params![endpoint, input.p256dh.trim(), input.auth.trim(), now],
        )?;
        // SD-11 / v1 D-03: prune stale subscriptions on write — devices
        // rotate keys without unsubscribing, so endpoints (and their
        // plaintext push secrets) would otherwise accumulate forever. Drop
        // rows never refreshed within the retention window, then cap the
        // total, keeping the most recently updated.
        conn.execute(
            "DELETE FROM push_subscriptions WHERE updated_at <= ?1",
            params![retention_cutoff(PUSH_SUBSCRIPTION_RETENTION_DAYS)],
        )?;
        conn.execute(
            "DELETE FROM push_subscriptions
             WHERE endpoint NOT IN (
                 SELECT endpoint FROM push_subscriptions
                 ORDER BY updated_at DESC, created_at DESC LIMIT ?1
             )",
            params![PUSH_SUBSCRIPTION_MAX],
        )?;
        conn.query_row(
            "SELECT endpoint, p256dh, auth, created_at, updated_at
             FROM push_subscriptions WHERE endpoint = ?1",
            params![endpoint],
            |row| {
                Ok(PushSubscription {
                    endpoint: row.get(0)?,
                    p256dh: row.get(1)?,
                    auth: row.get(2)?,
                    created_at: row.get(3)?,
                    updated_at: row.get(4)?,
                })
            },
        )
        .map_err(StoreError::from)
    }

    /// List stored push subscriptions (oldest first), capped at `limit`.
    pub fn list_push_subscriptions(&self, limit: i64) -> Result<Vec<PushSubscription>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT endpoint, p256dh, auth, created_at, updated_at
             FROM push_subscriptions ORDER BY created_at ASC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![limit.max(1)], |row| {
            Ok(PushSubscription {
                endpoint: row.get(0)?,
                p256dh: row.get(1)?,
                auth: row.get(2)?,
                created_at: row.get(3)?,
                updated_at: row.get(4)?,
            })
        })?;
        let mut subscriptions = Vec::new();
        for row in rows {
            subscriptions.push(row?);
        }
        Ok(subscriptions)
    }

    /// Delete one subscription by endpoint. Returns whether a row was removed.
    pub fn delete_push_subscription(&self, endpoint: &str) -> Result<bool> {
        let conn = self.lock()?;
        let removed = conn.execute(
            "DELETE FROM push_subscriptions WHERE endpoint = ?1",
            params![endpoint.trim()],
        )?;
        Ok(removed > 0)
    }

    /// Delete every stored subscription (device teardown / console reset).
    pub fn delete_all_push_subscriptions(&self) -> Result<usize> {
        let conn = self.lock()?;
        let removed = conn.execute("DELETE FROM push_subscriptions", params![])?;
        Ok(removed)
    }

    /// SD-12: truncate the WAL after a checkpoint so sustained write load
    /// cannot leave the `-wal` companion growing without bound. Best-effort:
    /// returns `Ok(false)` when a reader blocks the checkpoint (call again on
    /// a later idle tick). Intended call site: the daemon's idle scheduler
    /// tick (wiring point for the auto-integrator).
    pub fn checkpoint_wal(&self) -> Result<bool> {
        let conn = self.lock()?;
        let (busy, _log, _checkpointed): (i64, i64, i64) =
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
        Ok(busy == 0)
    }

    /// SD-12: reclaim free pages and defragment the store file. Expensive;
    /// intended for an idle/maintenance tick or after bulk purges, not per
    /// operation. Cannot run inside a transaction (hence the plain conn).
    /// Wiring note for the auto-integrator: pair with [`Store::backup_to`]
    /// (or the documented file-copy procedure) in the maintenance path.
    pub fn vacuum(&self) -> Result<()> {
        let conn = self.lock()?;
        conn.execute_batch("VACUUM;")?;
        Ok(())
    }

    /// SD-12: consistent backup export. Copies the live database (including
    /// anything committed to the WAL) to `dest` via SQLite's `VACUUM INTO` —
    /// an atomic, self-contained, defragmented copy — so the destination is
    /// a crash-consistent store file. The only DB containing password hashes,
    /// session hashes, push secrets, and all agent history — back it up
    /// before migrating hosts.
    /// Wiring note for the auto-integrator: call on a maintenance tick or
    /// before host migration; pair with [`Store::vacuum`] after bulk purges.
    pub fn backup_to(&self, dest: &Path) -> Result<()> {
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = self.lock()?;
        // `VACUUM INTO` writes a consistent copy of the live database
        // (committed WAL content included) and refuses to overwrite an
        // existing file, so clear a stale destination first.
        let _ = std::fs::remove_file(dest);
        let dest_sql = dest.to_string_lossy().replace('\'', "''");
        conn.execute_batch(&format!("VACUUM INTO '{dest_sql}';"))?;
        // SD-11 / v1 D-02: the backup holds the same secrets; owner-only.
        #[cfg(unix)]
        set_store_file_perms(dest);
        Ok(())
    }
}

/// SD-11 / v1 D-02: owner-only perms for the store DB and its WAL/SHM
/// companions. Called best-effort from [`Store::open`]; missing companions
/// (e.g. in-memory or checkpointed databases) are skipped silently.
#[cfg(unix)]
fn set_store_file_perms(db_path: &Path) {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;
    for suffix in ["", "-wal", "-shm"] {
        let name = if suffix.is_empty() {
            db_path.to_path_buf()
        } else {
            let mut os = db_path.as_os_str().to_os_string();
            os.push(suffix);
            std::path::PathBuf::from(os)
        };
        let _ = std::fs::set_permissions(&name, Permissions::from_mode(0o600));
    }
}

/// Current UTC timestamp: RFC3339, millisecond precision, `Z` suffix.
///
/// Successive calls are guaranteed to return strictly increasing values,
/// even when several rows are written within the same wall-clock
/// millisecond. That keeps `ORDER BY created_at` and "since this instant"
/// comparisons (e.g. [`Store::count_implementer_attempts`]) deterministic
/// instead of tie-broken by identical timestamps.
///
/// Public so callers that watermark "since this instant" comparisons against
/// stored rows (e.g. the scheduler's nudge logic) share the same monotonic
/// clock and cannot collide with a row timestamp written in the same
/// wall-clock millisecond.
pub fn now() -> String {
    use std::sync::atomic::{AtomicI64, Ordering};
    static LAST_MILLIS: AtomicI64 = AtomicI64::new(0);
    let wall = Utc::now().timestamp_millis();
    let millis = loop {
        let prev = LAST_MILLIS.load(Ordering::Acquire);
        let candidate = wall.max(prev.saturating_add(1));
        match LAST_MILLIS.compare_exchange_weak(
            prev,
            candidate,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break candidate,
            Err(_) => continue,
        }
    };
    DateTime::from_timestamp_millis(millis)
        .map(|at| at.to_rfc3339_opts(SecondsFormat::Millis, true))
        .unwrap_or_else(|| Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true))
}

/// Normalize an arbitrary string (an operator-supplied name, or a goal)
/// into a git-style slug: trimmed, lower-cased, whitespace collapsed to
/// `-`, characters outside `[a-z0-9._-]` dropped, repeated dashes collapsed,
/// and leading/trailing separators stripped. `None` when nothing usable is
/// left.
fn normalize_run_name(raw: &str) -> Option<String> {
    let mut slug = String::new();
    let mut last_was_separator = true; // strips leading separators
    for ch in raw.chars() {
        // Unicode-aware slug: letters and digits from any script are kept
        // (case-folded); every other character — whitespace, slashes,
        // punctuation, emoji — becomes a word separator so words never
        // merge across a boundary ("settings/preferences" ->
        // "settings-preferences", "café-优先级" keeps its accents and CJK).
        let kept = if ch.is_alphanumeric() {
            Some(ch.to_lowercase().next().unwrap_or(ch))
        } else if matches!(ch, '.' | '_' | '-') {
            Some(ch)
        } else {
            None
        };
        match kept {
            Some(ch) if ch == '-' => {
                // A literal hyphen acts as a word separator: collapse runs
                // of them instead of emitting "a--b".
                if !slug.is_empty() && !last_was_separator {
                    slug.push('-');
                    last_was_separator = true;
                }
            }
            Some(ch) => {
                last_was_separator = false;
                slug.push(ch);
            }
            None => {
                if !slug.is_empty() && !last_was_separator {
                    slug.push('-');
                    last_was_separator = true;
                }
            }
        }
    }
    while slug.ends_with('-') || slug.ends_with('.') || slug.ends_with('_') {
        slug.pop();
    }
    if slug.is_empty() {
        None
    } else {
        Some(slug)
    }
}

/// Resolve the name persisted for a new run: the normalized operator-
/// supplied name, or a slug derived from the goal when none is given. The
/// name is de-duplicated within the repo because it becomes part of the
/// run's git branch names (`kongchi/<name>/…`); a taken name gets a
/// `-2`, `-3`, … suffix.
fn resolve_run_name(
    conn: &Connection,
    repo: &str,
    supplied: Option<&str>,
    goal: &str,
    id: &str,
) -> Result<String> {
    // Leave room for the longest de-dup suffix (`-99`, or a short random
    // one) while keeping the base within MAX_RUN_NAME_CHARS.
    let base = supplied
        .and_then(normalize_run_name)
        .or_else(|| normalize_run_name(goal))
        .unwrap_or_else(|| format!("run-{}", &id[4..12]));
    let base = truncate_run_name(&base, MAX_RUN_NAME_CHARS - 5);
    for suffix in std::iter::once(String::new()).chain((2..=99).map(|n| format!("-{n}"))) {
        let candidate = format!("{base}{suffix}");
        if !run_name_taken(conn, repo, &candidate)? {
            return Ok(candidate);
        }
    }
    // Vanishingly unlikely: 99 names already taken in this repo.
    Ok(format!(
        "{base}-{}",
        &Uuid::new_v4().simple().to_string()[..4]
    ))
}

/// Resolve the name persisted for a new task: the normalized operator-
/// supplied name, or a slug derived from the title when none is given. The
/// name is de-duplicated within the run because it becomes part of the
/// task's git branch names (`kongchi/<run>/<name>`); a taken name gets a
/// `-2`, `-3`, … suffix. The bare `resolve`/`landcheck` slugs are reserved
/// for the scratch branches the daemon creates in the run's namespace.
fn resolve_task_name(
    conn: &Connection,
    run_id: &str,
    supplied: Option<&str>,
    title: &str,
    id: &str,
) -> Result<String> {
    // Leave room for the longest de-dup suffix (`-99`, or a short random
    // one) while keeping the base within MAX_TASK_NAME_CHARS.
    let base = supplied
        .and_then(normalize_run_name)
        .or_else(|| normalize_run_name(title))
        .unwrap_or_else(|| format!("task-{}", &id[4..12]));
    let base = truncate_run_name(&base, MAX_TASK_NAME_CHARS - 5);
    for suffix in std::iter::once(String::new()).chain((2..=99).map(|n| format!("-{n}"))) {
        let candidate = format!("{base}{suffix}");
        if !task_name_taken(conn, run_id, &candidate)? {
            return Ok(candidate);
        }
    }
    // Vanishingly unlikely: 99 names already taken in this run.
    Ok(format!(
        "{base}-{}",
        &Uuid::new_v4().simple().to_string()[..4]
    ))
}

/// Whether the name is already taken by another task in the same run, or is
/// one of the reserved branch-leaf names the daemon uses in the run's
/// namespace (`integration`, `resolve`, `landcheck`). The name becomes part
/// of git branch names, so it must be unique there.
fn task_name_taken(conn: &Connection, run_id: &str, name: &str) -> Result<bool> {
    if matches!(name, "integration" | "resolve" | "landcheck") {
        return Ok(true);
    }
    let taken: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM tasks WHERE run_id = ?1 AND name = ?2)",
        params![run_id, name],
        |row| row.get(0),
    )?;
    Ok(taken)
}

/// Truncate a slug (run or task name) to `budget` characters, ideally at a
/// `-` boundary, so slugs do not end mid-word.
fn truncate_run_name(name: &str, budget: usize) -> String {
    if name.chars().count() <= budget {
        return name.to_owned();
    }
    let mut truncated: String = name.chars().take(budget).collect();
    // When the budget cuts mid-word (the next original character continues
    // the word), prefer ending at the last `-`. `_` and `.` continue words
    // in a slug (normalize_run_name keeps them), so a cut before them is
    // mid-token too: "…-task-tsk_abc" must not stop at "…-task-tsk".
    let mid_word = name
        .chars()
        .nth(budget)
        .is_some_and(|ch| ch.is_alphanumeric() || matches!(ch, '_' | '.'));
    if mid_word {
        if let Some(cut) = truncated.rfind('-') {
            if cut > 0 {
                truncated.truncate(cut);
            }
        }
    }
    while truncated.ends_with('-') || truncated.ends_with('.') || truncated.ends_with('_') {
        truncated.pop();
    }
    truncated
}

/// Whether the name is already taken by another run in the same repo, or is
/// the reserved `run` namespace word (legacy integration branches live at
/// `kongchi/run/<slug>`, so a run named `run` would collide with them and
/// defeat branch parsing). The name becomes part of git branch names, so it
/// must be unique there.
fn run_name_taken(conn: &Connection, repo: &str, name: &str) -> Result<bool> {
    if name == "run" {
        return Ok(true);
    }
    let taken: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM runs WHERE repo = ?1 AND name = ?2)",
        params![repo, name],
        |row| row.get(0),
    )?;
    Ok(taken)
}

fn ensure_column(conn: &Connection, table: &str, column: &str, definition: &str) -> Result<()> {
    let mut statement = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let names: Vec<String> = statement
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<std::result::Result<_, _>>()?;
    if !names.iter().any(|name| name == column) {
        conn.execute_batch(&format!(
            "ALTER TABLE {table} ADD COLUMN {column} {definition}"
        ))?;
    }
    Ok(())
}

fn map_run(row: &rusqlite::Row<'_>) -> rusqlite::Result<Run> {
    Ok(Run {
        id: row.get(0)?,
        goal: row.get(1)?,
        name: row.get(2)?,
        repo: row.get(3)?,
        base_branch: row.get(4)?,
        base_sha: row.get(5)?,
        state: row.get(6)?,
        mode: row.get(7)?,
        plan_approved_at: row.get(8)?,
        ends_at: row.get(9)?,
        landing_mode: row.get(10)?,
        budget_usd: row.get(11)?,
        spent_usd: row.get(12)?,
        created_at: row.get(13)?,
        updated_at: row.get(14)?,
    })
}

fn map_agent(row: &rusqlite::Row<'_>) -> rusqlite::Result<AgentSession> {
    Ok(AgentSession {
        id: row.get(0)?,
        task_id: row.get(1)?,
        role: row.get(2)?,
        session_id: row.get(3)?,
        host: row.get(4)?,
        state: row.get(5)?,
        created_at: row.get(6)?,
        ended_at: row.get(7)?,
    })
}

fn map_agent_context(row: &rusqlite::Row<'_>) -> rusqlite::Result<AgentContext> {
    let sections_json: String = row.get(6)?;
    Ok(AgentContext {
        id: row.get(0)?,
        agent_session_id: row.get(1)?,
        task_id: row.get(2)?,
        run_id: row.get(3)?,
        role: row.get(4)?,
        prompt: row.get(5)?,
        sections: serde_json::from_str::<Vec<AgentContextSection>>(&sections_json)
            .unwrap_or_default(),
        bytes: row.get::<_, i64>(7)?.max(0) as u64,
        estimated_tokens: row.get::<_, i64>(8)?.max(0) as u64,
        created_at: row.get(9)?,
    })
}

/// Clip a string to a character count without splitting UTF-8.
fn clip_chars(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_owned();
    }
    let end = value
        .char_indices()
        .nth(max_chars)
        .map(|(index, _)| index)
        .unwrap_or(value.len());
    format!("{}…", &value[..end])
}

/// Return a bounded window around the first case-insensitive match.
fn search_snippet(value: &str, query: &str, max_chars: usize) -> String {
    let lower = value.to_lowercase();
    let needle = query.to_lowercase();
    let Some(byte_index) = lower.find(&needle) else {
        return clip_chars(value, max_chars);
    };
    let match_char = lower[..byte_index].chars().count();
    let total = value.chars().count();
    let start = match_char.saturating_sub(max_chars / 3);
    let end = (start + max_chars).min(total);
    let mut snippet: String = value.chars().skip(start).take(end - start).collect();
    if start > 0 {
        snippet.insert(0, '…');
    }
    if end < total {
        snippet.push('…');
    }
    snippet
}

fn map_agent_transcript(row: &rusqlite::Row<'_>) -> rusqlite::Result<AgentTranscript> {
    let messages_json: String = row.get(5)?;
    Ok(AgentTranscript {
        id: row.get(0)?,
        agent_session_id: row.get(1)?,
        task_id: row.get(2)?,
        run_id: row.get(3)?,
        role: row.get(4)?,
        messages: serde_json::from_str(&messages_json).unwrap_or(serde_json::Value::Null),
        bytes: row.get::<_, i64>(6)?.max(0) as u64,
        created_at: row.get(7)?,
    })
}

/// Message-list shape shared by transcript search and incremental capture:
/// either a bare array, or an object wrapping the list under `data` (the
/// shape the OpenCode message endpoint returns).
fn transcript_entries(value: &serde_json::Value) -> &[serde_json::Value] {
    match value {
        serde_json::Value::Array(entries) => entries,
        serde_json::Value::Object(_) => value
            .get("data")
            .and_then(|data| data.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]),
        _ => &[],
    }
}

/// Append-only merge for incremental transcript captures. Keeps the entries
/// already stored and appends the incoming messages beyond that index,
/// refreshing the newest entry (an in-flight message can grow in place while
/// streaming without changing the message count). Returns `None` when the
/// capture adds nothing — same message count and an unchanged newest entry —
/// so the caller can skip the write. The merged stream keeps the stored
/// envelope: a bare array stays an array; an object keeps its other keys and
/// carries the list under `data`.
fn merge_transcript_stream(
    stored: &serde_json::Value,
    incoming: &serde_json::Value,
) -> Option<serde_json::Value> {
    let stored_entries = transcript_entries(stored);
    let incoming_entries = transcript_entries(incoming);
    let new_entries = if incoming_entries.len() > stored_entries.len() {
        &incoming_entries[stored_entries.len()..]
    } else {
        &[]
    };
    if new_entries.is_empty() && incoming_entries.last() == stored_entries.last() {
        return None;
    }
    let mut merged: Vec<serde_json::Value> = stored_entries.to_vec();
    merged.extend_from_slice(new_entries);
    if let (Some(last), Some(newest)) = (merged.last_mut(), incoming_entries.last()) {
        *last = newest.clone();
    }
    let merged = serde_json::Value::Array(merged);
    Some(match stored {
        serde_json::Value::Object(map) => {
            let mut object = map.clone();
            object.insert("data".to_string(), merged);
            serde_json::Value::Object(object)
        }
        _ => merged,
    })
}

/// Flatten an OpenCode message stream into one searchable string. Handles a
/// bare array of entries and the `{cursor, data}` wrapper; each entry
/// contributes its `content` part texts plus any direct `text` field. Events
/// without text contribute nothing.
fn transcript_text(messages: &serde_json::Value) -> String {
    let mut out = String::new();
    let push = |out: &mut String, text: &str| {
        let text = text.trim();
        if text.is_empty() {
            return;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(text);
    };
    let entries = transcript_entries(messages);
    for entry in entries {
        if let Some(parts) = entry.get("content").and_then(|content| content.as_array()) {
            for part in parts {
                if let Some(text) = part.get("text").and_then(|text| text.as_str()) {
                    push(&mut out, text);
                }
            }
        }
        if let Some(text) = entry.get("text").and_then(|text| text.as_str()) {
            push(&mut out, text);
        }
    }
    out
}

/// Build a bounded excerpt of the transcript text around `first_pos` (the
/// byte offset of the first matched query word), or the head of the text when
/// there is no match position.
fn transcript_excerpt(text: &str, first_pos: Option<usize>, max_chars: usize) -> String {
    if text.is_empty() {
        return String::new();
    }
    let start = match first_pos {
        Some(pos) => floor_char_boundary(text, pos.saturating_sub(max_chars / 4)),
        None => 0,
    };
    let end = floor_char_boundary(text, (start + max_chars).min(text.len()));
    let mut excerpt = text[start..end].trim().to_string();
    if end < text.len() {
        excerpt.push('…');
    }
    excerpt
}

/// The largest index `i <= s.len()` for which `s.get(..i)` is valid UTF-8.
fn floor_char_boundary(s: &str, i: usize) -> usize {
    let mut i = i.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// One transcript search result: who said it, when, and the matched excerpt.
fn transcript_match(
    session: AgentTranscript,
    text: &str,
    first_pos: Option<usize>,
) -> TranscriptMatch {
    TranscriptMatch {
        agent_session_id: session.agent_session_id,
        role: session.role,
        task_id: session.task_id,
        created_at: session.created_at,
        excerpt: transcript_excerpt(text, first_pos, TRANSCRIPT_EXCERPT_MAX_CHARS),
    }
}

fn map_nix_env(row: &rusqlite::Row<'_>) -> rusqlite::Result<NixEnv> {
    let packages_json: String = row.get(5)?;
    let env_json: String = row.get(6)?;
    Ok(NixEnv {
        hash: row.get(0)?,
        kind: row.get(1)?,
        repo: row.get(2)?,
        source_sha: row.get(3)?,
        source_hash: row.get(4)?,
        packages: serde_json::from_str(&packages_json).unwrap_or_default(),
        env: serde_json::from_str(&env_json).unwrap_or_default(),
        env_file: row.get(7)?,
        store_path: row.get(8)?,
        state: row.get(9)?,
        error: row.get(10)?,
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
    })
}

fn map_console_user(row: &rusqlite::Row<'_>) -> rusqlite::Result<ConsoleUser> {
    Ok(ConsoleUser {
        id: row.get(0)?,
        name: row.get(1)?,
        color: row.get(2)?,
        is_admin: row.get::<_, i64>(3)? != 0,
        disabled: row.get::<_, i64>(4)? != 0,
        created_at: row.get(5)?,
        updated_at: row.get(6)?,
    })
}

fn map_console_user_write_error(error: rusqlite::Error) -> StoreError {
    match &error {
        rusqlite::Error::SqliteFailure(_, Some(message))
            if message.to_ascii_lowercase().contains("unique") =>
        {
            StoreError::Conflict("that user name is already in use".into())
        }
        _ => StoreError::from(error),
    }
}

fn map_repo_devshell(row: &rusqlite::Row<'_>) -> rusqlite::Result<RepoDevshell> {
    Ok(RepoDevshell {
        repo: row.get(0)?,
        source_hash: row.get(1)?,
        source_sha: row.get(2)?,
        files: row.get(3)?,
        status: row.get(4)?,
        env_hash: row.get(5)?,
        error: row.get(6)?,
        requested_at: row.get(7)?,
        approved_by: row.get(8)?,
        approved_at: row.get(9)?,
        rejected_by: row.get(10)?,
        rejected_at: row.get(11)?,
        updated_at: row.get(12)?,
    })
}

fn map_repo_dep_approval(row: &rusqlite::Row<'_>) -> rusqlite::Result<RepoDepApproval> {
    Ok(RepoDepApproval {
        repo: row.get(0)?,
        source_hash: row.get(1)?,
        source_sha: row.get(2)?,
        diff: row.get(3)?,
        status: row.get(4)?,
        requested_at: row.get(5)?,
        approved_by: row.get(6)?,
        approved_at: row.get(7)?,
        rejected_by: row.get(8)?,
        rejected_at: row.get(9)?,
        updated_at: row.get(10)?,
    })
}

fn map_broker_request(row: &rusqlite::Row<'_>) -> rusqlite::Result<BrokerRequest> {
    Ok(BrokerRequest {
        id: row.get(0)?,
        host: row.get(1)?,
        provider: row.get(2)?,
        model: row.get(3)?,
        status: row.get(4)?,
        latency_ms: row.get(5)?,
        created_at: row.get(6)?,
    })
}

fn map_merge_conflict(row: &rusqlite::Row<'_>) -> rusqlite::Result<MergeConflict> {
    let files: String = row.get(6)?;
    Ok(MergeConflict {
        id: row.get(0)?,
        run_id: row.get(1)?,
        task_id: row.get(2)?,
        resolution_task_id: row.get(3)?,
        run_head: row.get(4)?,
        task_head: row.get(5)?,
        files: serde_json::from_str(&files).unwrap_or_default(),
        status: row.get(7)?,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
    })
}

fn map_broker_lease(row: &rusqlite::Row<'_>) -> rusqlite::Result<BrokerLease> {
    Ok(BrokerLease {
        id: row.get(0)?,
        host: row.get(1)?,
        run_id: row.get(2)?,
        task_id: row.get(3)?,
        issued_at: row.get(4)?,
        expires_at: row.get(5)?,
        revoked_at: row.get(6)?,
    })
}

fn map_message(row: &rusqlite::Row<'_>) -> rusqlite::Result<AgentMessage> {
    Ok(AgentMessage {
        id: row.get(0)?,
        run_id: row.get(1)?,
        from_task_id: row.get(2)?,
        from_session_id: row.get(3)?,
        to_task_id: row.get(4)?,
        kind: row.get(5)?,
        body: row.get(6)?,
        created_at: row.get(7)?,
        read_at: row.get(8)?,
        from_operator: row.get::<_, i64>(9)? != 0,
    })
}

fn map_operator_message(row: &rusqlite::Row<'_>) -> rusqlite::Result<OperatorMessage> {
    let data: Option<String> = row.get(7)?;
    Ok(OperatorMessage {
        id: row.get(0)?,
        repo: row.get(1)?,
        run_id: row.get(2)?,
        task_id: row.get(3)?,
        session_id: row.get(4)?,
        kind: row.get(5)?,
        body: row.get(6)?,
        data: data.and_then(|value| serde_json::from_str(&value).ok()),
        created_at: row.get(8)?,
        read_at: row.get(9)?,
        reply: row.get(10)?,
    })
}

fn map_user_message(row: &rusqlite::Row<'_>) -> rusqlite::Result<UserMessage> {
    // questions/answers are stored as JSON text; a NULL (or unparseable)
    // value degrades to "no questions" / "unanswered" rather than failing the
    // whole read, so a malformed row never blocks the inbox.
    let questions: Option<String> = row.get(9)?;
    let answers: Option<String> = row.get(10)?;
    Ok(UserMessage {
        id: row.get(0)?,
        repo: row.get(1)?,
        run_id: row.get(2)?,
        task_id: row.get(3)?,
        title: row.get(4)?,
        body: row.get(5)?,
        questions: questions
            .and_then(|value| serde_json::from_str::<Vec<MessageQuestion>>(&value).ok())
            .unwrap_or_default(),
        answers: answers.and_then(|value| serde_json::from_str(&value).ok()),
        created_at: row.get(6)?,
        read_at: row.get(7)?,
        notified_at: row.get(8)?,
    })
}

fn map_evidence(row: &rusqlite::Row<'_>) -> rusqlite::Result<Evidence> {
    let attestation_json: String = row.get(11)?;
    Ok(Evidence {
        id: row.get(0)?,
        task_id: row.get(1)?,
        changeset_id: row.get(2)?,
        kind: row.get(3)?,
        name: row.get(4)?,
        command: row.get(5)?,
        cwd: row.get(6)?,
        exit_code: row.get(7)?,
        duration_ms: row.get(8)?,
        output_sha256: row.get(9)?,
        output_tail: row.get(10)?,
        attestation: serde_json::from_str(&attestation_json).unwrap_or_default(),
        created_at: row.get(12)?,
    })
}

fn map_review(row: &rusqlite::Row<'_>) -> rusqlite::Result<Review> {
    let findings_json: String = row.get(8)?;
    Ok(Review {
        id: row.get(0)?,
        task_id: row.get(1)?,
        changeset_id: row.get(2)?,
        head_sha: row.get(3)?,
        reviewer: row.get(4)?,
        verdict: row.get(5)?,
        confidence: row.get(6)?,
        notes: row.get(7)?,
        findings: serde_json::from_str(&findings_json).unwrap_or_default(),
        created_at: row.get(9)?,
    })
}

fn map_review_history(row: &rusqlite::Row<'_>) -> rusqlite::Result<ReviewHistory> {
    Ok(ReviewHistory {
        id: row.get(0)?,
        task_id: row.get(1)?,
        changeset_id: row.get(2)?,
        head_sha: row.get(3)?,
        reviewer: row.get(4)?,
        verdict: row.get(5)?,
        confidence: row.get(6)?,
        notes: row.get(7)?,
        findings_json: row.get(8)?,
        round: row.get(9)?,
        recorded_at: row.get(10)?,
    })
}

fn map_changeset(row: &rusqlite::Row<'_>) -> rusqlite::Result<ChangeSet> {
    let files_json: String = row.get(6)?;
    Ok(ChangeSet {
        id: row.get(0)?,
        task_id: row.get(1)?,
        base_sha: row.get(2)?,
        head_sha: row.get(3)?,
        summary: row.get(4)?,
        diff_sha256: row.get(5)?,
        files: serde_json::from_str(&files_json).unwrap_or_default(),
        created_at: row.get(7)?,
    })
}

fn map_repo_note(row: &rusqlite::Row<'_>) -> rusqlite::Result<RepoNote> {
    let tags: String = row.get(5)?;
    Ok(RepoNote {
        id: row.get(0)?,
        repo: row.get(1)?,
        path: row.get(2)?,
        title: row.get(3)?,
        body: row.get(4)?,
        tags: serde_json::from_str(&tags).unwrap_or_default(),
        pinned: row.get::<_, i64>(6)? != 0,
        author_kind: row.get(7)?,
        author_task_id: row.get(8)?,
        author_role: row.get(9)?,
        revision: row.get(10)?,
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
        deleted_at: row.get(13)?,
    })
}

fn map_repo_playbook(row: &rusqlite::Row<'_>) -> rusqlite::Result<RepoPlaybook> {
    Ok(RepoPlaybook {
        repo: row.get(0)?,
        body: row.get(1)?,
        revision: row.get(2)?,
        updated_by_kind: row.get(3)?,
        updated_by_id: row.get(4)?,
        updated_at: row.get(5)?,
    })
}

fn map_repo_playbook_version(row: &rusqlite::Row<'_>) -> rusqlite::Result<RepoPlaybookVersion> {
    Ok(RepoPlaybookVersion {
        id: row.get(0)?,
        repo: row.get(1)?,
        revision: row.get(2)?,
        body: row.get(3)?,
        author_kind: row.get(4)?,
        author_id: row.get(5)?,
        created_at: row.get(6)?,
    })
}

fn map_repo_playbook_proposal(row: &rusqlite::Row<'_>) -> rusqlite::Result<RepoPlaybookProposal> {
    Ok(RepoPlaybookProposal {
        id: row.get(0)?,
        repo: row.get(1)?,
        body: row.get(2)?,
        base_revision: row.get(3)?,
        status: row.get(4)?,
        proposed_by_kind: row.get(5)?,
        proposed_by_id: row.get(6)?,
        created_at: row.get(7)?,
        decided_at: row.get(8)?,
        decided_by: row.get(9)?,
        decision_note: row.get(10)?,
    })
}

fn map_worktree(row: &rusqlite::Row<'_>) -> rusqlite::Result<Worktree> {
    Ok(Worktree {
        id: row.get(0)?,
        task_id: row.get(1)?,
        path: row.get(2)?,
        branch: row.get(3)?,
        base_sha: row.get(4)?,
        head_sha: row.get(5)?,
        state: row.get(6)?,
        created_at: row.get(7)?,
    })
}

fn append_event(
    tx: &rusqlite::Transaction<'_>,
    run_id: Option<&str>,
    event_type: &str,
    payload: &serde_json::Value,
    created_at: &str,
) -> Result<()> {
    let mut payload = serde_json::to_string(payload)?;
    // SD-01: cap one payload's size. Oversized payloads are truncated on a
    // char boundary instead of failing the state transition that emitted
    // them: the lifecycle event stays recorded, only verbose detail is lost.
    if payload.len() > MAX_EVENT_PAYLOAD_BYTES {
        let mut end = MAX_EVENT_PAYLOAD_BYTES;
        while !payload.is_char_boundary(end) {
            end -= 1;
        }
        payload.truncate(end);
    }
    tx.execute(
        "INSERT INTO events (run_id, event_type, payload, created_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![run_id, event_type, payload, created_at],
    )?;
    // SD-01: retention cap on insert, ordered by the AUTOINCREMENT id (a
    // monotonic sequence, not a wall-clock string) so a long-lived database
    // cannot grow without bound on task churn.
    tx.execute(
        "DELETE FROM events WHERE id NOT IN (
             SELECT id FROM events ORDER BY id DESC LIMIT ?1
         )",
        params![EVENT_RETENTION],
    )?;
    Ok(())
}

fn map_task_failure_state(row: &rusqlite::Row<'_>) -> rusqlite::Result<TaskFailureState> {
    Ok(TaskFailureState {
        task_id: row.get(0)?,
        failure_class: row.get(1)?,
        fingerprint: row.get(2)?,
        streak: row.get(3)?,
        tripped: row.get::<_, i64>(4)? != 0,
        reason: row.get(5)?,
        last_at: row.get(6)?,
        updated_at: row.get(7)?,
    })
}

fn validate_task_glob(value: &str) -> Result<()> {
    let mut class_depth = 0i32;
    for ch in value.chars() {
        match ch {
            '[' => {
                if class_depth > 0 {
                    return Err(StoreError::Invalid(
                        "task scope glob has a nested character class".into(),
                    ));
                }
                class_depth += 1;
            }
            ']' => {
                if class_depth == 0 {
                    return Err(StoreError::Invalid(
                        "task scope glob has an unmatched ]".into(),
                    ));
                }
                class_depth -= 1;
            }
            '{' | '}' => {
                return Err(StoreError::Invalid(
                    "task scope glob does not support brace expansion; use * or ?".into(),
                ));
            }
            _ => {}
        }
    }
    if class_depth != 0 {
        return Err(StoreError::Invalid(
            "task scope glob has an unclosed [ character class".into(),
        ));
    }
    Ok(())
}

/// Canonical form for one task check command: trimmed, non-empty, and
/// bounded. `set_task_checks` calls this; the verification union re-trims
/// for safety, so a stray whitespace variant can never split one check
/// into two runs with different verdicts.
fn normalize_task_checks(checks: &[String]) -> Result<Vec<String>> {
    let mut normalized: Vec<String> = Vec::new();
    for raw in checks {
        let value = raw.trim();
        if value.is_empty() {
            return Err(StoreError::Invalid(
                "task check entries must not be empty".into(),
            ));
        }
        if value.chars().count() > MAX_TASK_CHECK_CHARS {
            return Err(StoreError::Invalid(format!(
                "task check {value:?} must be {MAX_TASK_CHECK_CHARS} characters or fewer"
            )));
        }
        if !normalized.iter().any(|existing| existing == value) {
            normalized.push(value.to_owned());
        }
    }
    if normalized.len() > MAX_TASK_CHECKS {
        return Err(StoreError::Invalid(format!(
            "task may list at most {MAX_TASK_CHECKS} checks"
        )));
    }
    if serde_json::to_string(&normalized)?.len() > MAX_TASK_CHECK_BYTES {
        return Err(StoreError::Invalid(format!(
            "task checks must be {MAX_TASK_CHECK_BYTES} bytes or smaller"
        )));
    }
    Ok(normalized)
}

fn normalize_task_files(files: &[String]) -> Result<Vec<String>> {
    let mut normalized: Vec<String> = Vec::new();
    for raw in files {
        let value = canonical_task_file(raw)?;
        if !normalized.contains(&value) {
            normalized.push(value);
        }
    }
    if normalized.len() > MAX_TASK_FILES {
        return Err(StoreError::Invalid(format!(
            "task scope may list at most {MAX_TASK_FILES} paths"
        )));
    }
    if serde_json::to_string(&normalized)?.len() > MAX_TASK_FILES_BYTES {
        return Err(StoreError::Invalid(format!(
            "task scope must be {MAX_TASK_FILES_BYTES} bytes or smaller"
        )));
    }
    Ok(normalized)
}

/// Canonical form for one task scope entry: forward slashes, no leading `./`,
/// no trailing `/`, no empty/`.`/`..` segments, relative only, validated glob,
/// and denied paths rejected. Create and edit both call this.
fn canonical_task_file(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StoreError::Invalid(
            "task scope entries must not be empty".into(),
        ));
    }
    let mut value = trimmed.replace('\\', "/");
    while value.contains("//") {
        value = value.replace("//", "/");
    }
    if value.starts_with('/') {
        return Err(StoreError::Invalid(format!(
            "task scope {value:?} must be relative"
        )));
    }
    let bytes = value.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(StoreError::Invalid(format!(
            "task scope {value:?} must be relative"
        )));
    }
    while let Some(rest) = value.strip_prefix("./") {
        value = rest.to_owned();
    }
    let value = value.trim_end_matches('/').to_owned();
    if value.is_empty() {
        return Err(StoreError::Invalid(
            "task scope entries must not be empty".into(),
        ));
    }
    if value.chars().count() > MAX_TASK_FILE_CHARS {
        return Err(StoreError::Invalid(format!(
            "task scope entries must be {MAX_TASK_FILE_CHARS} characters or fewer"
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(StoreError::Invalid(
            "task scope entries must not contain control characters".into(),
        ));
    }
    if value
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err(StoreError::Invalid(format!(
            "task scope {value:?} must not contain . or .. segments"
        )));
    }
    validate_task_glob(&value)?;
    let segments: Vec<&str> = value.split('/').collect();
    if segments
        .iter()
        .any(|segment| matches!(*segment, ".git" | ".kongchi"))
    {
        return Err(StoreError::Invalid(format!(
            "task scope {value:?} is always denied"
        )));
    }
    let basename = segments.last().copied().unwrap_or_default();
    if basename == ".env" || basename.starts_with(".env.") || basename.starts_with(".env*") {
        return Err(StoreError::Invalid(format!(
            "task scope {value:?} is always denied"
        )));
    }
    Ok(value)
}

/// Best-effort canonical form for rows written before the single normalizer.
/// Invalid legacy entries are preserved verbatim rather than dropped, so a
/// backfill never silently weakens an existing scope.
fn canonicalize_legacy_task_files(files: &[String]) -> Vec<String> {
    let mut normalized: Vec<String> = Vec::new();
    for raw in files {
        let value = canonical_task_file(raw).unwrap_or_else(|_| raw.trim().to_owned());
        if !value.is_empty() && !normalized.contains(&value) {
            normalized.push(value);
        }
    }
    normalized
}

/// Idempotent scope backfill: duplicate and legacy-separator rows are rewritten
/// to the canonical JSON form. Rows already canonical are untouched.
fn backfill_task_files(conn: &Connection) -> Result<()> {
    let updates = {
        let mut statement = conn.prepare("SELECT task_id, files_json FROM task_files")?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut updates = Vec::new();
        for row in rows {
            let (task_id, files_json) = row?;
            let Ok(files) = serde_json::from_str::<Vec<String>>(&files_json) else {
                continue;
            };
            let canonical = canonicalize_legacy_task_files(&files);
            if canonical != files {
                updates.push((task_id, canonical));
            }
        }
        updates
    };
    for (task_id, files) in updates {
        conn.execute(
            "UPDATE task_files SET files_json = ?1 WHERE task_id = ?2",
            params![serde_json::to_string(&files)?, task_id],
        )?;
    }
    Ok(())
}

fn scope_prefix(path: &str) -> &str {
    match path.find(['*', '?']) {
        Some(index) => &path[..index],
        None => path,
    }
}

fn task_files_overlap(left: &str, right: &str) -> bool {
    let left = left.trim_end_matches('/');
    let right = right.trim_end_matches('/');
    if left.contains(['*', '?']) || right.contains(['*', '?']) {
        let left_prefix = scope_prefix(left).trim_end_matches('/');
        let right_prefix = scope_prefix(right).trim_end_matches('/');
        if left_prefix.is_empty() || right_prefix.is_empty() {
            return false;
        }
        return left_prefix == right_prefix
            || left_prefix.starts_with(&format!("{right_prefix}/"))
            || right_prefix.starts_with(&format!("{left_prefix}/"));
    }
    left == right
        || left.starts_with(&format!("{right}/"))
        || right.starts_with(&format!("{left}/"))
}

/// A review finding can trigger an implementer retry only when it identifies
/// a concrete file inside the task's owned scope. Severity is not consulted:
/// two reviewers can label the same issue differently, and a minor in-scope
/// issue still gets the single bounded retry.
fn review_has_actionable_finding(scope: &[String], findings: &[Finding]) -> bool {
    findings.iter().any(|finding| {
        let Some(file) = finding
            .file
            .as_deref()
            .map(str::trim)
            .filter(|file| !file.is_empty())
        else {
            return false;
        };
        let Ok(file) = canonical_task_file(file) else {
            return false;
        };
        // A finding must name one file, not another glob.
        if file.contains(['*', '?', '[', ']']) {
            return false;
        }
        scope.iter().any(|entry| task_files_overlap(&file, entry))
    })
}

fn ensure_task_mutable(conn: &Connection, task_id: &str) -> Result<()> {
    let archived: bool = conn.query_row(
        "SELECT EXISTS(
             SELECT 1 FROM tasks t
             WHERE t.id = ?1
               AND (
                   EXISTS (SELECT 1 FROM archived_tasks a WHERE a.task_id = t.id)
                   OR EXISTS (SELECT 1 FROM archived_runs a WHERE a.run_id = t.run_id)
               )
         )",
        params![task_id],
        |row| row.get(0),
    )?;
    if archived {
        return Err(StoreError::Conflict(format!("task {task_id} is archived")));
    }
    Ok(())
}

fn ensure_run_mutable(conn: &Connection, run_id: &str) -> Result<()> {
    let archived: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM archived_runs a WHERE a.run_id = ?1)",
        params![run_id],
        |row| row.get(0),
    )?;
    if archived {
        return Err(StoreError::Conflict(format!("run {run_id} is archived")));
    }
    Ok(())
}

fn usage_events_query(
    conn: &Connection,
    run_id: Option<&str>,
    since: Option<&str>,
    repo: Option<&str>,
    limit: i64,
    include_archived: bool,
) -> Result<Vec<UsageEvent>> {
    // Select the newest `limit` matching rows, then re-sort ascending for
    // stable aggregation. With archive-inclusive reads the union of archived
    // and live rows can exceed the retention cap, so an ascending LIMIT would
    // silently drop the newest live events.
    let mut statement = conn.prepare(
        "SELECT id, at, run_id, task_id, kind, event_json, created_at,
                archived_at, archived_by
         FROM (
             SELECT e.id, e.at, e.run_id, e.task_id, e.kind, e.event_json,
                    e.created_at, e.archived_at, e.archived_by
             FROM usage_events e
             LEFT JOIN runs r ON r.id = e.run_id
             WHERE (?1 IS NULL OR e.run_id = ?1)
               AND (?2 IS NULL OR julianday(e.at) >= julianday(?2))
               AND (?3 IS NULL OR r.repo = ?3)
               AND (?5 = 1 OR (
                   e.archived_at IS NULL
                   AND NOT EXISTS (
                       SELECT 1 FROM archived_runs a WHERE a.run_id = e.run_id
                   )
               ))
             ORDER BY e.id DESC
             LIMIT ?4
         )
         ORDER BY id ASC",
    )?;
    let rows = statement.query_map(
        params![run_id, since, repo, limit, include_archived as i64],
        map_usage_event,
    )?;
    rows.collect::<std::result::Result<Vec<_>, _>>()
        .map_err(StoreError::from)
}

fn aggregate_usage<'a, I>(events: I) -> UsageTotals
where
    I: IntoIterator<Item = &'a UsageEvent>,
{
    let mut totals = UsageTotals::default();
    let mut abandoned: std::collections::HashSet<(Option<String>, Option<String>)> =
        std::collections::HashSet::new();
    for event in events {
        totals.events += 1;
        match event.kind.as_str() {
            telemetry_kinds::PROMPT_SIZE => {
                totals.prompt_bytes += usage_i64(event, "bytes");
                totals.prompt_tokens_estimated += usage_i64(event, "estimated_tokens");
            }
            telemetry_kinds::TASK_TITLE_LENGTH => {
                totals.task_title_events += 1;
                totals.task_title_max_length =
                    totals.task_title_max_length.max(usage_i64(event, "length"));
            }
            telemetry_kinds::NOTES_USAGE => {
                totals.notes_injected += usage_i64(event, "notes");
                totals.notes_bytes += usage_i64(event, "bytes");
                totals.plan_notes += usage_i64(event, "plan_notes");
                totals.spec_notes += usage_i64(event, "spec_notes");
                totals.handoff_notes += usage_i64(event, "handoff_notes");
            }
            telemetry_kinds::SCOPE_WAIT => {
                let waited = usage_i64(event, "waited_ms");
                totals.scope_wait_ms += waited;
                totals.scope_wait_max_ms = totals.scope_wait_max_ms.max(waited);
            }
            telemetry_kinds::ABANDONED_SPEND => {
                let key = (event.run_id.clone(), event.task_id.clone());
                if abandoned.insert(key) {
                    totals.abandoned_micros_usd += usage_i64(event, "micros_usd");
                }
            }
            telemetry_kinds::REVIEW_CHURN => {
                // The first review of a changeset has no previous verdict;
                // it is not a verdict change (matches `review_churn`).
                let previous =
                    usage_str(event, "previous_verdict").filter(|value| !value.is_empty());
                let verdict = usage_str(event, "verdict").unwrap_or("");
                if previous.is_some_and(|previous| previous != verdict) {
                    totals.review_verdict_changes += 1;
                }
                if verdict == review_verdicts::REQUEST_CHANGES {
                    totals.review_changes_requested += 1;
                }
            }
            _ => {}
        }
    }
    totals
}

fn group_usage_runs(events: &[UsageEvent], limit: usize) -> Vec<UsageRunSummary> {
    let mut groups: std::collections::BTreeMap<String, Vec<&UsageEvent>> =
        std::collections::BTreeMap::new();
    for event in events {
        if let Some(run_id) = &event.run_id {
            groups.entry(run_id.clone()).or_default().push(event);
        }
    }
    let mut runs: Vec<(i64, UsageRunSummary)> = groups
        .into_iter()
        .map(|(run_id, group)| {
            let last_id = group.last().map(|event| event.id).unwrap_or(0);
            (
                last_id,
                UsageRunSummary {
                    run_id,
                    usage: aggregate_usage(group),
                },
            )
        })
        .collect();
    runs.sort_by(|left, right| {
        right
            .0
            .cmp(&left.0)
            .then_with(|| left.1.run_id.cmp(&right.1.run_id))
    });
    runs.into_iter().take(limit).map(|(_, run)| run).collect()
}

fn usage_field<'a>(event: &'a UsageEvent, key: &str) -> Option<&'a serde_json::Value> {
    let value = &event.event;
    value
        .get(key)
        .or_else(|| value.get("fields").and_then(|fields| fields.get(key)))
        .or_else(|| value.get("kind").and_then(|kind| kind.get(key)))
        .or_else(|| {
            let kind = value.get("kind")?.as_object()?;
            if kind.len() == 1 {
                kind.values().next()?.get(key)
            } else {
                None
            }
        })
}

fn usage_i64(event: &UsageEvent, key: &str) -> i64 {
    usage_field(event, key)
        .map(|value| {
            value
                .as_i64()
                .or_else(|| {
                    value
                        .as_u64()
                        .map(|value| value.min(i64::MAX as u64) as i64)
                })
                .or_else(|| value.as_f64().map(|value| value.round() as i64))
                .unwrap_or(0)
        })
        .unwrap_or(0)
}

fn usage_str<'a>(event: &'a UsageEvent, key: &str) -> Option<&'a str> {
    usage_field(event, key).and_then(serde_json::Value::as_str)
}

fn optional_event_string(
    object: &serde_json::Map<String, serde_json::Value>,
    name: &str,
) -> Result<Option<String>> {
    match object.get(name) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(value)) => {
            let value = value.trim();
            if value.is_empty() {
                Err(StoreError::Invalid(format!(
                    "usage event {name} must not be empty"
                )))
            } else {
                Ok(Some(value.to_owned()))
            }
        }
        Some(_) => Err(StoreError::Invalid(format!(
            "usage event {name} must be a string"
        ))),
    }
}

fn telemetry_kind(event: &serde_json::Value) -> Option<&str> {
    match event.get("kind") {
        Some(serde_json::Value::String(value)) => Some(value.as_str()),
        Some(serde_json::Value::Object(object)) => object
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .or_else(|| {
                if object.len() == 1 {
                    object.keys().next().map(String::as_str)
                } else {
                    None
                }
            }),
        _ => None,
    }
}

fn map_usage_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<UsageEvent> {
    let event_json: String = row.get(5)?;
    Ok(UsageEvent {
        id: row.get(0)?,
        at: row.get(1)?,
        run_id: row.get(2)?,
        task_id: row.get(3)?,
        kind: row.get(4)?,
        event: serde_json::from_str(&event_json).unwrap_or(serde_json::Value::Null),
        created_at: row.get(6)?,
        archived_at: row.get(7)?,
        archived_by: row.get(8)?,
    })
}

fn map_task_dependency(row: &rusqlite::Row<'_>) -> rusqlite::Result<TaskDependency> {
    Ok(TaskDependency {
        task_id: row.get(0)?,
        depends_on_task_id: row.get(1)?,
        created_at: row.get(2)?,
    })
}

fn map_task_dispatch_state(row: &rusqlite::Row<'_>) -> rusqlite::Result<TaskDispatchState> {
    Ok(TaskDispatchState {
        task_id: row.get(0)?,
        attempts: row.get(1)?,
        error_class: row.get(2)?,
        reason: row.get(3)?,
        next_attempt_at: row.get(4)?,
        retryable: row.get(5)?,
        updated_at: row.get(6)?,
    })
}

fn map_reviewer_spend(row: &rusqlite::Row<'_>) -> rusqlite::Result<ReviewerSpend> {
    Ok(ReviewerSpend {
        run_id: row.get(0)?,
        budget_usd: row.get(1)?,
        spent_usd: row.get(2)?,
        updated_at: row.get(3)?,
    })
}

fn map_task(row: &rusqlite::Row<'_>) -> rusqlite::Result<Task> {
    Ok(Task {
        id: row.get(0)?,
        run_id: row.get(1)?,
        title: row.get(2)?,
        name: row.get(3)?,
        role: row.get(4)?,
        state: row.get(5)?,
        priority: row.get(6)?,
        budget_usd: row.get(7)?,
        spent_usd: row.get(8)?,
        created_at: row.get(9)?,
        updated_at: row.get(10)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{failure_classes, telemetry_kinds};

    #[test]
    fn risk_is_gone_from_the_schema_and_dropped_on_upgrade() {
        let store = Store::open_in_memory().unwrap();
        let has_risk = |table: &str| -> bool {
            let conn = store.lock().unwrap();
            let mut statement = conn
                .prepare(&format!("PRAGMA table_info({table})"))
                .unwrap();
            let names: Vec<String> = statement
                .query_map([], |row| row.get::<_, String>(1))
                .unwrap()
                .collect::<std::result::Result<Vec<_>, _>>()
                .unwrap();
            names.iter().any(|name| name == "risk")
        };
        // A fresh database never creates the risk column.
        assert!(!has_risk("runs"));
        assert!(!has_risk("tasks"));
        // An older database that still carries it gets the column dropped.
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(
                "ALTER TABLE runs ADD COLUMN risk TEXT NOT NULL DEFAULT 'medium';
                 ALTER TABLE tasks ADD COLUMN risk TEXT NOT NULL DEFAULT 'medium';",
            )
            .unwrap();
        }
        assert!(has_risk("runs"));
        assert!(has_risk("tasks"));
        {
            let conn = store.lock().unwrap();
            migrate_drop_risk(&conn).unwrap();
        }
        assert!(!has_risk("runs"));
        assert!(!has_risk("tasks"));
    }

    #[test]
    fn run_names_normalize_derive_and_de_duplicate() {
        let store = Store::open_in_memory().unwrap();
        // An explicit name normalizes to a git-style slug.
        let named = store
            .create_run(NewRun {
                name: Some("Dark Mode".into()),
                ..NewRun::new("ship dark mode", "/repo")
            })
            .unwrap();
        assert_eq!(named.name.as_deref(), Some("dark-mode"));
        // An absent name derives from the goal.
        let derived = store
            .create_run(NewRun::new("Fix the Login Bug!", "/repo"))
            .unwrap();
        assert_eq!(derived.name.as_deref(), Some("fix-the-login-bug"));
        // Names are unique per repo: the same goal in the same repo gets a
        // numeric suffix, while a different repo may reuse the name.
        let dup = store
            .create_run(NewRun::new("Fix the Login Bug!", "/repo"))
            .unwrap();
        assert_eq!(dup.name.as_deref(), Some("fix-the-login-bug-2"));
        let other_repo = store
            .create_run(NewRun::new("Fix the Login Bug!", "/other"))
            .unwrap();
        assert_eq!(other_repo.name.as_deref(), Some("fix-the-login-bug"));
        // The bare `run` namespace word is reserved: legacy integration
        // branches live at `kongchi/run/<slug>`.
        let reserved = store.create_run(NewRun::new("Run!", "/repo")).unwrap();
        assert_eq!(reserved.name.as_deref(), Some("run-2"));
    }

    #[test]
    fn run_name_helpers_slugify_and_truncate() {
        assert_eq!(
            normalize_run_name("  Fix THE Login Bug!! ").as_deref(),
            Some("fix-the-login-bug")
        );
        assert_eq!(
            normalize_run_name("v1.2_release").as_deref(),
            Some("v1.2_release")
        );
        assert_eq!(normalize_run_name("!!!"), None);
        assert_eq!(normalize_run_name(""), None);
        // Unicode-aware: letters and digits from any script are kept, and
        // every other character becomes a word separator so words never
        // merge across a boundary.
        assert_eq!(
            normalize_run_name("café-优先级").as_deref(),
            Some("café-优先级")
        );
        assert_eq!(
            normalize_run_name("settings/preferences").as_deref(),
            Some("settings-preferences")
        );
        assert_eq!(
            normalize_run_name("Ship it 🚀 fast").as_deref(),
            Some("ship-it-fast")
        );
        // Long names truncate at a word boundary, not mid-word.
        assert_eq!(
            truncate_run_name("fix-the-long-login-bug-name-here", 12),
            "fix-the-long"
        );
        assert_eq!(truncate_run_name("fix-the-login", 10), "fix-the");
        assert_eq!(
            truncate_run_name("abcdefghijklmnop", 64),
            "abcdefghijklmnop"
        );
        // A cut before `_` or `.` is mid-token too: the slug backs up to the
        // last `-` boundary instead of ending mid-word ("…-task-tsk_abc").
        assert_eq!(
            truncate_run_name("resolve-merge-conflict-for-task-tsk_abc123", 35),
            "resolve-merge-conflict-for-task"
        );
    }

    #[test]
    fn task_names_normalize_derive_and_de_duplicate() {
        let store = Store::open_in_memory().unwrap();
        let run = store.create_run(NewRun::new("name test", "/repo")).unwrap();
        let create = |name: Option<&str>, title: &str| {
            store
                .create_task(NewTask {
                    run_id: run.id.clone(),
                    title: title.into(),
                    name: name.map(str::to_owned),
                    role: "implementer".into(),
                    priority: 50,
                    budget_usd: 0.25,
                })
                .unwrap()
        };
        // An explicit name normalizes to a git-style slug.
        let named = create(Some("  Fix THE API Key!! "), "whatever");
        assert_eq!(named.name.as_deref(), Some("fix-the-api-key"));
        // An absent name derives from the title.
        let derived = create(None, "Add the login form");
        assert_eq!(derived.name.as_deref(), Some("add-the-login-form"));
        // Names are unique per run: a second task with the same title gets a
        // numeric suffix, while a different run may reuse the name.
        let dup = create(None, "Add the login form");
        assert_eq!(dup.name.as_deref(), Some("add-the-login-form-2"));
        let other_run = store.create_run(NewRun::new("other run", "/repo")).unwrap();
        let other = store
            .create_task(NewTask {
                run_id: other_run.id.clone(),
                title: "Add the login form".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 0.25,
            })
            .unwrap();
        assert_eq!(other.name.as_deref(), Some("add-the-login-form"));
        // The bare scratch-branch names stay reserved in the run's namespace.
        let reserved = create(None, "Resolve");
        assert_eq!(reserved.name.as_deref(), Some("resolve-2"));
        // The integration leaf is reserved too: a task named "Integration"
        // would otherwise collide with the run's integration branch.
        let reserved_leaf = create(None, "Integration");
        assert_eq!(reserved_leaf.name.as_deref(), Some("integration-2"));
    }

    #[test]
    fn task_file_scopes_validate_and_serialize_overlaps() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("scope test", "/repo"))
            .unwrap();
        let create = |title: &str, files: &[&str]| {
            let files: Vec<String> = files.iter().map(|file| (*file).to_owned()).collect();
            store.create_task_with_files(
                NewTask {
                    run_id: run.id.clone(),
                    title: title.into(),
                    name: None,
                    role: "implementer".into(),
                    priority: 50,
                    budget_usd: 0.2,
                },
                &files,
            )
        };
        let first = create("first", &["src/a.js"]).unwrap();
        assert_eq!(store.task_files(&first.id).unwrap(), vec!["src/a.js"]);
        std::thread::sleep(std::time::Duration::from_millis(2));
        let overlap = create("overlap", &["./src/a.js"]).unwrap();
        assert_eq!(store.task_files(&overlap.id).unwrap(), vec!["src/a.js"]);
        create("dir overlap", &["src/"]).unwrap();
        create("glob overlap", &["src/*.js"]).unwrap();
        create("disjoint", &["src/b.js"]).unwrap();
        create("empty scope", &[]).unwrap();

        // Draft tasks do not own the path yet.
        assert!(store.scope_blocker(&overlap.id).unwrap().is_none());

        store.update_task_state(&first.id, "ready").unwrap();
        store.update_task_state(&overlap.id, "ready").unwrap();
        let blocker = store.scope_blocker(&overlap.id).unwrap().unwrap();
        assert_eq!(blocker.id, first.id);
        assert!(store.scope_blocker(&first.id).unwrap().is_none());

        store.update_task_state(&first.id, "running").unwrap();
        let blocker = store.scope_blocker(&overlap.id).unwrap().unwrap();
        assert_eq!(blocker.id, first.id);

        // A blocked task is not making progress and must not deadlock the run.
        store.update_task_state(&first.id, "blocked").unwrap();
        assert!(store.scope_blocker(&overlap.id).unwrap().is_none());

        // Merging or cancelling releases the path.
        store.update_task_state(&first.id, "merged").unwrap();
        assert!(store.scope_blocker(&overlap.id).unwrap().is_none());

        let absolute = create("absolute", &["/etc/passwd"]).unwrap_err();
        assert!(absolute.to_string().contains("must be relative"));
        let parent = create("parent", &["src/../x"]).unwrap_err();
        assert!(parent
            .to_string()
            .contains("must not contain . or .. segments"));
        let denied = create("denied", &[".git/config"]).unwrap_err();
        assert!(denied.to_string().contains("always denied"));
        for denied_path in [
            "vendor/.git/config",
            "sub/.kongchi/repo.toml",
            "config/.env.local",
            "config/.env*",
        ] {
            let denied = create("nested denied", &[denied_path]).unwrap_err();
            assert!(
                denied.to_string().contains("always denied"),
                "{denied_path}: {denied}"
            );
        }
        let control = create("control", &["src/\u{7}"]).unwrap_err();
        assert!(control.to_string().contains("control characters"));
        let long_value = "a".repeat(257);
        let long = create("long", &[long_value.as_str()]).unwrap_err();
        assert!(long.to_string().contains("256 characters"));

        let architect = store
            .create_task_with_files(
                NewTask {
                    run_id: run.id.clone(),
                    title: "architect".into(),
                    name: None,
                    role: "architect".into(),
                    priority: 50,
                    budget_usd: 0.2,
                },
                &["src/a.js".into()],
            )
            .unwrap();
        assert!(store.task_files(&architect.id).unwrap().is_empty());
        let implementer = create("implementer claims it", &["src/a.js"]).unwrap();
        assert_eq!(store.task_files(&implementer.id).unwrap(), vec!["src/a.js"]);
    }

    #[test]
    fn set_task_checks_normalizes_replaces_and_clears() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("checks test", "/repo"))
            .unwrap();
        let task = store
            .create_task_with_files(
                NewTask {
                    run_id: run.id.clone(),
                    title: "checked task".into(),
                    name: None,
                    role: "implementer".into(),
                    priority: 50,
                    budget_usd: 0.2,
                },
                &["src/a.js".into()],
            )
            .unwrap();

        // Unset tasks carry no checks; verification falls back to the
        // repo's configured and autodetected checks.
        assert!(store.task_checks(&task.id).unwrap().is_empty());

        // Normalization trims and deduplicates exact matches only; a
        // scoped near-duplicate survives as its own check.
        let normalized = store
            .set_task_checks(
                &task.id,
                &[
                    "pytest".into(),
                    " cargo test --workspace ".into(),
                    "pytest".into(),
                    "pytest tests/".into(),
                ],
            )
            .unwrap();
        assert_eq!(
            normalized,
            vec![
                "pytest".to_string(),
                "cargo test --workspace".to_string(),
                "pytest tests/".to_string(),
            ]
        );
        assert_eq!(store.task_checks(&task.id).unwrap(), normalized);

        // Setting again replaces the previous list.
        store
            .set_task_checks(&task.id, &["go test ./...".into()])
            .unwrap();
        assert_eq!(store.task_checks(&task.id).unwrap(), vec!["go test ./..."]);

        // An empty list clears the checks.
        store.set_task_checks(&task.id, &[]).unwrap();
        assert!(store.task_checks(&task.id).unwrap().is_empty());

        let missing = store.set_task_checks("tsk_missing", &["pytest".into()]);
        assert!(matches!(missing, Err(StoreError::NotFound(_))));
    }

    #[test]
    fn set_task_checks_rejects_invalid_entries() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("checks validation", "/repo"))
            .unwrap();
        let task = store
            .create_task_with_files(
                NewTask {
                    run_id: run.id.clone(),
                    title: "validated task".into(),
                    name: None,
                    role: "implementer".into(),
                    priority: 50,
                    budget_usd: 0.2,
                },
                &[],
            )
            .unwrap();

        let empty = store.set_task_checks(&task.id, &["  ".into()]);
        assert!(empty.unwrap_err().to_string().contains("must not be empty"));

        let long = store.set_task_checks(
            &task.id,
            &[format!("pytest --kvm={}", "a".repeat(MAX_TASK_CHECK_CHARS))],
        );
        assert!(long
            .unwrap_err()
            .to_string()
            .contains(&MAX_TASK_CHECK_CHARS.to_string()));

        let many: Vec<String> = (0..=MAX_TASK_CHECKS)
            .map(|index| format!("make check-{index}"))
            .collect();
        let too_many = store.set_task_checks(&task.id, &many);
        assert!(too_many
            .unwrap_err()
            .to_string()
            .contains(&MAX_TASK_CHECKS.to_string()));

        // Few enough checks but over the total byte cap.
        let bulky: Vec<String> = (0..10)
            .map(|index| format!("make check-{}-{}", index, "x".repeat(450)))
            .collect();
        let bulky_error = store.set_task_checks(&task.id, &bulky);
        assert!(bulky_error
            .unwrap_err()
            .to_string()
            .contains(&MAX_TASK_CHECK_BYTES.to_string()));
    }

    #[test]
    fn creates_and_lists_runs() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("add rate limiting", "/repo"))
            .unwrap();
        assert!(run.id.starts_with("run_"));
        assert_eq!(run.state, "running");
        assert_eq!(run.mode, "auto");
        assert_eq!(store.count_runs().unwrap(), 1);
        assert_eq!(store.active_runs().unwrap().len(), 1);

        let fetched = store.get_run(&run.id).unwrap().unwrap();
        assert_eq!(fetched.goal, "add rate limiting");
        assert_eq!(store.list_runs().unwrap().len(), 1);
        assert!(store.list_tasks(&run.id).unwrap().is_empty());
        assert!(store.get_run("missing").unwrap().is_none());

        let task = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "add limiter".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 8.0,
            })
            .unwrap();
        assert!(task.id.starts_with("tsk_"));
        assert_eq!(task.state, "draft");
        assert_eq!(store.list_tasks(&run.id).unwrap().len(), 1);
        let ready = store.update_task_state(&task.id, "ready").unwrap();
        assert_eq!(ready.state, "ready");
        assert!(store.get_task("missing").unwrap().is_none());

        let worktree = store
            .create_worktree_record(
                &task.id,
                "/tmp/worktree",
                "kongchi/add-rate-limiting/add-limiter",
                Some("abc123"),
            )
            .unwrap();
        assert!(worktree.id.starts_with("wt_"));
        assert_eq!(worktree.state, "active");
        assert_eq!(
            store.get_worktree(&task.id).unwrap().unwrap().path,
            "/tmp/worktree"
        );
        assert_eq!(store.get_task(&task.id).unwrap().unwrap().state, "assigned");

        store.set_task_running(&task.id).unwrap();
        store
            .create_changeset(
                &task.id,
                "base",
                "head",
                "submitted work",
                "deadbeef",
                &["src/lib.rs".into()],
            )
            .unwrap();
        let changeset = store.get_changeset(&task.id).unwrap().unwrap();
        assert_eq!(changeset.head_sha, "head");
        assert_eq!(changeset.files, vec!["src/lib.rs"]);
        assert_eq!(
            store.get_task(&task.id).unwrap().unwrap().state,
            "submitted"
        );

        store
            .create_evidence(NewEvidence {
                task_id: task.id.clone(),
                changeset_id: None,
                kind: "check".into(),
                name: "cargo test".into(),
                command: Some("cargo test".into()),
                cwd: Some("/tmp".into()),
                exit_code: Some(0),
                duration_ms: Some(10),
                output_sha256: Some("abc".into()),
                output_tail: Some("ok".into()),
                attestation: serde_json::json!({ "landlock": "fully_enforced" }),
            })
            .unwrap();
        let evidence = store.list_evidence(&task.id).unwrap();
        assert_eq!(evidence.len(), 1);
        assert_eq!(
            evidence[0].changeset_id.as_deref(),
            Some(changeset.id.as_str())
        );

        let review = store
            .create_review(NewReview {
                task_id: task.id.clone(),
                head_sha: "head".into(),
                reviewer: "reviewer-1".into(),
                verdict: "approve".into(),
                confidence: 0.9,
                notes: Some("looks good".into()),
                findings: vec![],
            })
            .unwrap();
        assert_eq!(review.verdict, "approve");
        assert_eq!(store.list_reviews(&task.id).unwrap().len(), 1);
        assert_eq!(store.get_task(&task.id).unwrap().unwrap().state, "approved");

        let agent = store
            .create_agent_session(&task.id, "reviewer", "ses_test", Some("w0"))
            .unwrap();
        assert!(store.has_active_agent(&task.id, "reviewer").unwrap());
        assert_eq!(store.count_active_agents().unwrap(), 1);
        assert_eq!(store.list_agents(&task.id).unwrap().len(), 1);
        store
            .finish_agent_session(&agent.session_id, "completed")
            .unwrap();
        assert!(!store.has_active_agent(&task.id, "reviewer").unwrap());
        assert_eq!(store.count_active_agents().unwrap(), 0);
    }

    #[test]
    fn review_churn_count_tracks_request_changes_bounces() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("churn count", "/repo"))
            .unwrap();
        let task = create_scoped_task(&store, &run.id, "bounce a lot", &["src/lib.rs"]);
        // A fresh task has never bounced.
        assert_eq!(store.review_churn_count(&task.id).unwrap(), 0);
        // Two bounces across revisions, then an approval: only the
        // request_changes verdicts count.
        for (head, verdict) in [
            ("head-1", "request_changes"),
            ("head-2", "request_changes"),
            ("head-3", "approve"),
        ] {
            store
                .create_changeset(
                    &task.id,
                    "base",
                    head,
                    "revision",
                    "author",
                    &["src/lib.rs".into()],
                )
                .unwrap();
            store
                .create_review(NewReview {
                    task_id: task.id.clone(),
                    head_sha: head.into(),
                    reviewer: "reviewer".into(),
                    verdict: verdict.into(),
                    confidence: 0.8,
                    notes: None,
                    findings: vec![Finding {
                        severity: "minor".into(),
                        file: Some("src/lib.rs".into()),
                        line: Some(1),
                        title: "fix this".into(),
                        detail: None,
                        suggestion: None,
                        confidence: Some(0.8),
                    }],
                })
                .unwrap();
        }
        assert_eq!(store.review_churn_count(&task.id).unwrap(), 2);
    }

    #[test]
    fn review_churn_count_survives_resubmit_cleanup() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("churn survival", "/repo"))
            .unwrap();
        let task = create_scoped_task(&store, &run.id, "bounce then confirm", &["src/lib.rs"]);
        let changeset = store
            .create_changeset(
                &task.id,
                "base",
                "head-1",
                "revision",
                "author",
                &["src/lib.rs".into()],
            )
            .unwrap();
        store
            .create_review(NewReview {
                task_id: task.id.clone(),
                head_sha: "head-1".into(),
                reviewer: "reviewer".into(),
                verdict: "request_changes".into(),
                confidence: 0.8,
                notes: None,
                findings: vec![],
            })
            .unwrap();
        assert_eq!(store.review_churn_count(&task.id).unwrap(), 1);
        // The implementer confirms the intact worktree: the resubmit clears
        // the `reviews` rows for the head, but the bounce still counts.
        store
            .resubmit_changeset(&task.id, &changeset.id, "head-1")
            .unwrap();
        assert_eq!(store.review_churn_count(&task.id).unwrap(), 1);
    }

    #[test]
    fn review_history_survives_resubmit_cleanup() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("review history", "/repo"))
            .unwrap();
        let task = create_scoped_task(&store, &run.id, "trail", &["src/lib.rs"]);
        let changeset = store
            .create_changeset(
                &task.id,
                "base",
                "head-1",
                "work",
                "author",
                &["src/lib.rs".into()],
            )
            .unwrap();

        // First review of the head, then a resubmit clears the head's
        // reviews so verification and review run afresh.
        store
            .create_review(NewReview {
                task_id: task.id.clone(),
                head_sha: "head-1".into(),
                reviewer: "reviewer-1".into(),
                verdict: "approve".into(),
                confidence: 0.85,
                notes: None,
                findings: vec![],
            })
            .unwrap();
        store
            .resubmit_changeset(&task.id, &changeset.id, "head-1")
            .unwrap();
        assert_eq!(store.list_reviews(&task.id).unwrap().len(), 0);

        // The cleared verdicts live on in the append-only trail; later
        // rounds (including a review error) keep appending.
        store
            .create_review(NewReview {
                task_id: task.id.clone(),
                head_sha: "head-1".into(),
                reviewer: "reviewer-2".into(),
                verdict: "abstain".into(),
                confidence: 0.8,
                notes: None,
                findings: vec![],
            })
            .unwrap();
        store
            .record_review_error(&task.id, "head-1", "review_malformed", "not usable")
            .unwrap();

        let history = store.list_review_history(&task.id).unwrap();
        assert_eq!(history.len(), 3);
        assert_eq!(history[0].round, 1);
        assert_eq!(history[0].verdict, "approve");
        assert_eq!(history[1].round, 2);
        assert_eq!(history[1].verdict, "abstain");
        assert_eq!(history[2].round, 3);
        assert_eq!(history[2].verdict, "review_error");
        // The live reviews table keeps only the current rounds.
        assert_eq!(store.list_reviews(&task.id).unwrap().len(), 2);
    }

    #[test]
    fn low_confidence_approvals_go_to_a_human() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("confidence gating", "/repo"))
            .unwrap();
        let task = create_scoped_task(&store, &run.id, "gated", &["src/lib.rs"]);
        store
            .create_changeset(
                &task.id,
                "base",
                "head-1",
                "work",
                "author",
                &["src/lib.rs".into()],
            )
            .unwrap();
        // An unsure approval is not a full pass: a human decides.
        store
            .create_review_with_floor(
                NewReview {
                    task_id: task.id.clone(),
                    head_sha: "head-1".into(),
                    reviewer: "reviewer".into(),
                    verdict: "approve".into(),
                    confidence: 0.5,
                    notes: None,
                    findings: vec![],
                },
                0.7,
            )
            .unwrap();
        let gated = store.get_task(&task.id).unwrap().unwrap();
        assert_eq!(gated.state, "awaiting_human_merge");
        let dispatch = store.task_dispatch_state(&task.id).unwrap().unwrap();
        assert_eq!(dispatch.reason.as_deref(), Some("low_confidence_approval"));
        // A confident approval passes straight through.
        store
            .create_changeset(
                &task.id,
                "base",
                "head-2",
                "work",
                "author",
                &["src/lib.rs".into()],
            )
            .unwrap();
        store
            .create_review_with_floor(
                NewReview {
                    task_id: task.id.clone(),
                    head_sha: "head-2".into(),
                    reviewer: "reviewer".into(),
                    verdict: "approve".into(),
                    confidence: 0.9,
                    notes: None,
                    findings: vec![],
                },
                0.7,
            )
            .unwrap();
        let passed = store.get_task(&task.id).unwrap().unwrap();
        assert_eq!(passed.state, "approved");
    }

    #[test]
    fn request_changes_only_retries_for_an_in_scope_concrete_file() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("review gate", "/repo"))
            .unwrap();

        let in_scope = create_scoped_task(&store, &run.id, "in scope", &["src/a.js"]);
        store
            .create_changeset(
                &in_scope.id,
                "base",
                "head-in",
                "work",
                "author",
                &["src/a.js".into()],
            )
            .unwrap();
        store
            .create_review(NewReview {
                task_id: in_scope.id.clone(),
                head_sha: "head-in".into(),
                reviewer: "reviewer".into(),
                verdict: "request_changes".into(),
                confidence: 0.8,
                notes: None,
                findings: vec![Finding {
                    severity: "minor".into(),
                    file: Some("src/a.js".into()),
                    line: Some(1),
                    title: "fix this".into(),
                    detail: None,
                    suggestion: None,
                    confidence: Some(0.8),
                }],
            })
            .unwrap();
        assert_eq!(
            store.get_task(&in_scope.id).unwrap().unwrap().state,
            "changes_requested"
        );

        let out_of_scope = create_scoped_task(&store, &run.id, "out of scope", &["src/a.js"]);
        store
            .create_changeset(
                &out_of_scope.id,
                "base",
                "head-out",
                "work",
                "author",
                &["src/a.js".into()],
            )
            .unwrap();
        store
            .create_review(NewReview {
                task_id: out_of_scope.id.clone(),
                head_sha: "head-out".into(),
                reviewer: "reviewer".into(),
                verdict: "request_changes".into(),
                confidence: 0.8,
                notes: None,
                findings: vec![Finding {
                    severity: "blocker".into(),
                    file: Some("docs/readme.md".into()),
                    line: None,
                    title: "outside the task".into(),
                    detail: None,
                    suggestion: None,
                    confidence: Some(0.8),
                }],
            })
            .unwrap();
        let task = store.get_task(&out_of_scope.id).unwrap().unwrap();
        assert_eq!(task.state, "awaiting_human_merge");
        assert_eq!(
            store
                .task_dispatch_state(&out_of_scope.id)
                .unwrap()
                .unwrap()
                .reason
                .as_deref(),
            Some("review_no_actionable_finding")
        );

        let no_file = create_scoped_task(&store, &run.id, "no file", &["src/a.js"]);
        store
            .create_changeset(
                &no_file.id,
                "base",
                "head-none",
                "work",
                "author",
                &["src/a.js".into()],
            )
            .unwrap();
        store
            .create_review(NewReview {
                task_id: no_file.id.clone(),
                head_sha: "head-none".into(),
                reviewer: "reviewer".into(),
                verdict: "request_changes".into(),
                confidence: 0.8,
                notes: None,
                findings: vec![Finding {
                    severity: "major".into(),
                    file: None,
                    line: None,
                    title: "vague".into(),
                    detail: None,
                    suggestion: None,
                    confidence: Some(0.8),
                }],
            })
            .unwrap();
        assert_eq!(
            store.get_task(&no_file.id).unwrap().unwrap().state,
            "awaiting_human_merge"
        );

        let blocked = create_scoped_task(&store, &run.id, "blocked", &["src/a.js"]);
        store
            .create_changeset(
                &blocked.id,
                "base",
                "head-block",
                "work",
                "author",
                &["src/a.js".into()],
            )
            .unwrap();
        store
            .create_review(NewReview {
                task_id: blocked.id.clone(),
                head_sha: "head-block".into(),
                reviewer: "reviewer".into(),
                verdict: "block".into(),
                confidence: 1.0,
                notes: None,
                findings: vec![],
            })
            .unwrap();
        assert_eq!(
            store.get_task(&blocked.id).unwrap().unwrap().state,
            "blocked"
        );
    }

    #[test]
    fn review_retry_exhaustion_hands_the_task_to_a_human() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("retry budget", "/repo"))
            .unwrap();
        let task = create_scoped_task(&store, &run.id, "retry budget", &["src/a.js"]);
        store
            .update_task_state(&task.id, "changes_requested")
            .unwrap();
        let moved = store
            .mark_needs_rework(&task.id)
            .unwrap()
            .expect("task should move");
        // A failed retry parks the task for rework, not for a human merge.
        assert_eq!(moved.state, "needs_rework");
        assert!(store.mark_needs_rework(&task.id).unwrap().is_none());
    }

    #[test]
    fn plan_scope_conflicts_reports_overlaps_and_ignores_cancelled_tasks() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("plan conflicts", "/repo"))
            .unwrap();
        let broad = create_scoped_task(&store, &run.id, "broad", &["src/**"]);
        let narrow = create_scoped_task(&store, &run.id, "narrow", &["src/main.rs"]);
        let docs = create_scoped_task(&store, &run.id, "docs", &["docs/**"]);
        let cancelled = create_scoped_task(&store, &run.id, "cancelled", &["src/main.rs"]);
        store.update_task_state(&cancelled.id, "cancelled").unwrap();

        let conflicts = store.plan_scope_conflicts(&run.id).unwrap();
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        let conflict = &conflicts[0];
        assert_eq!(conflict.left_task_id, broad.id);
        assert_eq!(conflict.right_task_id, narrow.id);
        assert_eq!(conflict.left_file, "src/**");
        assert_eq!(conflict.right_file, "src/main.rs");

        // Cancelling one side removes the warning but keeps the other task.
        store.update_task_state(&narrow.id, "cancelled").unwrap();
        assert!(store.plan_scope_conflicts(&run.id).unwrap().is_empty());
        assert_eq!(store.task_files(&docs.id).unwrap(), vec!["docs/**"]);
    }

    #[test]
    fn plan_parallelism_computes_levels_width_and_serial_ratio() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("parallel split", "/repo"))
            .unwrap();
        // A diamond: foundation feeds api and ui, which both feed polish.
        let foundation = create_scoped_task(&store, &run.id, "foundation", &["src/foundation/**"]);
        let api = create_scoped_task(&store, &run.id, "api", &["src/api/**"]);
        let ui = create_scoped_task(&store, &run.id, "ui", &["src/ui/**"]);
        let polish = create_scoped_task(&store, &run.id, "polish", &["src/polish/**"]);
        store
            .set_task_dependencies(&api.id, &[foundation.id.clone()])
            .unwrap();
        store
            .set_task_dependencies(&ui.id, &[foundation.id.clone()])
            .unwrap();
        store
            .set_task_dependencies(&polish.id, &[api.id.clone(), ui.id.clone()])
            .unwrap();

        let parallelism = store.plan_parallelism(&run.id).unwrap();
        assert_eq!(parallelism.task_count, 4);
        // Levels: foundation=1, api=ui=2, polish=3, so the widest level is 2.
        assert_eq!(parallelism.max_width, 2);
        // 4 direct edges over C(4,2)=6 pairs; disjoint scopes add no implicit
        // serial pairs.
        assert!((parallelism.serial_ratio - 4.0 / 6.0).abs() < 1e-9);
        assert!(parallelism.implicit_serial_pairs.is_empty());
    }

    #[test]
    fn plan_parallelism_flags_overlapping_pairs_without_dependencies() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("implicit serial", "/repo"))
            .unwrap();
        let a = create_scoped_task(&store, &run.id, "shared-core", &["src/shared/**"]);
        let b = create_scoped_task(&store, &run.id, "shared-plugin", &["src/shared/**"]);
        let c = create_scoped_task(&store, &run.id, "docs-only", &["src/docs/**"]);

        // a and b claim the same scope with no edge between them; c keeps its
        // own scope and never joins an implicit pair.
        let parallelism = store.plan_parallelism(&run.id).unwrap();
        assert_eq!(parallelism.implicit_serial_pairs.len(), 1);
        let pair = &parallelism.implicit_serial_pairs[0];
        assert_eq!(pair.left_task_id, a.id);
        assert_eq!(pair.right_task_id, b.id);
        assert_eq!(pair.file, "src/shared/**");
        assert_eq!(parallelism.task_count, 3);
        assert!(parallelism
            .implicit_serial_pairs
            .iter()
            .all(|pair| pair.left_task_id != c.id && pair.right_task_id != c.id));

        // Ordering them explicitly makes the serialization intentional.
        store.set_task_dependencies(&b.id, &[a.id.clone()]).unwrap();
        let parallelism = store.plan_parallelism(&run.id).unwrap();
        assert!(parallelism.implicit_serial_pairs.is_empty());
    }

    #[test]
    fn persistent_run_round_trips_and_wrap_up_keeps_completion_roles() {
        let store = Store::open_in_memory().unwrap();
        let mut input = NewRun::new("persistent mode", "/repo");
        input.mode = "persistent".into();
        input.ends_at = Some("2030-01-01T00:00:00.000Z".into());
        let run = store.create_run(input).unwrap();
        assert_eq!(run.state, "running");
        assert_eq!(run.mode, "persistent");
        assert_eq!(run.ends_at.as_deref(), Some("2030-01-01T00:00:00.000Z"));

        let implementer = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "unstarted work".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 0.25,
            })
            .unwrap();
        store.update_task_state(&implementer.id, "ready").unwrap();
        let blocked = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "blocked work".into(),
                name: None,
                role: "architect".into(),
                priority: 50,
                budget_usd: 0.25,
            })
            .unwrap();
        store.update_task_state(&blocked.id, "blocked").unwrap();
        let in_flight = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "running work".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 0.25,
            })
            .unwrap();
        store.update_task_state(&in_flight.id, "running").unwrap();
        let integrator = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "integration".into(),
                name: None,
                role: "integrator".into(),
                priority: 95,
                budget_usd: 0.5,
            })
            .unwrap();
        store.update_task_state(&integrator.id, "ready").unwrap();
        let redteam = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "red team".into(),
                name: None,
                role: "redteam".into(),
                priority: 90,
                budget_usd: 0.5,
            })
            .unwrap();
        store.update_task_state(&redteam.id, "ready").unwrap();
        let resolver = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "resolve conflict".into(),
                name: None,
                role: "conflict".into(),
                priority: 90,
                budget_usd: 1.0,
            })
            .unwrap();
        store.update_task_state(&resolver.id, "ready").unwrap();

        // Wrap-up cancels work that has not started but keeps the completion
        // roles (integrator, redteam, conflict) and anything already in flight.
        let cancelled = store.cancel_unstarted_tasks(&run.id).unwrap();
        assert_eq!(cancelled, 2);
        assert_eq!(
            store.get_task(&implementer.id).unwrap().unwrap().state,
            "cancelled"
        );
        assert_eq!(
            store.get_task(&blocked.id).unwrap().unwrap().state,
            "cancelled"
        );
        assert_eq!(
            store.get_task(&integrator.id).unwrap().unwrap().state,
            "ready"
        );
        assert_eq!(store.get_task(&redteam.id).unwrap().unwrap().state, "ready");
        assert_eq!(
            store.get_task(&resolver.id).unwrap().unwrap().state,
            "ready"
        );
        assert_eq!(
            store.get_task(&in_flight.id).unwrap().unwrap().state,
            "running"
        );
    }

    #[test]
    fn plan_approval_releases_draft_tasks() {
        let store = Store::open_in_memory().unwrap();
        let mut input = NewRun::new("plan mode", "/repo");
        input.mode = "plan_approval".into();
        let run = store.create_run(input).unwrap();
        assert_eq!(run.state, "plan_review");
        assert!(store.active_runs().unwrap().is_empty());

        let task = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "draft task".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 0.25,
            })
            .unwrap();
        assert_eq!(task.state, "draft");
        assert!(store.ready_tasks(&run.id).unwrap().is_empty());

        // Archiving an unapproved plan must fail before any side effect, not
        // commit state then report NotFound on the re-read.
        store.archive_run(&run.id, "operator").unwrap();
        let err = store.approve_plan(&run.id).unwrap_err();
        assert!(matches!(&err, StoreError::Conflict(_)), "{err}");
        assert_eq!(
            store
                .get_run_including_archived(&run.id)
                .unwrap()
                .unwrap()
                .state,
            "plan_review"
        );
        assert_eq!(
            store
                .get_task_including_archived(&task.id)
                .unwrap()
                .unwrap()
                .state,
            "draft"
        );
        store.unarchive_run(&run.id).unwrap();

        let approved = store.approve_plan(&run.id).unwrap();
        assert_eq!(approved.state, "running");
        assert!(approved.plan_approved_at.is_some());
        assert_eq!(store.ready_tasks(&run.id).unwrap().len(), 1);
    }

    #[test]
    fn operator_messages_are_persisted_and_routable() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("operator test", "/repo"))
            .unwrap();
        let task = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "escalate".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 1.0,
            })
            .unwrap();
        let message = store
            .create_operator_message(NewOperatorMessage {
                repo: "/repo".into(),
                run_id: Some(run.id.clone()),
                task_id: Some(task.id.clone()),
                session_id: "ses_task".into(),
                kind: "escalation".into(),
                body: "conflict in game.js".into(),
                data: Some(serde_json::json!({ "files": ["src/game.js"] })),
            })
            .unwrap();
        assert_eq!(store.list_unread_operator_messages(10).unwrap().len(), 1);
        assert!(store
            .has_operator_message_of_kind(&task.id, "escalation")
            .unwrap());
        assert!(!store
            .has_operator_message_of_kind(&task.id, "blocked")
            .unwrap());
        assert!(store
            .mark_operator_message_read(&message.id, "/repo")
            .unwrap());
        assert!(store.list_unread_operator_messages(10).unwrap().is_empty());
        assert!(store
            .mark_operator_message_unread(&message.id, "/repo")
            .unwrap());
        store
            .set_operator_message_reply(&message.id, "creating a follow-up task")
            .unwrap();
        let stored = store.get_operator_message(&message.id).unwrap().unwrap();
        assert_eq!(stored.reply.as_deref(), Some("creating a follow-up task"));
        assert_eq!(stored.data.unwrap()["files"][0], "src/game.js");

        let to_agent = store
            .create_operator_agent_message(&task.id, "/repo", "note", "use the smaller fix")
            .unwrap();
        assert!(to_agent.from_operator);
        assert_eq!(
            store
                .list_agent_messages(&task.id, false, 10)
                .unwrap()
                .len(),
            1
        );
        assert!(store
            .create_operator_agent_message(&task.id, "/other", "note", "wrong repo")
            .is_err());
    }

    #[test]
    fn user_messages_round_trip_through_the_store() {
        let store = Store::open_in_memory().unwrap();
        let message = store
            .create_user_message(NewUserMessage {
                repo: "/repo".into(),
                run_id: None,
                task_id: None,
                title: "Need a decision".into(),
                body: "Which database should we use?".into(),
                questions: vec![],
            })
            .unwrap();
        assert!(message.id.starts_with("umsg_"));
        assert!(message.read_at.is_none());
        assert!(message.notified_at.is_none());
        assert_eq!(
            store
                .list_user_messages(Some("/repo"), true, 10)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store
                .list_user_messages(Some("/other"), false, 10)
                .unwrap()
                .len(),
            0
        );
        assert_eq!(store.list_unnotified_user_messages(10).unwrap().len(), 1);
        assert!(store.mark_user_message_notified(&message.id).unwrap());
        assert!(!store.mark_user_message_notified(&message.id).unwrap());
        assert!(store.list_unnotified_user_messages(10).unwrap().is_empty());
        assert!(store.mark_user_message_read(&message.id).unwrap());
        assert!(!store.mark_user_message_read(&message.id).unwrap());
        let unread = store.list_user_messages(Some("/repo"), true, 10).unwrap();
        assert!(unread.is_empty());
        let all = store.list_user_messages(None, false, 10).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].title, "Need a decision");
        let since = (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
        assert_eq!(store.recent_user_message_count("/repo", &since).unwrap(), 1);
        assert_eq!(
            store
                .recent_user_message_count("/repo", "2999-01-01T00:00:00Z")
                .unwrap(),
            0
        );
    }

    #[test]
    fn user_message_questions_and_answers_round_trip() {
        let store = Store::open_in_memory().unwrap();
        let message = store
            .create_user_message(NewUserMessage {
                repo: "/repo".into(),
                run_id: None,
                task_id: None,
                title: "Pick a database".into(),
                body: "Tell me which database to use.".into(),
                questions: vec![
                    MessageQuestion {
                        id: "q1".into(),
                        question: "Which database?".into(),
                        options: vec!["postgres".into(), "sqlite".into()],
                    },
                    MessageQuestion {
                        id: "q2".into(),
                        question: "Anything else I should know?".into(),
                        options: vec![],
                    },
                ],
            })
            .unwrap();
        assert_eq!(message.questions.len(), 2);
        assert_eq!(message.questions[0].options.len(), 2);
        assert!(message.questions[1].options.is_empty());
        assert!(message.answers.is_none());
        // No questions at all is a valid plain notification.
        let plain = store
            .create_user_message(NewUserMessage {
                repo: "/repo".into(),
                run_id: None,
                task_id: None,
                title: "FYI".into(),
                body: "Just a heads-up.".into(),
                questions: vec![],
            })
            .unwrap();
        assert!(plain.questions.is_empty());

        let answers = serde_json::json!({
            "q1": "sqlite",
            "q2": "We are a small team.",
        });
        let updated = store
            .answer_user_message(&message.id, answers)
            .unwrap()
            .unwrap();
        let stored = updated.answers.unwrap();
        assert_eq!(stored["q1"], serde_json::json!("sqlite"));
        assert_eq!(stored["q2"], serde_json::json!("We are a small team."));
        assert!(updated.read_at.is_some());
        // The questions survive the update.
        assert_eq!(updated.questions.len(), 2);
        assert_eq!(updated.questions[0].options, vec!["postgres", "sqlite"]);
        // Answering a message that does not exist reports None.
        assert!(store
            .answer_user_message("umsg_missing", serde_json::json!({ "q1": "x" }))
            .unwrap()
            .is_none());
    }

    #[test]
    fn agent_messages_stay_in_run_and_are_acknowledged() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("message test", "/repo"))
            .unwrap();
        let other_run = store.create_run(NewRun::new("other run", "/repo")).unwrap();
        let new_task = |run_id: &str, title: &str| {
            store
                .create_task(NewTask {
                    run_id: run_id.to_owned(),
                    title: title.into(),
                    name: None,
                    role: "implementer".into(),
                    priority: 50,
                    budget_usd: 0.25,
                })
                .unwrap()
        };
        let from = new_task(&run.id, "from");
        let to = new_task(&run.id, "to");
        let foreign = new_task(&other_run.id, "foreign");
        store
            .create_agent_session(&from.id, "implementer", "ses_from", None)
            .unwrap();
        store
            .create_agent_session(&to.id, "implementer", "ses_to", None)
            .unwrap();

        let message = store
            .create_agent_message(NewAgentMessage {
                run_id: run.id.clone(),
                from_task_id: from.id.clone(),
                from_session_id: "ses_from".into(),
                to_task_id: to.id.clone(),
                kind: "question".into(),
                body: "did you check the limiter?".into(),
            })
            .unwrap();
        assert!(message.id.starts_with("msg_"));
        assert_eq!(store.list_recent_agent_messages(10).unwrap().len(), 1);
        assert_eq!(
            store.list_agent_messages(&to.id, true, 10).unwrap().len(),
            1
        );
        assert_eq!(
            store.list_agent_messages(&from.id, true, 10).unwrap().len(),
            0
        );
        assert!(!store
            .mark_agent_message_read(&message.id, &from.id)
            .unwrap());
        assert!(store.mark_agent_message_read(&message.id, &to.id).unwrap());
        assert!(store
            .list_agent_messages(&to.id, true, 10)
            .unwrap()
            .is_empty());
        assert_eq!(
            store.list_agent_messages(&to.id, false, 10).unwrap().len(),
            1
        );

        let cross_run = store.create_agent_message(NewAgentMessage {
            run_id: run.id.clone(),
            from_task_id: from.id.clone(),
            from_session_id: "ses_from".into(),
            to_task_id: foreign.id.clone(),
            kind: "note".into(),
            body: "nope".into(),
        });
        assert!(cross_run.is_err());
        assert_eq!(
            store
                .find_agent_session("ses_from")
                .unwrap()
                .unwrap()
                .task_id,
            from.id
        );
        assert!(store.find_agent_session("missing").unwrap().is_none());

        let spent = store.add_task_spend(&from.id, 0.25).unwrap();
        assert!((spent - 0.25).abs() < f64::EPSILON);
        let spent = store.add_task_spend(&from.id, 0.10).unwrap();
        assert!((spent - 0.35).abs() < f64::EPSILON);
        let spent = store.add_run_spend(&run.id, 0.50).unwrap();
        assert!((spent - 0.50).abs() < f64::EPSILON);

        let lease = store
            .create_broker_lease("host-a", Some(&run.id), None, "2099-01-01T00:00:00Z")
            .unwrap();
        assert_eq!(lease.host, "host-a");
        assert!(!store.revoke_broker_lease(&lease.id, "host-b").unwrap());
        assert!(store.revoke_broker_lease(&lease.id, "host-a").unwrap());
        assert_eq!(store.list_broker_leases(10).unwrap().len(), 1);

        let request = store
            .create_broker_request("host-a", "deepseek", Some("deepseek-flash"), 200, 12)
            .unwrap();
        assert_eq!(request.status, 200);
        assert_eq!(request.provider, "deepseek");
        assert_eq!(store.list_broker_requests(10).unwrap().len(), 1);
    }

    #[test]
    fn operator_sessions_are_scoped_per_repo() {
        let store = Store::open_in_memory().unwrap();
        store.set_operator_session("/repo/a", "ses_a").unwrap();
        store.set_operator_session("/repo/b", "ses_b").unwrap();

        assert_eq!(
            store.get_operator_session("/repo/a").unwrap().as_deref(),
            Some("ses_a")
        );
        assert_eq!(
            store.operator_repo_for_session("ses_b").unwrap().as_deref(),
            Some("/repo/b")
        );
        assert!(store.is_operator_session("ses_a").unwrap());
        assert!(store
            .operator_repo_for_session("missing")
            .unwrap()
            .is_none());

        store.clear_operator_session("/repo/a").unwrap();
        assert!(store.get_operator_session("/repo/a").unwrap().is_none());
        assert!(!store.is_operator_session("ses_a").unwrap());
    }

    #[test]
    fn creates_database_file() {
        let dir = std::env::temp_dir().join(format!("kongchi-store-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.db");
        let store = Store::open(&path).unwrap();
        store.create_run(NewRun::new("goal", "/repo")).unwrap();
        assert!(path.exists());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn reopening_database_is_idempotent_and_preserves_data() {
        let dir = std::env::temp_dir().join(format!("kongchi-store-migrate-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.db");

        let (run_id, task_id) = {
            let store = Store::open(&path).unwrap();
            let run = store.create_run(NewRun::new("migrate", "/repo")).unwrap();
            let task = store
                .create_task_with_files(
                    NewTask {
                        run_id: run.id.clone(),
                        title: "persisted".into(),
                        name: None,
                        role: "implementer".into(),
                        priority: 50,
                        budget_usd: 0.25,
                    },
                    &["src/lib.rs".to_owned()],
                )
                .unwrap();
            store
                .record_usage_event(NewUsageEvent {
                    event: serde_json::json!({
                        "run_id": run.id.as_str(),
                        "task_id": task.id.as_str(),
                        "kind": telemetry_kinds::PROMPT_SIZE,
                        "bytes": 42,
                        "estimated_tokens": 4
                    }),
                })
                .unwrap();
            (run.id, task.id)
        };

        // Reopening runs `initialize` again: CREATE TABLE IF NOT EXISTS plus
        // additive column checks must neither fail nor drop existing rows.
        {
            let store = Store::open(&path).unwrap();
            assert_eq!(store.get_run(&run_id).unwrap().unwrap().goal, "migrate");
            let task = store.get_task(&task_id).unwrap().unwrap();
            assert_eq!(task.title, "persisted");
            assert_eq!(store.task_files(&task_id).unwrap(), vec!["src/lib.rs"]);
            assert_eq!(store.retained_usage_event_count().unwrap(), 1);
            let totals = store.usage_totals(None, None).unwrap();
            assert_eq!(totals.prompt_bytes, 42);
            assert_eq!(totals.prompt_tokens_estimated, 4);
        }

        {
            let store = Store::open(&path).unwrap();
            assert_eq!(store.retained_usage_event_count().unwrap(), 1);
            store
                .record_usage_event(NewUsageEvent {
                    event: serde_json::json!({
                        "run_id": run_id.as_str(),
                        "task_id": task_id.as_str(),
                        "kind": telemetry_kinds::SCOPE_WAIT,
                        "waited_ms": 7
                    }),
                })
                .unwrap();
            let totals = store.usage_totals(None, None).unwrap();
            assert_eq!(totals.scope_wait_ms, 7);
        }

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn note_paths_are_normalized_and_validated() {
        assert_eq!(
            normalize_note_path(" Build/Test Commands ").unwrap(),
            "build/test-commands"
        );
        assert_eq!(
            normalize_note_path("tasks/tsk_1/handoff").unwrap(),
            "tasks/tsk_1/handoff"
        );
        assert!(normalize_note_path("").is_err());
        assert!(normalize_note_path("/build").is_err());
        assert!(normalize_note_path("build//test").is_err());
        assert!(normalize_note_path("build/../test").is_err());
        assert!(normalize_note_path("_playbook").is_err());
        assert!(normalize_note_path("a/b/c/d/e").is_err());
    }

    #[test]
    fn note_links_are_extracted_and_normalized() {
        let body = "See [[build/test-commands]] and [[My Other Note|the other note]].\n\
                    Duplicates are kept once: [[build/test-commands]] again, plus [[ops/night]].\n\
                    A bad [[/abs/path/]] target is skipped, and plain [[ single brackets are not links.\n\
                    Inline [[build/commands]] inside a sentence works too.";
        assert_eq!(
            extract_note_links(body),
            vec![
                "build/test-commands",
                "my-other-note",
                "ops/night",
                "build/commands",
            ]
        );
        assert!(extract_note_links("no links here").is_empty());
    }

    #[test]
    fn notes_support_folders_revisions_move_and_soft_delete() {
        let store = Store::open_in_memory().unwrap();
        let note = store
            .write_repo_note(RepoNoteWrite {
                repo: "/repo",
                path: "build/commands",
                title: None,
                body: "npm test",
                tags: &["testing".into()],
                author_kind: "agent",
                author_task_id: Some("tsk_1"),
                author_role: Some("implementer"),
                expected_revision: None,
                pinned: None,
            })
            .unwrap();
        assert_eq!(note.path, "build/commands");
        assert_eq!(note.title, "commands");
        assert_eq!(note.revision, 1);
        assert!(store
            .write_repo_note(RepoNoteWrite {
                repo: "/repo",
                path: "build/commands",
                title: None,
                body: "npm run test",
                tags: &[],
                author_kind: "agent",
                author_task_id: Some("tsk_1"),
                author_role: Some("implementer"),
                expected_revision: None,
                pinned: None,
            })
            .is_err());
        let updated = store
            .write_repo_note(RepoNoteWrite {
                repo: "/repo",
                path: "build/commands",
                title: Some("Build commands"),
                body: "npm run test",
                tags: &[],
                author_kind: "agent",
                author_task_id: Some("tsk_1"),
                author_role: Some("implementer"),
                expected_revision: Some(1),
                pinned: None,
            })
            .unwrap();
        assert_eq!(updated.revision, 2);
        let other = store
            .write_repo_note(RepoNoteWrite {
                repo: "/repo",
                path: "decisions/audio",
                title: None,
                body: "WebAudio only",
                tags: &[],
                author_kind: "operator",
                author_task_id: None,
                author_role: Some("operator"),
                expected_revision: None,
                pinned: Some(true),
            })
            .unwrap();
        assert!(other.pinned);
        let listed = store.list_repo_notes("/repo", None, 50).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].path, "decisions/audio");
        let build = store.list_repo_notes("/repo", Some("build"), 50).unwrap();
        assert_eq!(build.len(), 1);
        let moved = store
            .move_repo_note(RepoNoteMove {
                repo: "/repo",
                from: "build/commands",
                to: "build/test-commands",
                expected_revision: 2,
                author_kind: "agent",
                author_task_id: Some("tsk_1"),
                author_role: Some("implementer"),
            })
            .unwrap();
        assert_eq!(moved.path, "build/test-commands");
        assert_eq!(moved.revision, 3);
        assert!(store
            .delete_repo_note("/repo", "build/test-commands", Some(3))
            .unwrap());
        assert!(store
            .get_repo_note("/repo", "build/test-commands")
            .unwrap()
            .is_none());
        assert!(store
            .list_repo_notes("/other", None, 50)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn playbook_requires_approval_and_keeps_versions() {
        let store = Store::open_in_memory().unwrap();
        let proposal = store
            .create_repo_playbook_proposal("/repo", "initial guidance", 0, Some("operator"))
            .unwrap();
        assert_eq!(proposal.status, "pending");
        assert!(store.get_repo_playbook("/repo").unwrap().is_none());
        let approved = store
            .decide_repo_playbook_proposal(&proposal.id, true, Some("human"), None)
            .unwrap();
        assert_eq!(approved.status, "approved");
        let playbook = store.get_repo_playbook("/repo").unwrap().unwrap();
        assert_eq!(playbook.body, "initial guidance");
        assert_eq!(playbook.revision, 1);
        assert_eq!(
            store
                .list_repo_playbook_versions("/repo", 10)
                .unwrap()
                .len(),
            1
        );

        assert!(store
            .create_repo_playbook_proposal("/repo", "stale", 0, Some("operator"))
            .is_err());

        let second = store
            .create_repo_playbook_proposal("/repo", "second", 1, Some("operator"))
            .unwrap();
        assert_eq!(second.status, "pending");
        let direct = store
            .write_repo_playbook("/repo", "direct edit", 1, "human", Some("human"))
            .unwrap();
        assert_eq!(direct.revision, 2);
        assert!(store
            .decide_repo_playbook_proposal(&second.id, true, Some("human"), None)
            .is_err());
        let reverted = store
            .revert_repo_playbook("/repo", 1, Some("human"))
            .unwrap();
        assert_eq!(reverted.body, "initial guidance");
        assert_eq!(reverted.revision, 3);
        assert_eq!(
            store
                .list_repo_playbook_versions("/repo", 10)
                .unwrap()
                .len(),
            3
        );
    }

    #[test]
    fn task_state_whitelist_rejects_unknown_states() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("state guard", "/repo"))
            .unwrap();
        let task = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "guard".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 1.0,
            })
            .unwrap();
        assert_eq!(task.state, "draft");
        let error = store.update_task_state(&task.id, "banana").unwrap_err();
        assert!(
            matches!(error, StoreError::Conflict(_)),
            "unknown task state must be rejected: {error:?}"
        );
        let ready = store.update_task_state(&task.id, "ready").unwrap();
        assert_eq!(ready.state, "ready");
    }

    #[test]
    fn merged_integrator_reopens_the_run_for_new_tasks_and_a_new_pass() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("incremental integration", "/repo"))
            .unwrap();
        let add = |title: &str, role: &str| {
            store
                .create_task(NewTask {
                    run_id: run.id.clone(),
                    title: title.into(),
                    name: None,
                    role: role.into(),
                    priority: 50,
                    budget_usd: 0.5,
                })
                .unwrap()
        };
        add("core model", "implementer");
        // One active integrator closes the run for new tasks.
        add("first integration", "integrator");
        let error = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "too late".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 0.5,
            })
            .unwrap_err();
        assert!(
            matches!(error, StoreError::Conflict(_)),
            "an active integrator must close the run: {error:?}"
        );
        // A second active integrator collides with the unique index.
        let error = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "second integration".into(),
                name: None,
                role: "integrator".into(),
                priority: 95,
                budget_usd: 0.5,
            })
            .unwrap_err();
        assert!(
            matches!(error, StoreError::Conflict(_)),
            "two active integrators must collide: {error:?}"
        );
        // Once the integration pass merges, the run reopens and a fresh
        // integrator is allowed for the next batch.
        let first = store
            .list_tasks(&run.id)
            .unwrap()
            .into_iter()
            .find(|task| task.role == "integrator")
            .unwrap();
        store.update_task_state(&first.id, "merged").unwrap();
        let next = add("next batch", "implementer");
        assert_eq!(next.state, "draft");
        let second = add("second integration", "integrator");
        assert_eq!(second.state, "draft");
    }

    #[test]
    fn get_repo_playbook_proposal_finds_by_id() {
        let store = Store::open_in_memory().unwrap();
        let proposal = store
            .create_repo_playbook_proposal("/repo", "guidance", 0, Some("operator"))
            .unwrap();
        let fetched = store
            .get_repo_playbook_proposal(&proposal.id)
            .unwrap()
            .expect("proposal by id");
        assert_eq!(fetched.id, proposal.id);
        assert_eq!(fetched.repo, "/repo");
        assert_eq!(fetched.status, "pending");
        assert!(store
            .get_repo_playbook_proposal("pbp_missing")
            .unwrap()
            .is_none());
    }

    #[test]
    fn task_edits_validate_normalize_and_leave_rows_unchanged_on_error() {
        let store = Store::open_in_memory().unwrap();
        let run = store.create_run(NewRun::new("edit task", "/repo")).unwrap();
        let task = store
            .create_task_with_files(
                NewTask {
                    run_id: run.id.clone(),
                    title: "before".into(),
                    name: None,
                    role: "implementer".into(),
                    priority: 50,
                    budget_usd: 0.25,
                },
                &["src/a.js".to_owned()],
            )
            .unwrap();

        let outcome = store
            .edit_task(
                &task.id,
                Some("/repo"),
                "operator",
                TaskEdit {
                    title: Some("  after  ".into()),
                    budget_usd: Some(0.5),
                    priority: Some(10),
                    files: Some(vec![
                        "src\\b.js".to_owned(),
                        "src/b.js".to_owned(),
                        "docs/".to_owned(),
                    ]),
                },
            )
            .unwrap();
        assert_eq!(outcome.task.title, "after");
        assert_eq!(outcome.task.budget_usd, 0.5);
        assert_eq!(outcome.task.priority, 10);
        assert_eq!(outcome.files, vec!["src/b.js", "docs"]);
        assert_eq!(
            outcome.changed,
            vec!["title", "budget_usd", "priority", "files"]
        );
        assert_eq!(
            store.task_files(&task.id).unwrap(),
            vec!["src/b.js", "docs"]
        );

        let before = store.get_task(&task.id).unwrap().unwrap();
        let invalid = [
            TaskEdit {
                title: Some("   ".into()),
                ..Default::default()
            },
            TaskEdit {
                title: Some("x".repeat(201)),
                ..Default::default()
            },
            TaskEdit {
                budget_usd: Some(-1.0),
                ..Default::default()
            },
            TaskEdit {
                budget_usd: Some(f64::NAN),
                ..Default::default()
            },
            TaskEdit {
                budget_usd: Some(1001.0),
                ..Default::default()
            },
            TaskEdit {
                priority: Some(101),
                ..Default::default()
            },
            TaskEdit {
                files: Some(vec![String::new()]),
                ..Default::default()
            },
            TaskEdit {
                files: Some(vec!["/etc/passwd".into()]),
                ..Default::default()
            },
            TaskEdit {
                files: Some(vec!["C:\\temp\\x".into()]),
                ..Default::default()
            },
            TaskEdit {
                files: Some(vec!["src/../x".into()]),
                ..Default::default()
            },
            TaskEdit {
                files: Some(vec!["src/[a".into()]),
                ..Default::default()
            },
            TaskEdit {
                files: Some(vec![".git/config".into()]),
                ..Default::default()
            },
            TaskEdit {
                files: Some((0..65).map(|index| format!("src/{index}.rs")).collect()),
                ..Default::default()
            },
            TaskEdit::default(),
        ];
        for edit in invalid {
            assert!(store
                .edit_task(&task.id, Some("/repo"), "operator", edit)
                .is_err());
        }
        let after = store.get_task(&task.id).unwrap().unwrap();
        assert_eq!(after.title, before.title);
        assert_eq!(after.budget_usd, before.budget_usd);
        assert_eq!(after.priority, before.priority);
        assert_eq!(
            store.task_files(&task.id).unwrap(),
            vec!["src/b.js", "docs"]
        );

        assert!(matches!(
            store.edit_task(
                &task.id,
                Some("/other"),
                "operator",
                TaskEdit {
                    priority: Some(20),
                    ..Default::default()
                },
            ),
            Err(StoreError::NotFound(_))
        ));

        let cleared = store
            .edit_task(
                &task.id,
                None,
                "operator",
                TaskEdit {
                    files: Some(Vec::new()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(cleared.files.is_empty());
        assert!(store.task_files(&task.id).unwrap().is_empty());

        let noop = store
            .edit_task(
                &task.id,
                None,
                "operator",
                TaskEdit {
                    title: Some("after".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(noop.changed.is_empty());

        store.update_task_state(&task.id, "merged").unwrap();
        assert!(matches!(
            store.edit_task(
                &task.id,
                None,
                "operator",
                TaskEdit {
                    priority: Some(20),
                    ..Default::default()
                },
            ),
            Err(StoreError::Conflict(_))
        ));

        assert!(serde_json::from_str::<TaskEdit>(r#"{"title":"x","unknown":1}"#).is_err());
        let alias: TaskEdit = serde_json::from_str(r#"{"scope":["src/a.js"]}"#).unwrap();
        assert_eq!(alias.files.unwrap(), vec!["src/a.js"]);
        assert!(serde_json::from_str::<TaskEdit>(r#"{"files":["a"],"scope":["b"]}"#).is_err());
    }

    #[test]
    fn partial_task_edits_preserve_untouched_fields_and_reject_read_only_scopes() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("partial edit", "/repo"))
            .unwrap();
        let task = store
            .create_task_with_files(
                NewTask {
                    run_id: run.id.clone(),
                    title: "keep".into(),
                    name: None,
                    role: "implementer".into(),
                    priority: 50,
                    budget_usd: 0.25,
                },
                &["src/a.rs".to_owned()],
            )
            .unwrap();

        store
            .edit_task(
                &task.id,
                Some("/repo"),
                "operator",
                TaskEdit {
                    title: Some("renamed".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        let after_title = store.get_task(&task.id).unwrap().unwrap();
        assert_eq!(after_title.title, "renamed");
        assert_eq!(after_title.budget_usd, 0.25);
        assert_eq!(after_title.priority, 50);
        assert_eq!(store.task_files(&task.id).unwrap(), vec!["src/a.rs"]);

        store
            .edit_task(
                &task.id,
                Some("/repo"),
                "operator",
                TaskEdit {
                    priority: Some(5),
                    ..Default::default()
                },
            )
            .unwrap();
        let after_priority = store.get_task(&task.id).unwrap().unwrap();
        assert_eq!(after_priority.title, "renamed");
        assert_eq!(after_priority.budget_usd, 0.25);
        assert_eq!(after_priority.priority, 5);
        assert_eq!(store.task_files(&task.id).unwrap(), vec!["src/a.rs"]);

        store
            .edit_task(
                &task.id,
                Some("/repo"),
                "operator",
                TaskEdit {
                    budget_usd: Some(0.75),
                    ..Default::default()
                },
            )
            .unwrap();
        let after_budget = store.get_task(&task.id).unwrap().unwrap();
        assert_eq!(after_budget.title, "renamed");
        assert_eq!(after_budget.budget_usd, 0.75);
        assert_eq!(after_budget.priority, 5);
        assert_eq!(store.task_files(&task.id).unwrap(), vec!["src/a.rs"]);

        store
            .edit_task(
                &task.id,
                Some("/repo"),
                "operator",
                TaskEdit {
                    files: Some(vec!["src/b.rs".into()]),
                    ..Default::default()
                },
            )
            .unwrap();
        let after_files = store.get_task(&task.id).unwrap().unwrap();
        assert_eq!(after_files.title, "renamed");
        assert_eq!(after_files.budget_usd, 0.75);
        assert_eq!(after_files.priority, 5);
        assert_eq!(store.task_files(&task.id).unwrap(), vec!["src/b.rs"]);

        let reviewer = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "review".into(),
                name: None,
                role: "reviewer".into(),
                priority: 50,
                budget_usd: 0.1,
            })
            .unwrap();
        assert!(matches!(
            store.edit_task(
                &reviewer.id,
                None,
                "operator",
                TaskEdit {
                    files: Some(vec!["src/reviewer.rs".into()]),
                    ..Default::default()
                },
            ),
            Err(StoreError::Invalid(_))
        ));
        assert!(store.task_files(&reviewer.id).unwrap().is_empty());
        let cleared = store
            .edit_task(
                &reviewer.id,
                None,
                "operator",
                TaskEdit {
                    files: Some(Vec::new()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(cleared.changed.is_empty());
        assert!(store.task_files(&reviewer.id).unwrap().is_empty());
    }

    #[test]
    fn usage_events_aggregate_and_prune_to_the_retention_cap() {
        let store = Store::open_in_memory().unwrap();
        let run = store.create_run(NewRun::new("usage", "/repo")).unwrap();
        let task = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "usage task".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 0.25,
            })
            .unwrap();
        let record = |event: serde_json::Value| {
            store.record_usage_event(NewUsageEvent { event }).unwrap();
        };
        record(serde_json::json!({
            "run_id": run.id.as_str(),
            "task_id": task.id.as_str(),
            "kind": telemetry_kinds::PROMPT_SIZE,
            "bytes": 100,
            "estimated_tokens": 10
        }));
        record(serde_json::json!({
            "run_id": run.id.as_str(),
            "task_id": task.id.as_str(),
            "kind": telemetry_kinds::PROMPT_SIZE,
            "bytes": 200,
            "estimated_tokens": 20
        }));
        record(serde_json::json!({
            "run_id": run.id.as_str(),
            "task_id": task.id.as_str(),
            "kind": telemetry_kinds::NOTES_USAGE,
            "notes": 2,
            "bytes": 500,
            "plan_notes": 1,
            "spec_notes": 1,
            "handoff_notes": 0
        }));
        record(serde_json::json!({
            "run_id": run.id.as_str(),
            "task_id": task.id.as_str(),
            "kind": telemetry_kinds::SCOPE_WAIT,
            "waited_ms": 40
        }));
        record(serde_json::json!({
            "run_id": run.id.as_str(),
            "task_id": task.id.as_str(),
            "kind": telemetry_kinds::SCOPE_WAIT,
            "waited_ms": 60
        }));
        record(serde_json::json!({
            "run_id": run.id.as_str(),
            "task_id": task.id.as_str(),
            "kind": telemetry_kinds::ABANDONED_SPEND,
            "micros_usd": 400_000,
            "terminal_state": "cancelled"
        }));
        record(serde_json::json!({
            "run_id": run.id.as_str(),
            "task_id": task.id.as_str(),
            "kind": telemetry_kinds::ABANDONED_SPEND,
            "micros_usd": 400_000,
            "terminal_state": "cancelled"
        }));
        record(serde_json::json!({
            "run_id": run.id.as_str(),
            "task_id": task.id.as_str(),
            "kind": telemetry_kinds::REVIEW_CHURN,
            "changeset_id": "chg_1",
            "previous_verdict": "approve",
            "verdict": "request_changes"
        }));
        record(serde_json::json!({
            "run_id": run.id.as_str(),
            "task_id": task.id.as_str(),
            "kind": telemetry_kinds::REVIEW_CHURN,
            "changeset_id": "chg_1",
            "previous_verdict": "request_changes",
            "verdict": "request_changes"
        }));
        record(serde_json::json!({
            "run_id": run.id.as_str(),
            "task_id": task.id.as_str(),
            "kind": telemetry_kinds::REVIEW_CHURN,
            "changeset_id": "chg_1",
            "previous_verdict": "request_changes",
            "verdict": "approve"
        }));

        let report = store.usage_report(None, Some("/repo"), 10).unwrap();
        assert_eq!(report.retained_events, 10);
        assert_eq!(report.totals.events, 10);
        assert_eq!(report.totals.prompt_bytes, 300);
        assert_eq!(report.totals.prompt_tokens_estimated, 30);
        assert_eq!(report.totals.notes_injected, 2);
        assert_eq!(report.totals.notes_bytes, 500);
        assert_eq!(report.totals.plan_notes, 1);
        assert_eq!(report.totals.spec_notes, 1);
        assert_eq!(report.totals.handoff_notes, 0);
        assert_eq!(report.totals.scope_wait_ms, 100);
        assert_eq!(report.totals.scope_wait_max_ms, 60);
        assert_eq!(report.totals.abandoned_micros_usd, 400_000);
        assert_eq!(report.totals.review_verdict_changes, 2);
        assert_eq!(report.totals.review_changes_requested, 2);
        assert_eq!(report.runs.len(), 1);
        assert_eq!(report.runs[0].run_id, run.id);
        assert_eq!(report.runs[0].usage.events, 10);

        let events = store.list_usage_events(Some(run.id.as_str()), 5).unwrap();
        assert_eq!(events.len(), 5);
        assert!(events.iter().all(|event| !event.at.is_empty()));

        assert!(store
            .record_usage_event(NewUsageEvent {
                event: serde_json::json!({ "kind": telemetry_kinds::PROMPT_SIZE })
            })
            .is_ok());
        assert!(store
            .record_usage_event(NewUsageEvent {
                event: serde_json::json!({ "kind": "unknown_kind" })
            })
            .is_err());
        assert!(store
            .record_usage_event(NewUsageEvent {
                event: serde_json::json!({
                    "run_id": 1,
                    "kind": telemetry_kinds::PROMPT_SIZE
                })
            })
            .is_err());
        assert!(store
            .record_usage_event(NewUsageEvent {
                event: serde_json::json!({
                    "run_id": "run_missing",
                    "kind": telemetry_kinds::PROMPT_SIZE
                })
            })
            .is_err());
        assert!(store
            .record_usage_event(NewUsageEvent {
                event: serde_json::json!({
                    "task_id": "tsk_missing",
                    "kind": telemetry_kinds::PROMPT_SIZE
                })
            })
            .is_err());
        assert!(store
            .record_usage_event(NewUsageEvent {
                event: serde_json::json!("not an object")
            })
            .is_err());

        for waited in 0..(USAGE_EVENT_RETENTION + 2) {
            store
                .record_usage_event(NewUsageEvent {
                    event: serde_json::json!({
                        "run_id": run.id.as_str(),
                        "task_id": task.id.as_str(),
                        "kind": telemetry_kinds::SCOPE_WAIT,
                        "waited_ms": waited
                    }),
                })
                .unwrap();
        }
        assert_eq!(
            store.retained_usage_event_count().unwrap(),
            USAGE_EVENT_RETENTION
        );
        let events = store.list_usage_events(Some(run.id.as_str()), 5).unwrap();
        assert_eq!(events.len(), 5);
        assert!(events
            .iter()
            .all(|event| event.kind.as_str() == telemetry_kinds::SCOPE_WAIT));
    }

    #[test]
    fn first_review_without_previous_verdict_is_not_a_verdict_change() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("first review", "/repo"))
            .unwrap();
        let task = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "reviewed".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 1.0,
            })
            .unwrap();
        let record = |previous: Option<&str>, verdict: &str| {
            let mut event = serde_json::json!({
                "run_id": run.id.as_str(),
                "task_id": task.id.as_str(),
                "kind": telemetry_kinds::REVIEW_CHURN,
                "changeset_id": "chg_first",
                "verdict": verdict
            });
            if let Some(previous) = previous {
                event["previous_verdict"] = serde_json::Value::String(previous.into());
            }
            store.record_usage_event(NewUsageEvent { event }).unwrap();
        };
        record(None, "approve");
        record(Some(""), "request_changes");
        record(Some("approve"), "approve");
        record(Some("approve"), "request_changes");

        let totals = store.usage_totals(None, Some("/repo")).unwrap();
        assert_eq!(totals.events, 4);
        // Only the last event changes an existing verdict; a missing or empty
        // previous verdict is the first review and is not a change.
        assert_eq!(totals.review_verdict_changes, 1);
        assert_eq!(totals.review_changes_requested, 2);
    }

    #[test]
    fn abandoned_spend_and_review_churn_are_computed_once() {
        let store = Store::open_in_memory().unwrap();
        let run = store.create_run(NewRun::new("churn", "/repo")).unwrap();
        let cancelled = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "cancelled".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 1.0,
            })
            .unwrap();
        store.add_task_spend(&cancelled.id, 0.4).unwrap();
        let blocked = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "blocked".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 1.0,
            })
            .unwrap();
        store.add_task_spend(&blocked.id, 0.2).unwrap();
        let done = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "done".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 1.0,
            })
            .unwrap();
        store.add_task_spend(&done.id, 0.9).unwrap();
        assert_eq!(store.abandoned_spend_usd(Some("/repo")).unwrap(), 0.0);
        store.cancel_task(&cancelled.id).unwrap();
        store.update_task_state(&blocked.id, "blocked").unwrap();
        assert!((store.abandoned_spend_usd(Some("/repo")).unwrap() - 0.6).abs() < 1e-9);
        assert_eq!(store.abandoned_spend_usd(Some("/other")).unwrap(), 0.0);

        let other_run = store
            .create_run(NewRun::new("other repo", "/other"))
            .unwrap();
        let other_task = store
            .create_task(NewTask {
                run_id: other_run.id.clone(),
                title: "other cancelled".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 1.0,
            })
            .unwrap();
        store.add_task_spend(&other_task.id, 2.0).unwrap();
        store.cancel_task(&other_task.id).unwrap();
        assert!((store.abandoned_spend_usd(None).unwrap() - 2.6).abs() < 1e-9);

        let reviewed = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "reviewed".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 1.0,
            })
            .unwrap();
        store.update_task_state(&reviewed.id, "running").unwrap();
        store
            .create_changeset(
                &reviewed.id,
                "base",
                "head",
                "summary",
                "diff",
                &["src/a.js".to_owned()],
            )
            .unwrap();
        for verdict in ["approve", "request_changes", "request_changes", "approve"] {
            store
                .create_review(NewReview {
                    task_id: reviewed.id.clone(),
                    head_sha: "head".into(),
                    reviewer: "reviewer".into(),
                    verdict: verdict.into(),
                    confidence: 0.9,
                    notes: None,
                    findings: Vec::new(),
                })
                .unwrap();
        }
        let churn = store.review_churn(Some("/repo")).unwrap();
        assert_eq!(churn.verdict_changes, 2);
        assert_eq!(churn.changes_requested_rounds, 2);
    }

    #[test]
    fn circuit_breaker_trips_only_on_repeated_identical_failures() {
        let store = Store::open_in_memory().unwrap();
        let run = store.create_run(NewRun::new("breaker", "/repo")).unwrap();
        let task = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "breaker task".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 1.0,
            })
            .unwrap();
        let state = store
            .record_task_failure(
                &task.id,
                failure_classes::NO_OP_SUBMIT,
                "hash-a",
                CIRCUIT_BREAKER_DEFAULT_THRESHOLD,
            )
            .unwrap();
        assert_eq!(state.streak, 1);
        assert!(!state.tripped);
        let state = store
            .record_task_failure(
                &task.id,
                failure_classes::NO_OP_SUBMIT,
                "hash-a",
                CIRCUIT_BREAKER_DEFAULT_THRESHOLD,
            )
            .unwrap();
        assert_eq!(state.streak, 2);
        assert!(!store.circuit_breaker_open(&task.id).unwrap());
        let state = store
            .record_task_failure(
                &task.id,
                failure_classes::NO_OP_SUBMIT,
                "hash-a",
                CIRCUIT_BREAKER_DEFAULT_THRESHOLD,
            )
            .unwrap();
        assert_eq!(state.streak, 3);
        assert!(state.tripped);
        assert_eq!(state.reason.as_deref(), Some(CIRCUIT_BREAKER_REASON));
        assert!(store.circuit_breaker_open(&task.id).unwrap());

        let other = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "distinct task".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 1.0,
            })
            .unwrap();
        store
            .record_task_failure(
                &other.id,
                failure_classes::NO_OP_SUBMIT,
                "hash-a",
                CIRCUIT_BREAKER_DEFAULT_THRESHOLD,
            )
            .unwrap();
        store
            .record_task_failure(
                &other.id,
                failure_classes::NO_OP_SUBMIT,
                "hash-a",
                CIRCUIT_BREAKER_DEFAULT_THRESHOLD,
            )
            .unwrap();
        let distinct = store
            .record_task_failure(
                &other.id,
                failure_classes::EMPTY_WORKTREE,
                "hash-b",
                CIRCUIT_BREAKER_DEFAULT_THRESHOLD,
            )
            .unwrap();
        assert_eq!(distinct.streak, 1);
        assert!(!distinct.tripped);

        assert!(matches!(
            store.record_task_failure(
                "tsk_missing",
                failure_classes::NO_OP_SUBMIT,
                "hash-a",
                CIRCUIT_BREAKER_DEFAULT_THRESHOLD,
            ),
            Err(StoreError::NotFound(_))
        ));
        assert!(store.reset_task_failure_state(&task.id).unwrap());
        assert!(!store.circuit_breaker_open(&task.id).unwrap());
        assert!(store.task_failure_state(&task.id).unwrap().is_none());
        assert!(!store.reset_task_failure_state(&task.id).unwrap());
    }

    #[test]
    fn cancel_is_idempotent_and_session_cleanup_is_explicit() {
        let store = Store::open_in_memory().unwrap();
        let run = store.create_run(NewRun::new("cancel", "/repo")).unwrap();
        let task = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "cancel me".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 1.0,
            })
            .unwrap();
        store
            .create_worktree_record(&task.id, "/tmp/wt", "branch", None)
            .unwrap();
        store
            .create_agent_session(&task.id, "implementer", "session-1", None)
            .unwrap();

        let cancelled = store.cancel_task(&task.id).unwrap().unwrap();
        assert_eq!(cancelled.state, "cancelled");
        assert!(store.cancel_task(&task.id).unwrap().is_none());

        // The daemon stops the external process first, then calls these two
        // idempotent store helpers to remove the record and close the session.
        store.finish_task_agents(&task.id, "cancelled").unwrap();
        store.remove_worktree_record(&task.id).unwrap();
        assert!(store.get_worktree(&task.id).unwrap().is_none());
        assert!(store
            .list_agents(&task.id)
            .unwrap()
            .iter()
            .all(|session| session.state == "cancelled"));
    }

    fn test_task(store: &Store, run_id: &str, title: &str) -> Task {
        store
            .create_task(NewTask {
                run_id: run_id.into(),
                title: title.into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 1.0,
            })
            .unwrap()
    }

    #[test]
    fn task_dependencies_validate_run_self_cycle_and_merged_state() {
        let store = Store::open_in_memory().unwrap();
        let run = store.create_run(NewRun::new("deps", "/repo")).unwrap();
        let other_run = store.create_run(NewRun::new("other", "/repo")).unwrap();
        let a = test_task(&store, &run.id, "a");
        let b = test_task(&store, &run.id, "b");
        let c = test_task(&store, &run.id, "c");
        let outside = test_task(&store, &other_run.id, "outside");

        // No dependencies is vacuously satisfied.
        assert!(store.dependencies_met(&a.id).unwrap());

        store.add_task_dependency(&a.id, &b.id).unwrap();
        // Re-adding the same edge is idempotent.
        store.add_task_dependency(&a.id, &b.id).unwrap();
        assert_eq!(
            store.task_dependency_ids(&a.id).unwrap(),
            vec![b.id.clone()]
        );
        assert!(!store.dependencies_met(&a.id).unwrap());

        // Same-run only, no self edges, and cycles are rejected.
        assert!(matches!(
            store.add_task_dependency(&b.id, &outside.id),
            Err(StoreError::Conflict(_))
        ));
        assert!(matches!(
            store.add_task_dependency(&b.id, &b.id),
            Err(StoreError::Invalid(_))
        ));
        assert!(matches!(
            store.add_task_dependency(&b.id, &a.id),
            Err(StoreError::Conflict(_))
        ));

        // Longer chain: a -> b -> c is fine, c -> a would close the cycle.
        store.add_task_dependency(&b.id, &c.id).unwrap();
        store.add_task_dependency(&a.id, &c.id).unwrap();
        assert!(matches!(
            store.add_task_dependency(&c.id, &a.id),
            Err(StoreError::Conflict(_))
        ));
        assert!(matches!(
            store.task_dependencies("tsk_missing"),
            Err(StoreError::NotFound(_))
        ));

        // Only a merged or cancelled dependency satisfies an edge; the
        // in-flight states do not.
        for state in ["ready", "running", "reviewing", "blocked"] {
            store.update_task_state(&b.id, state).unwrap();
            store.update_task_state(&c.id, state).unwrap();
            assert!(
                !store.dependencies_met(&a.id).unwrap(),
                "{state} must not satisfy a dependency"
            );
        }
        // A cancelled prerequisite is a deliberate outcome (dropped or
        // superseded): it satisfies its edge so a dropped dependency does not
        // deadlock the tasks downstream of it.
        store.update_task_state(&b.id, "cancelled").unwrap();
        store.update_task_state(&c.id, "cancelled").unwrap();
        assert!(store.dependencies_met(&a.id).unwrap());
        // A partially landed chain still blocks until every edge is merged or
        // cancelled: b merged but c in-flight is not enough.
        store.update_task_state(&b.id, "merged").unwrap();
        store.update_task_state(&c.id, "running").unwrap();
        assert!(!store.dependencies_met(&a.id).unwrap());
        store.update_task_state(&c.id, "merged").unwrap();
        assert!(store.dependencies_met(&a.id).unwrap());
    }

    #[test]
    fn run_base_sha_is_pinned_and_required() {
        let store = Store::open_in_memory().unwrap();
        let run = store.create_run(NewRun::new("base", "/repo")).unwrap();
        assert_eq!(store.run_base_sha(&run.id).unwrap(), None);
        assert!(matches!(
            store.require_run_base_sha(&run.id),
            Err(StoreError::Conflict(_))
        ));
        assert!(matches!(
            store.set_run_base_sha(&run.id, "   "),
            Err(StoreError::Invalid(_))
        ));

        let pinned = store.set_run_base_sha(&run.id, "abc123").unwrap();
        assert_eq!(pinned.base_sha.as_deref(), Some("abc123"));
        assert_eq!(store.require_run_base_sha(&run.id).unwrap(), "abc123");
        // Re-pinning the same commit is idempotent; a different one conflicts.
        store.set_run_base_sha(&run.id, "abc123").unwrap();
        assert!(matches!(
            store.set_run_base_sha(&run.id, "def456"),
            Err(StoreError::Conflict(_))
        ));

        // A resolved base can be supplied atomically at creation.
        let mut input = NewRun::new("atomic", "/repo");
        input.base_sha = Some("feedface".into());
        let created = store.create_run(input).unwrap();
        assert_eq!(created.base_sha.as_deref(), Some("feedface"));
        assert_eq!(store.require_run_base_sha(&created.id).unwrap(), "feedface");

        let mut empty = NewRun::new("empty", "/repo");
        empty.base_sha = Some("  ".into());
        assert!(matches!(
            store.create_run(empty),
            Err(StoreError::Invalid(_))
        ));
        assert!(matches!(
            store.require_run_base_sha("run_missing"),
            Err(StoreError::NotFound(_))
        ));
    }

    #[test]
    fn reviewer_spend_is_isolated_from_implementer_budgets() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("review budget", "/repo"))
            .unwrap();
        let task = test_task(&store, &run.id, "work");
        assert_eq!(store.reviewer_spend(&run.id).unwrap().budget_usd, 0.0);
        assert_eq!(store.reviewer_budget_remaining(&run.id).unwrap(), None);
        assert!(!store.reviewer_budget_exhausted(&run.id).unwrap());

        store.set_reviewer_budget(&run.id, 1.0).unwrap();
        store.add_task_spend(&task.id, 0.4).unwrap();
        store.add_run_spend(&run.id, 0.4).unwrap();
        assert_eq!(store.add_reviewer_spend(&run.id, 0.25).unwrap(), 0.25);
        assert_eq!(store.add_reviewer_spend(&run.id, 0.5).unwrap(), 0.75);

        // Reviewer spend never charges the task or the implementer run budget.
        assert_eq!(store.get_task(&task.id).unwrap().unwrap().spent_usd, 0.4);
        assert_eq!(store.get_run(&run.id).unwrap().unwrap().spent_usd, 0.4);
        assert_eq!(store.reviewer_spend(&run.id).unwrap().spent_usd, 0.75);
        assert_eq!(
            store.reviewer_budget_remaining(&run.id).unwrap(),
            Some(0.25)
        );
        assert!(!store.reviewer_budget_exhausted(&run.id).unwrap());

        store.add_reviewer_spend(&run.id, 0.25).unwrap();
        assert!(store.reviewer_budget_exhausted(&run.id).unwrap());
        assert_eq!(store.reviewer_budget_remaining(&run.id).unwrap(), Some(0.0));
        // Over-cap spend is still recorded; remaining clamps at zero.
        store.add_reviewer_spend(&run.id, 5.0).unwrap();
        assert_eq!(store.reviewer_budget_remaining(&run.id).unwrap(), Some(0.0));
        assert_eq!(store.get_run(&run.id).unwrap().unwrap().spent_usd, 0.4);

        assert!(matches!(
            store.set_reviewer_budget(&run.id, f64::NAN),
            Err(StoreError::Invalid(_))
        ));
        assert!(matches!(
            store.add_reviewer_spend(&run.id, -1.0),
            Err(StoreError::Invalid(_))
        ));
        assert!(matches!(
            store.reviewer_spend("run_missing"),
            Err(StoreError::NotFound(_))
        ));
    }

    #[test]
    fn attempt_and_reviewer_counts_use_roles() {
        let store = Store::open_in_memory().unwrap();
        let run = store.create_run(NewRun::new("counts", "/repo")).unwrap();
        let task = test_task(&store, &run.id, "work");
        store
            .create_agent_session(&task.id, "kongchi-implementer", "s1", None)
            .unwrap();
        store.finish_agent_session("s1", "finished").unwrap();
        store
            .create_agent_session(&task.id, "kongchi-implementer", "s2", None)
            .unwrap();
        // Integrator and reviewer sessions must not count as implementer retries.
        store
            .create_agent_session(&task.id, "integrator", "s3", None)
            .unwrap();
        store
            .create_agent_session(&task.id, "kongchi-reviewer", "s4", None)
            .unwrap();
        assert_eq!(store.count_implementer_attempts(&task.id).unwrap(), 2);

        let other = test_task(&store, &run.id, "other");
        store
            .create_agent_session(&other.id, "kongchi-reviewer", "s5", None)
            .unwrap();
        assert_eq!(store.count_active_reviewers().unwrap(), 2);
        store.finish_agent_session("s4", "finished").unwrap();
        store.finish_agent_session("s5", "finished").unwrap();
        assert_eq!(store.count_active_reviewers().unwrap(), 0);
    }

    #[test]
    fn implementer_attempt_budget_restarts_after_a_changeset() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("attempt budget", "/repo"))
            .unwrap();
        let task = test_task(&store, &run.id, "work");
        // Before any submission the counter is the lifetime session count.
        store
            .create_agent_session(&task.id, "kongchi-implementer", "s1", None)
            .unwrap();
        store
            .create_agent_session(&task.id, "kongchi-implementer", "s2", None)
            .unwrap();
        assert_eq!(store.count_implementer_attempts(&task.id).unwrap(), 2);
        // A submission starts a fresh retry budget: only sessions created
        // since the changeset count, so a long-lived task is not exhausted
        // by its first post-submission failure. The brief gap keeps the
        // changeset timestamp strictly after the pre-submission sessions
        // even though store timestamps carry millisecond precision.
        std::thread::sleep(std::time::Duration::from_millis(2));
        store
            .create_changeset(&task.id, "base", "head", "summary", "sha256", &[])
            .unwrap();
        assert_eq!(store.count_implementer_attempts(&task.id).unwrap(), 0);
        store
            .create_agent_session(&task.id, "kongchi-implementer", "s3", None)
            .unwrap();
        assert_eq!(store.count_implementer_attempts(&task.id).unwrap(), 1);
    }

    #[test]
    fn agent_context_round_trips_with_sections() {
        let store = Store::open_in_memory().unwrap();
        let run = store.create_run(NewRun::new("context", "/repo")).unwrap();
        let task = create_scoped_task(&store, &run.id, "context task", &["src/a.js"]);
        let session = store
            .create_agent_session(&task.id, "kongchi-implementer", "ses_ctx", None)
            .unwrap();
        let section = AgentContextSection {
            label: "Task scope".into(),
            kind: "scope".into(),
            text: "src/a.js".into(),
            bytes: 8,
            estimated_tokens: 2,
        };
        let context = store
            .create_agent_context(NewAgentContext {
                agent_session_id: session.id.clone(),
                run_id: Some(run.id.clone()),
                prompt: "Task scope: src/a.js".into(),
                sections: vec![section.clone()],
                bytes: 21,
                estimated_tokens: 6,
            })
            .unwrap();
        assert_eq!(context.task_id, task.id);
        assert_eq!(context.role, "kongchi-implementer");
        assert_eq!(context.run_id.as_deref(), Some(run.id.as_str()));
        assert_eq!(context.sections, vec![section]);
        assert_eq!(
            store.agent_context(&session.id).unwrap().unwrap().prompt,
            "Task scope: src/a.js"
        );
        assert_eq!(store.list_agent_contexts(&task.id).unwrap().len(), 1);
    }

    #[test]
    fn agent_transcript_round_trips_and_appends_new_messages() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("transcript", "/repo"))
            .unwrap();
        let task = create_scoped_task(&store, &run.id, "transcript task", &["src/a.js"]);
        let session = store
            .create_agent_session(&task.id, "kongchi-implementer", "ses_transcript", None)
            .unwrap();
        let first = store
            .create_agent_transcript(NewAgentTranscript {
                agent_session_id: session.id.clone(),
                run_id: None,
                messages: serde_json::json!({
                    "data": [{"type": "assistant", "content": [{"type": "text", "text": "first"}]}]
                }),
                bytes: 12,
            })
            .unwrap();
        assert_eq!(first.task_id, task.id);
        assert_eq!(first.role, "kongchi-implementer");
        assert_eq!(first.run_id.as_deref(), Some(run.id.as_str()));
        assert_eq!(first.messages["data"][0]["content"][0]["text"], "first");

        // A later capture appends only the messages beyond the stored index
        // and keeps the stored row (same id); the bytes describe the merged
        // stream, not just the incoming slice.
        let second = store
            .create_agent_transcript(NewAgentTranscript {
                agent_session_id: session.id.clone(),
                run_id: Some(run.id.clone()),
                messages: serde_json::json!({
                    "data": [
                        {"type": "assistant", "content": [{"type": "text", "text": "first"}]},
                        {"type": "assistant", "content": [{"type": "text", "text": "second"}]}
                    ]
                }),
                bytes: 20,
            })
            .unwrap();
        assert_eq!(second.id, first.id);
        assert_eq!(second.messages["data"].as_array().unwrap().len(), 2);
        assert_eq!(second.messages["data"][1]["content"][0]["text"], "second");
        let stored = store.agent_transcript(&session.id).unwrap().unwrap();
        assert_eq!(stored.messages["data"].as_array().unwrap().len(), 2);
        assert_eq!(
            stored.bytes,
            serde_json::to_string(&second.messages).unwrap().len() as u64
        );
    }

    #[test]
    fn agent_transcript_capture_skips_noop_captures_and_refreshes_the_tail() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("transcript lifecycle", "/repo"))
            .unwrap();
        let task = create_scoped_task(&store, &run.id, "lifecycle task", &["src/a.js"]);
        let session = store
            .create_agent_session(&task.id, "kongchi-implementer", "ses_lifecycle", None)
            .unwrap();
        let message = |text: &str| {
            serde_json::json!({
                "type": "assistant",
                "content": [{"type": "text", "text": text}]
            })
        };
        store
            .create_agent_transcript(NewAgentTranscript {
                agent_session_id: session.id.clone(),
                run_id: None,
                messages: serde_json::json!({"data": [message("one"), message("two")]}),
                bytes: 0,
            })
            .unwrap();
        let stored = store.agent_transcript(&session.id).unwrap().unwrap();

        // A capture with nothing new (same count, unchanged tail) keeps the
        // row untouched — no rewrite, created_at pinned.
        std::thread::sleep(std::time::Duration::from_millis(15));
        store
            .create_agent_transcript(NewAgentTranscript {
                agent_session_id: session.id.clone(),
                run_id: None,
                messages: serde_json::json!({"data": [message("one"), message("two")]}),
                bytes: 0,
            })
            .unwrap();
        let untouched = store.agent_transcript(&session.id).unwrap().unwrap();
        assert_eq!(untouched.created_at, stored.created_at);
        assert_eq!(untouched.bytes, stored.bytes);

        // An in-flight tail that grew in place (same count, changed newest
        // message) is refreshed even though the index count did not change.
        std::thread::sleep(std::time::Duration::from_millis(15));
        store
            .create_agent_transcript(NewAgentTranscript {
                agent_session_id: session.id.clone(),
                run_id: None,
                messages: serde_json::json!({"data": [message("one"), message("two, refined")]}),
                bytes: 0,
            })
            .unwrap();
        let refreshed = store.agent_transcript(&session.id).unwrap().unwrap();
        assert_eq!(
            refreshed.messages["data"][1]["content"][0]["text"],
            "two, refined"
        );
        assert_ne!(refreshed.created_at, stored.created_at);
        assert_eq!(refreshed.id, stored.id);

        // Appending beyond the stored index still works after a refresh.
        store
            .create_agent_transcript(NewAgentTranscript {
                agent_session_id: session.id.clone(),
                run_id: None,
                messages: serde_json::json!({
                    "data": [message("one"), message("two, refined"), message("three")]
                }),
                bytes: 0,
            })
            .unwrap();
        let appended = store.agent_transcript(&session.id).unwrap().unwrap();
        assert_eq!(appended.messages["data"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn transcript_search_is_run_scoped_ranks_and_excerpts() {
        let store = Store::open_in_memory().unwrap();
        let run_a = store
            .create_run(NewRun::new("search a", "/repo-a"))
            .unwrap();
        let run_b = store
            .create_run(NewRun::new("search b", "/repo-b"))
            .unwrap();
        // SD-05 convention (matches the daemon and the other store tests):
        // task roles come from the TASK_ROLES whitelist; agent sessions carry
        // the `kongchi-<role>` persona name, which transcripts inherit.
        let record = |run: &Run, role: &str, session_id: &str, messages: serde_json::Value| {
            let task = store
                .create_task(NewTask {
                    run_id: run.id.clone(),
                    title: format!("task {session_id}"),
                    name: None,
                    role: role.into(),
                    priority: 10,
                    budget_usd: 0.5,
                })
                .unwrap();
            let session = store
                .create_agent_session(&task.id, &format!("kongchi-{role}"), session_id, None)
                .unwrap();
            let bytes = serde_json::to_string(&messages).unwrap().len() as u64;
            store
                .create_agent_transcript(NewAgentTranscript {
                    agent_session_id: session.id,
                    run_id: Some(run.id.clone()),
                    messages,
                    bytes,
                })
                .unwrap();
        };
        record(
            &run_a,
            "implementer",
            "ses_cache",
            serde_json::json!([
                {"agent": "kongchi-implementer", "content": [
                    {"type": "text", "text": "the nix build cache lives in /nix/store"},
                    {"type": "reasoning", "text": "reasoning about the cache location"}
                ]}
            ]),
        );
        record(
            &run_a,
            "implementer",
            "ses_flake",
            serde_json::json!([
                {"id": "msg_1", "text": "we chose nix because the flake cache is fast and reproducible"}
            ]),
        );
        record(
            &run_b,
            "reviewer",
            "ses_upstream",
            serde_json::json!([
                {"agent": "kongchi-reviewer", "content": [
                    {"type": "text", "text": "nix upstream pins differ per release"}
                ]}
            ]),
        );

        // Run scope: only run_a's transcripts, ranked by query word hits.
        // "nix flake cache" matches the flake transcript in all three words,
        // so it ranks above the cache transcript, and the excerpt carries the
        // match.
        let run_hits = store
            .search_transcripts(TranscriptSearch {
                run_id: Some(&run_a.id),
                query: "nix flake cache",
                ..Default::default()
            })
            .unwrap();
        assert_eq!(run_hits.len(), 2);
        assert!(
            run_hits[0].excerpt.contains("flake"),
            "{}",
            run_hits[0].excerpt
        );
        assert!(run_hits[0].role.contains("implementer"));
        assert!(!run_hits[0].excerpt.is_empty());

        // Repo scope: /repo-a keeps both implementer transcripts and excludes
        // run_b's reviewer transcript.
        let repo_hits = store
            .search_transcripts(TranscriptSearch {
                repo: Some("/repo-a"),
                query: "nix",
                ..Default::default()
            })
            .unwrap();
        assert_eq!(repo_hits.len(), 2);
        assert!(repo_hits.iter().all(|hit| hit.role.contains("implementer")));

        // A different repository's scope returns only its own transcript.
        let repo_b = store
            .search_transcripts(TranscriptSearch {
                repo: Some("/repo-b"),
                query: "nix",
                ..Default::default()
            })
            .unwrap();
        assert_eq!(repo_b.len(), 1);
        assert_eq!(repo_b[0].role, "kongchi-reviewer");

        // An empty query returns the newest transcripts in scope, bounded by
        // the limit.
        let recent = store
            .search_transcripts(TranscriptSearch {
                run_id: Some(&run_a.id),
                query: "",
                limit: 1,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(recent.len(), 1);
    }

    #[test]
    fn transcript_visibility_is_class_based_for_operator_reviewer_and_agents() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("visibility", "/repo-vis"))
            .unwrap();
        // One transcript per author class: two agent roles (so peers stay
        // visible to each other), a reviewer, and an operator.
        let record = |role: &str, persona: &str, session_id: &str| {
            let task = store
                .create_task(NewTask {
                    run_id: run.id.clone(),
                    title: format!("task {session_id}"),
                    name: None,
                    role: role.into(),
                    priority: 10,
                    budget_usd: 0.5,
                })
                .unwrap();
            let session = store
                .create_agent_session(&task.id, persona, session_id, None)
                .unwrap();
            let messages = serde_json::json!([{"text": format!("{persona} thoughts on the rule")}]);
            let bytes = serde_json::to_string(&messages).unwrap().len() as u64;
            store
                .create_agent_transcript(NewAgentTranscript {
                    agent_session_id: session.id,
                    run_id: Some(run.id.clone()),
                    messages,
                    bytes,
                })
                .unwrap();
        };
        record("implementer", "kongchi-implementer", "ses_vis_impl");
        record("architect", "kongchi-architect", "ses_vis_arch");
        record("reviewer", "kongchi-reviewer", "ses_vis_rev");
        record("implementer", "kongchi-operator", "ses_vis_op");

        let search = |caller_role: Option<&str>| {
            store
                .search_transcripts(TranscriptSearch {
                    run_id: Some(&run.id),
                    query: "",
                    limit: 50,
                    caller_role,
                    ..Default::default()
                })
                .unwrap()
        };

        // An unfiltered caller sees all four transcripts.
        assert_eq!(search(None).len(), 4);
        // The operator reads everyone's transcripts.
        assert_eq!(search(Some("operator")).len(), 4);
        // An agent caller sees agent-authored transcripts only: both agent
        // roles (peers), but not the reviewer's or the operator's.
        let mut agent_hits = search(Some("implementer"));
        agent_hits.sort_by(|a, b| a.role.cmp(&b.role));
        assert_eq!(agent_hits.len(), 2);
        assert_eq!(agent_hits[0].role, "kongchi-architect");
        assert_eq!(agent_hits[1].role, "kongchi-implementer");
        // A reviewer caller sees only reviewer transcripts.
        let reviewer_hits = search(Some("reviewer"));
        assert_eq!(reviewer_hits.len(), 1);
        assert_eq!(reviewer_hits[0].role, "kongchi-reviewer");
    }

    #[test]
    fn search_and_file_history_cover_runs_tasks_notes_reviews_messages_and_files() {
        let store = Store::open_in_memory().unwrap();
        let run = store.create_run(NewRun::new("alpha run", "/repo")).unwrap();
        let other_run = store.create_run(NewRun::new("beta run", "/other")).unwrap();
        let task = create_scoped_task(&store, &run.id, "alpha task", &["src/alpha.rs"]);
        let sibling = create_scoped_task(&store, &run.id, "sibling", &["src/sibling.rs"]);
        let other = create_scoped_task(&store, &other_run.id, "beta task", &["src/beta.rs"]);
        let changeset = store
            .create_changeset(
                &task.id,
                "base",
                "head",
                "alpha change",
                "hash",
                &["src/alpha.rs".into()],
            )
            .unwrap();
        store
            .create_review(NewReview {
                task_id: task.id.clone(),
                head_sha: changeset.head_sha.clone(),
                reviewer: "kongchi-reviewer".into(),
                verdict: "approve".into(),
                confidence: 1.0,
                notes: Some("alpha review notes".into()),
                findings: vec![],
            })
            .unwrap();
        let session = store
            .create_agent_session(&task.id, "kongchi-implementer", "ses_search", None)
            .unwrap();
        store
            .create_agent_message(NewAgentMessage {
                run_id: run.id.clone(),
                from_task_id: task.id.clone(),
                from_session_id: session.session_id.clone(),
                to_task_id: sibling.id.clone(),
                kind: "note".into(),
                body: "alpha message body".into(),
            })
            .unwrap();
        store
            .write_repo_note(RepoNoteWrite {
                repo: "/repo",
                path: "build/alpha-note",
                title: Some("Alpha note"),
                body: "alpha note body",
                tags: &[],
                author_kind: "human",
                author_task_id: None,
                author_role: Some("human"),
                expected_revision: None,
                pinned: None,
            })
            .unwrap();
        store
            .write_repo_note(RepoNoteWrite {
                repo: "/other",
                path: "build/beta-note",
                title: Some("Beta note"),
                body: "beta note body",
                tags: &[],
                author_kind: "human",
                author_task_id: None,
                author_role: Some("human"),
                expected_revision: None,
                pinned: None,
            })
            .unwrap();

        let results = store.search(Some("/repo"), "alpha", 10).unwrap();
        assert!(results.runs.iter().any(|entry| entry.id == run.id));
        assert!(results.tasks.iter().any(|entry| entry.id == task.id));
        assert!(results
            .notes
            .iter()
            .any(|entry| entry.path == "build/alpha-note"));
        assert!(results.reviews.iter().any(|entry| entry.task_id == task.id));
        assert!(results
            .messages
            .iter()
            .any(|entry| entry.body.contains("alpha message")));
        assert!(results
            .files
            .iter()
            .any(|entry| entry.path == "src/alpha.rs"));
        assert!(!results.tasks.iter().any(|entry| entry.id == other.id));

        let hits = store.file_history("/repo", "src/alpha.rs", 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].task_id, task.id);
        assert!(store
            .file_history("/repo", "src/beta.rs", 10)
            .unwrap()
            .is_empty());

        // Removing a repository hides its history from global search too.
        store.add_repo("/other", "other").unwrap();
        store.remove_repo("/other").unwrap();
        let hidden = store.search(None, "beta", 10).unwrap();
        assert!(hidden.runs.is_empty());
        assert!(hidden.tasks.is_empty());
        assert!(hidden.notes.is_empty());
    }

    #[test]
    fn run_activity_combines_tasks_changesets_reviews_and_messages() {
        let store = Store::open_in_memory().unwrap();
        let run = store.create_run(NewRun::new("activity", "/repo")).unwrap();
        let task = create_scoped_task(&store, &run.id, "activity task", &["src/a.rs"]);
        let sibling = create_scoped_task(&store, &run.id, "sibling", &["src/b.rs"]);
        let changeset = store
            .create_changeset(
                &task.id,
                "base",
                "head",
                "activity change",
                "hash",
                &["src/a.rs".into()],
            )
            .unwrap();
        store
            .create_review(NewReview {
                task_id: task.id.clone(),
                head_sha: changeset.head_sha,
                reviewer: "kongchi-reviewer".into(),
                verdict: "approve".into(),
                confidence: 1.0,
                notes: Some("looks good".into()),
                findings: vec![],
            })
            .unwrap();
        let session = store
            .create_agent_session(&task.id, "kongchi-implementer", "ses_activity", None)
            .unwrap();
        store
            .create_agent_message(NewAgentMessage {
                run_id: run.id.clone(),
                from_task_id: task.id.clone(),
                from_session_id: session.session_id,
                to_task_id: sibling.id,
                kind: "note".into(),
                body: "activity message".into(),
            })
            .unwrap();

        let activity = store.run_activity(&run.id, 100).unwrap();
        assert!(activity.iter().any(|event| event.kind == "task"));
        assert!(activity.iter().any(|event| event.kind == "changeset"));
        assert!(activity.iter().any(|event| event.kind == "review"));
        assert!(activity.iter().any(|event| event.kind == "agent"));
        assert!(activity.iter().any(|event| event.kind == "message"));
    }

    #[test]
    fn nix_environments_packages_and_devshell_revisions_round_trip() {
        let store = Store::open_in_memory().unwrap();
        let run = store.create_run(NewRun::new("nix", "/repo")).unwrap();
        let task = create_scoped_task(&store, &run.id, "nix task", &["src/a.js"]);
        store
            .set_run_nix_packages(&run.id, &["jq".into(), "hello".into()])
            .unwrap();
        assert_eq!(
            store.run_nix_packages(&run.id).unwrap(),
            vec!["jq", "hello"]
        );

        let mut env = std::collections::BTreeMap::new();
        env.insert("PATH".into(), "/nix/store/test/bin".into());
        store
            .upsert_nix_env(NewNixEnv {
                hash: "pkg-test".into(),
                kind: "packages".into(),
                repo: None,
                source_sha: None,
                source_hash: None,
                packages: vec!["jq".into()],
                env: env.clone(),
                env_file: "/tmp/pkg-test.json".into(),
                store_path: Some("/nix/store/test".into()),
                state: "ready".into(),
                error: None,
            })
            .unwrap();
        store.set_task_nix_env(&task.id, "pkg-test").unwrap();
        let task_env = store.task_nix_env(&task.id).unwrap().unwrap();
        assert_eq!(task_env.hash, "pkg-test");
        assert_eq!(task_env.env, env);

        let files: BTreeMap<String, String> = [
            ("flake.nix".to_owned(), "{ devShell = ...; }\n".to_owned()),
            ("flake.lock".to_owned(), "{}\n".to_owned()),
        ]
        .into_iter()
        .collect();
        let revision = store
            .ensure_repo_devshell("/repo", "source-hash", "base-sha", &files)
            .unwrap();
        assert_eq!(revision.status, "pending");
        assert_eq!(
            revision.files.as_deref(),
            Some(serde_json::to_string(&files).unwrap().as_str())
        );
        let building = store
            .set_repo_devshell_building("/repo", "source-hash")
            .unwrap();
        assert_eq!(building.status, "building");
        let approved = store
            .finish_repo_devshell_capture("/repo", "source-hash", "pkg-test", "human")
            .unwrap();
        assert_eq!(approved.status, "approved");
        assert_eq!(approved.approved_by.as_deref(), Some("human"));
        assert_eq!(approved.env_hash.as_deref(), Some("pkg-test"));
        assert_eq!(store.list_repo_devshells("/repo", 10).unwrap().len(), 1);

        // A second revision diffs against the most recent approved one, never
        // against another pending or rejected revision.
        let next_files: BTreeMap<String, String> = [(
            "flake.nix".to_owned(),
            "{ devShell = [ pkgs.nodejs ]; }\n".to_owned(),
        )]
        .into_iter()
        .collect();
        let next = store
            .ensure_repo_devshell("/repo", "source-hash-2", "later-sha", &next_files)
            .unwrap();
        assert_eq!(next.status, "pending");
        let baseline = store
            .last_approved_devshell("/repo", &next.source_hash)
            .unwrap()
            .unwrap();
        assert_eq!(baseline.source_hash, "source-hash");
        assert!(store
            .last_approved_devshell("/repo", "source-hash")
            .unwrap()
            .is_none());
    }

    #[test]
    fn dep_approval_revisions_are_keyed_on_diff_content() {
        let store = Store::open_in_memory().unwrap();
        // The same dependency delta re-detected on a later run reuses one
        // revision: ensure never downgrades or overwrites an existing row.
        let first = store
            .ensure_repo_dep_approval("/repo", "diff-hash-1", "base-sha", r#"{"manifests":[]}"#)
            .unwrap();
        assert_eq!(first.status, "pending");
        assert_eq!(first.source_sha, "base-sha");
        assert_eq!(
            first.diff.as_deref(),
            Some(r#"{"manifests":[]}"#),
            "the diff snapshot is stored for the approval request"
        );
        let again = store
            .ensure_repo_dep_approval("/repo", "diff-hash-1", "later-sha", r#"{"manifests":[]}"#)
            .unwrap();
        assert_eq!(again.source_hash, first.source_hash);
        assert_eq!(again.status, "pending");
        assert_eq!(
            again.source_sha, "base-sha",
            "an existing row is never overwritten"
        );
        // A different delta is a different revision.
        let second = store
            .ensure_repo_dep_approval("/repo", "diff-hash-2", "base-sha", r#"{"manifests":[]}"#)
            .unwrap();
        assert_eq!(second.status, "pending");
        assert_ne!(second.source_hash, first.source_hash);
        assert_eq!(store.list_repo_dep_approvals("/repo", 10).unwrap().len(), 2);
    }

    #[test]
    fn dep_approval_decision_records_actor_and_status() {
        let store = Store::open_in_memory().unwrap();
        store
            .ensure_repo_dep_approval("/repo", "diff-hash-1", "base-sha", "{}")
            .unwrap();
        store
            .ensure_repo_dep_approval("/repo", "diff-hash-2", "base-sha", "{}")
            .unwrap();
        assert_eq!(store.list_pending_dep_approvals(None, 10).unwrap().len(), 2);

        let approved = store
            .decide_repo_dep_approval("/repo", "diff-hash-1", true, "human")
            .unwrap();
        assert_eq!(approved.status, "approved");
        assert_eq!(approved.approved_by.as_deref(), Some("human"));
        assert!(approved.approved_at.is_some());
        assert!(approved.rejected_by.is_none());

        let rejected = store
            .decide_repo_dep_approval("/repo", "diff-hash-2", false, "human")
            .unwrap();
        assert_eq!(rejected.status, "rejected");
        assert_eq!(rejected.rejected_by.as_deref(), Some("human"));
        assert!(rejected.rejected_at.is_some());
        // Decided revisions drop out of the pending list.
        assert!(store
            .list_pending_dep_approvals(None, 10)
            .unwrap()
            .is_empty());
        // An unknown revision is a 404, not a silent no-op.
        assert!(store
            .decide_repo_dep_approval("/repo", "diff-hash-3", true, "human")
            .is_err());
    }

    #[test]
    fn console_users_sessions_grants_and_audit_round_trip() {
        let store = Store::open_in_memory().unwrap();
        let admin = store
            .create_first_console_admin(NewConsoleUser {
                name: "Owner",
                color: "#112233",
                password_hash: "hash-admin",
                is_admin: true,
            })
            .unwrap();
        assert!(admin.is_admin);
        assert_eq!(store.console_user_count().unwrap(), 1);
        assert!(matches!(
            store.create_first_console_admin(NewConsoleUser {
                name: "Second",
                color: "#445566",
                password_hash: "hash-second",
                is_admin: true,
            }),
            Err(StoreError::Conflict(_))
        ));
        let secret = store.console_user_by_name("owner").unwrap().unwrap();
        assert_eq!(secret.user.id, admin.id);
        assert_eq!(secret.password_hash, "hash-admin");

        let user = store
            .create_console_user(NewConsoleUser {
                name: "Alice",
                color: "#abcdef",
                password_hash: "hash-alice",
                is_admin: false,
            })
            .unwrap();
        store
            .set_console_user_repos(&user.id, &["/repo/a".into(), "/repo/b".into()])
            .unwrap();
        assert_eq!(
            store.console_user_repos(&user.id).unwrap(),
            vec!["/repo/a".to_owned(), "/repo/b".to_owned()]
        );

        store
            .create_console_session(&user.id, "token-hash", "2999-01-01T00:00:00.000Z")
            .unwrap();
        assert_eq!(
            store
                .console_session_user("token-hash", 7200)
                .unwrap()
                .unwrap()
                .id,
            user.id
        );
        store
            .create_console_session(&admin.id, "expired-hash", "2000-01-01T00:00:00.000Z")
            .unwrap();
        assert!(store
            .console_session_user("expired-hash", 7200)
            .unwrap()
            .is_none());

        assert!(matches!(
            store.update_console_user(
                &admin.id,
                ConsoleUserUpdate {
                    disabled: Some(true),
                    ..ConsoleUserUpdate::default()
                }
            ),
            Err(StoreError::Conflict(_))
        ));
        assert!(matches!(
            store.delete_console_user(&admin.id),
            Err(StoreError::Conflict(_))
        ));

        store
            .record_console_audit(NewConsoleAudit {
                user_id: Some(user.id.clone()),
                user_name: user.name.clone(),
                user_color: user.color.clone(),
                action: "POST /api/v1/runs".into(),
                repo: Some("/repo/a".into()),
                target: Some("/api/v1/runs".into()),
                detail: None,
                status: 201,
            })
            .unwrap();
        let audit = store.list_console_audit(10).unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].user_name, "Alice");
        assert_eq!(audit[0].status, 201);

        store.delete_console_user(&user.id).unwrap();
        assert!(store.console_user(&user.id).unwrap().is_none());
        assert!(store
            .console_session_user("token-hash", 7200)
            .unwrap()
            .is_none());
    }

    #[test]
    fn console_sessions_enforce_idle_window_and_invalidate_all() {
        let store = Store::open_in_memory().unwrap();
        let alice = store
            .create_console_user(NewConsoleUser {
                name: "Alice",
                color: "#abcdef",
                password_hash: "hash-alice",
                is_admin: false,
            })
            .unwrap();
        let bob = store
            .create_console_user(NewConsoleUser {
                name: "Bob",
                color: "#123456",
                password_hash: "hash-bob",
                is_admin: false,
            })
            .unwrap();

        // WEB-004: a session whose last_seen is older than the idle window is
        // rejected (and pruned) even though its absolute expiry is far in the
        // future. A negative window pushes the cutoff past `now`, which is
        // hermetic — no sleeping required.
        store
            .create_console_session(&alice.id, "stale-hash", "2999-01-01T00:00:00.000Z")
            .unwrap();
        assert!(store
            .console_session_user("stale-hash", -3600)
            .unwrap()
            .is_none());
        // The stale row was deleted, not merely hidden.
        assert!(store
            .console_session_user("stale-hash", 7200)
            .unwrap()
            .is_none());

        // WEB-004: a fresh session is accepted, and every successful use
        // refreshes last_seen, so repeated lookups stay valid without
        // touching expires_at.
        store
            .create_console_session(&alice.id, "fresh-hash", "2999-01-01T00:00:00.000Z")
            .unwrap();
        assert_eq!(
            store
                .console_session_user("fresh-hash", 7200)
                .unwrap()
                .unwrap()
                .id,
            alice.id
        );
        assert!(store
            .console_session_user("fresh-hash", 7200)
            .unwrap()
            .is_some());

        // WEB-004: invalidate_all_sessions is user-scoped — every session of
        // the user goes, other users' sessions survive.
        store
            .create_console_session(&bob.id, "bob-hash", "2999-01-01T00:00:00.000Z")
            .unwrap();
        assert_eq!(store.invalidate_all_sessions(&alice.id).unwrap(), 1);
        assert!(store
            .console_session_user("fresh-hash", 7200)
            .unwrap()
            .is_none());
        assert_eq!(
            store
                .console_session_user("bob-hash", 7200)
                .unwrap()
                .unwrap()
                .id,
            bob.id
        );

        // An unknown user is a NotFound, not a silent no-op.
        assert!(matches!(
            store.invalidate_all_sessions("missing-user"),
            Err(StoreError::NotFound(_))
        ));
    }

    #[test]
    fn console_auth_events_record_with_audit_conventions() {
        // WEB-003: auth events (login ok/fail, lockout, token issuance,
        // logout) must land in the console audit trail with the auth
        // conventions: nullable user_id for unresolvable identities, no
        // repo scope, and survival of user deletion (forensic trail).
        let store = Store::open_in_memory().unwrap();
        let user = store
            .create_console_user(NewConsoleUser {
                name: "Alice",
                color: "#abcdef",
                password_hash: "hash-alice",
                is_admin: false,
            })
            .unwrap();

        // Failed login + lockout of an unregistered name: user_id stays None.
        store
            .record_console_auth_event(
                ConsoleAuthEvent::LoginFailure,
                None,
                "mallory",
                Some("wrong password"),
                401,
            )
            .unwrap();
        store
            .record_console_auth_event(
                ConsoleAuthEvent::Lockout,
                None,
                "mallory",
                Some("per-name lockout after 5 failures"),
                429,
            )
            .unwrap();
        // Successful login, token issuance, and logout for a real account.
        store
            .record_console_auth_event(
                ConsoleAuthEvent::LoginSuccess,
                Some(&user.id),
                &user.name,
                None,
                200,
            )
            .unwrap();
        store
            .record_console_auth_event(
                ConsoleAuthEvent::TokenIssued,
                Some(&user.id),
                &user.name,
                None,
                200,
            )
            .unwrap();
        store
            .record_console_auth_event(
                ConsoleAuthEvent::Logout,
                Some(&user.id),
                &user.name,
                None,
                200,
            )
            .unwrap();

        // Order within one millisecond falls back to random UUID ids, so
        // assert membership rather than sequence.
        let audit = store.list_console_audit(10).unwrap();
        assert_eq!(audit.len(), 5);
        for event in [
            ConsoleAuthEvent::LoginFailure,
            ConsoleAuthEvent::Lockout,
            ConsoleAuthEvent::LoginSuccess,
            ConsoleAuthEvent::TokenIssued,
            ConsoleAuthEvent::Logout,
        ] {
            assert!(
                audit.iter().any(|row| row.action == event.as_str()),
                "missing audit row for {}",
                event.as_str()
            );
        }
        assert!(audit.iter().all(|row| row.repo.is_none()));

        // Failure rows keep user_id NULL, the attempted name, the default
        // color, the status, and the non-secret detail.
        let failure = audit
            .iter()
            .find(|row| row.action == ConsoleAuthEvent::LoginFailure.as_str())
            .unwrap();
        assert!(failure.user_id.is_none());
        assert_eq!(failure.user_name, "mallory");
        assert_eq!(failure.user_color, CONSOLE_AUTH_EVENT_COLOR);
        assert_eq!(failure.status, 401);
        assert_eq!(failure.detail.as_deref(), Some("wrong password"));

        // Deleting the user must not destroy the forensic auth trail (SD-09).
        store.delete_console_user(&user.id).unwrap();
        assert_eq!(store.list_console_audit(10).unwrap().len(), 5);
    }

    #[test]
    fn devshell_rejection_during_capture_is_authoritative() {
        let store = Store::open_in_memory().unwrap();
        store
            .ensure_repo_devshell("/repo", "source-hash", "base-sha", &BTreeMap::new())
            .unwrap();
        store
            .set_repo_devshell_building("/repo", "source-hash")
            .unwrap();
        assert!(matches!(
            store.set_repo_devshell_building("/repo", "source-hash"),
            Err(StoreError::Conflict(_))
        ));
        let rejected = store
            .decide_repo_devshell("/repo", "source-hash", false, "human")
            .unwrap();
        assert_eq!(rejected.status, "rejected");
        assert_eq!(rejected.rejected_by.as_deref(), Some("human"));
        assert_eq!(rejected.approved_by, None);
        assert_eq!(rejected.approved_at, None);

        let finished = store
            .finish_repo_devshell_capture("/repo", "source-hash", "late-env", "human")
            .unwrap();
        assert_eq!(finished.status, "rejected");
        assert_eq!(finished.env_hash, None);
        assert_eq!(finished.approved_by, None);
        let failed = store
            .set_repo_devshell_error("/repo", "source-hash", "late error")
            .unwrap();
        assert_eq!(failed.status, "rejected");
        assert_eq!(failed.error, None);
    }

    #[test]
    fn reviewer_spend_backfills_for_runs_created_before_the_table() {
        let dir = std::env::temp_dir().join(format!("kongchi-store-reviewer-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.db");
        let run_id = {
            let store = Store::open(&path).unwrap();
            store.create_run(NewRun::new("legacy", "/repo")).unwrap().id
        };
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch("DROP TABLE run_reviewer_spend;")
                .unwrap();
        }
        // Reopening recreates the table and backfills one row per old run.
        let store = Store::open(&path).unwrap();
        let spend = store.reviewer_spend(&run_id).unwrap();
        assert_eq!(spend.budget_usd, 0.0);
        assert_eq!(spend.spent_usd, 0.0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dependency_replacement_validates_cycles_and_keeps_rows_unchanged_on_error() {
        let store = Store::open_in_memory().unwrap();
        let run = store.create_run(NewRun::new("deps", "/repo")).unwrap();
        let make = |title: &str| {
            store
                .create_task(NewTask {
                    run_id: run.id.clone(),
                    title: title.into(),
                    name: None,
                    role: "implementer".into(),
                    priority: 10,
                    budget_usd: 1.0,
                })
                .unwrap()
        };
        let a = make("a");
        let b = make("b");
        let c = make("c");
        store
            .set_task_dependencies(&a.id, std::slice::from_ref(&b.id))
            .unwrap();
        assert_eq!(
            store.task_dependency_ids(&a.id).unwrap(),
            vec![b.id.clone()]
        );
        store
            .set_task_dependencies(&a.id, std::slice::from_ref(&c.id))
            .unwrap();
        assert_eq!(
            store.task_dependency_ids(&a.id).unwrap(),
            vec![c.id.clone()]
        );
        // b -> a is fine, but a -> b would close a cycle and must roll back.
        store
            .set_task_dependencies(&b.id, std::slice::from_ref(&a.id))
            .unwrap();
        assert!(matches!(
            store.set_task_dependencies(&a.id, std::slice::from_ref(&b.id)),
            Err(StoreError::Conflict(_))
        ));
        assert_eq!(store.task_dependency_ids(&a.id).unwrap(), vec![c.id]);
    }

    #[test]
    fn dispatch_backoff_state_is_due_after_next_attempt_and_cancel_clears_it() {
        let store = Store::open_in_memory().unwrap();
        let run = store.create_run(NewRun::new("backoff", "/repo")).unwrap();
        let task = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "task".into(),
                name: None,
                role: "implementer".into(),
                priority: 10,
                budget_usd: 1.0,
            })
            .unwrap();
        assert!(store
            .task_dispatch_due(&task.id, "2026-01-01T00:00:00.000Z")
            .unwrap());
        let state = store
            .record_task_dispatch_failure(
                &task.id,
                "transient",
                "lock contention",
                Some("2026-01-01T00:00:10.000Z"),
                true,
            )
            .unwrap();
        assert_eq!(state.attempts, 1);
        assert!(!store
            .task_dispatch_due(&task.id, "2026-01-01T00:00:05.000Z")
            .unwrap());
        assert!(store
            .task_dispatch_due(&task.id, "2026-01-01T00:00:10.000Z")
            .unwrap());
        store
            .set_task_dispatch_reason(&task.id, "blocked", "dependency_unmet")
            .unwrap();
        let state = store.task_dispatch_state(&task.id).unwrap().unwrap();
        assert_eq!(state.attempts, 1);
        store.cancel_task(&task.id).unwrap().unwrap();
        assert!(store.task_dispatch_state(&task.id).unwrap().is_none());
    }

    #[test]
    fn review_error_is_distinct_and_never_merges() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("review error", "/repo"))
            .unwrap();
        let task = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "review failure".into(),
                name: None,
                role: "implementer".into(),
                priority: 10,
                budget_usd: 1.0,
            })
            .unwrap();
        store
            .create_changeset(&task.id, "base", "head", "work", "hash", &[])
            .unwrap();
        store.update_task_state(&task.id, "reviewing").unwrap();
        let review = store
            .record_review_error(&task.id, "head", "review_transport", "poll failed")
            .unwrap()
            .expect("review error recorded");
        assert_eq!(review.verdict, "review_error");
        assert!(!review.is_decisive());
        assert!(review
            .notes
            .as_deref()
            .unwrap_or("")
            .contains("review_transport"));
        let task = store.get_task(&task.id).unwrap().unwrap();
        assert_eq!(task.state, "review_error");
        // A later failure can replace the reason while staying in review_error.
        assert!(store
            .record_review_error(&task.id, "head", "review_budget_exhausted", "cap")
            .unwrap()
            .is_some());
        // review_error is not approved, so no merge can follow.
        assert!(store.finalize_task_merge(&task.id).unwrap().is_none());

        // A cancellation that wins the race is left untouched.
        store.cancel_task(&task.id).unwrap().unwrap();
        assert!(store
            .record_review_error(&task.id, "head", "review_cancelled", "cancelled")
            .unwrap()
            .is_none());
        assert_eq!(
            store.get_task(&task.id).unwrap().unwrap().state,
            "cancelled"
        );
        // An explicit review retry never resurrects a cancelled task.
        assert!(store.requeue_for_review(&task.id).unwrap().is_none());
        assert_eq!(
            store.get_task(&task.id).unwrap().unwrap().state,
            "cancelled"
        );
    }

    #[test]
    fn finalize_merge_requires_an_approved_task() {
        let store = Store::open_in_memory().unwrap();
        let run = store.create_run(NewRun::new("merge", "/repo")).unwrap();
        let task = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "task".into(),
                name: None,
                role: "implementer".into(),
                priority: 10,
                budget_usd: 1.0,
            })
            .unwrap();
        assert!(store.finalize_task_merge(&task.id).unwrap().is_none());
        store.update_task_state(&task.id, "approved").unwrap();
        let merged = store.finalize_task_merge(&task.id).unwrap().unwrap();
        assert_eq!(merged.state, "merged");

        // Auto-merge skipped: an approved task can wait explicitly for a human,
        // then merge without ever being resurrected from cancelled.
        let awaiting = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "awaiting".into(),
                name: None,
                role: "implementer".into(),
                priority: 10,
                budget_usd: 1.0,
            })
            .unwrap();
        store.update_task_state(&awaiting.id, "approved").unwrap();
        assert!(store
            .mark_awaiting_human_merge(&awaiting.id)
            .unwrap()
            .is_some());
        assert!(store
            .mark_awaiting_human_merge(&awaiting.id)
            .unwrap()
            .is_none());
        let merged = store.finalize_task_merge(&awaiting.id).unwrap().unwrap();
        assert_eq!(merged.state, "merged");
        // A cancelled task is never resurrected as merged.
        let other = store
            .create_task(NewTask {
                run_id: run.id,
                title: "other".into(),
                name: None,
                role: "implementer".into(),
                priority: 10,
                budget_usd: 1.0,
            })
            .unwrap();
        store.update_task_state(&other.id, "approved").unwrap();
        store.cancel_task(&other.id).unwrap().unwrap();
        assert!(store.finalize_task_merge(&other.id).unwrap().is_none());
    }

    fn create_scoped_task(store: &Store, run_id: &str, title: &str, files: &[&str]) -> Task {
        let files: Vec<String> = files.iter().map(|file| (*file).to_owned()).collect();
        store
            .create_task_with_files(
                NewTask {
                    run_id: run_id.to_owned(),
                    title: title.to_owned(),
                    name: None,
                    role: "implementer".into(),
                    priority: 50,
                    budget_usd: 0.25,
                },
                &files,
            )
            .unwrap()
    }

    #[test]
    fn archive_is_idempotent_and_default_reads_exclude_rows() {
        let store = Store::open_in_memory().unwrap();
        let run = store.create_run(NewRun::new("archive", "/repo")).unwrap();
        let task = create_scoped_task(&store, &run.id, "archived task", &[]);

        let archived = store.archive_task(&task.id, "operator").unwrap();
        assert_eq!(archived.task.id, task.id);
        assert!(store.list_tasks(&run.id).unwrap().is_empty());
        assert_eq!(
            store.list_tasks_including_archived(&run.id).unwrap().len(),
            1
        );
        assert!(store.get_task(&task.id).unwrap().is_none());
        assert!(store
            .get_task_including_archived(&task.id)
            .unwrap()
            .is_some());
        assert_eq!(store.list_archived_tasks().unwrap().len(), 1);
        assert_eq!(
            store.task_archived_at(&task.id).unwrap(),
            Some(archived.archived_at.clone())
        );

        let again = store.archive_task(&task.id, "another").unwrap();
        assert_eq!(again.archived_at, archived.archived_at);
        assert_eq!(again.archived_by, "operator");
        assert!(store.unarchive_task(&task.id).unwrap());
        assert!(!store.unarchive_task(&task.id).unwrap());
        assert_eq!(store.list_tasks(&run.id).unwrap().len(), 1);

        let archived_run = store.archive_run(&run.id, "operator").unwrap();
        assert!(store.list_runs().unwrap().is_empty());
        assert_eq!(store.list_runs_including_archived().unwrap().len(), 1);
        assert_eq!(store.count_runs().unwrap(), 0);
        assert!(store.active_runs().unwrap().is_empty());
        assert!(store.list_tasks(&run.id).unwrap().is_empty());
        assert_eq!(store.list_archived_runs().unwrap().len(), 1);
        assert_eq!(store.archive_counts().unwrap().runs, 1);
        // Tasks hidden only because their run is archived must be counted and
        // listed the same way default reads hide them.
        assert_eq!(store.archive_counts().unwrap().tasks, 1);
        assert_eq!(store.list_archived_tasks().unwrap().len(), 1);
        assert_eq!(
            store.run_archived_at(&run.id).unwrap(),
            Some(archived_run.archived_at.clone())
        );

        let again = store.archive_run(&run.id, "another").unwrap();
        assert_eq!(again.archived_at, archived_run.archived_at);
        assert_eq!(again.archived_by, "operator");
        assert!(store.unarchive_run(&run.id).unwrap());
        assert_eq!(store.list_runs().unwrap().len(), 1);
        assert_eq!(store.list_tasks(&run.id).unwrap().len(), 1);
        assert_eq!(store.archive_counts().unwrap().tasks, 0);
        assert!(store.list_archived_tasks().unwrap().is_empty());

        // The legacy delete route is now a soft delete

        // The legacy delete route is now a soft delete: rows stay readable
        // through the including-archived accessors only.
        assert!(store.delete_run(&run.id).unwrap());
        assert!(store.get_run(&run.id).unwrap().is_none());
        assert!(store.get_run_including_archived(&run.id).unwrap().is_some());
        assert!(store.list_runs().unwrap().is_empty());
        assert!(store.delete_run(&run.id).unwrap());
    }

    #[test]
    fn usage_archive_excludes_default_aggregates() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("usage archive", "/repo"))
            .unwrap();
        let task = create_scoped_task(&store, &run.id, "usage task", &[]);
        for bytes in [4_u64, 8, 12] {
            store
                .record_usage_event(NewUsageEvent {
                    event: serde_json::json!({
                        "run_id": run.id.as_str(),
                        "task_id": task.id.as_str(),
                        "kind": telemetry_kinds::PROMPT_SIZE,
                        "bytes": bytes,
                        "estimated_tokens": bytes / 4
                    }),
                })
                .unwrap();
        }

        let events = store.list_usage_events(Some(&run.id), 10).unwrap();
        assert_eq!(events.len(), 3);
        let archived = store.archive_usage_event(events[0].id, "operator").unwrap();
        assert!(archived.archived_at.is_some());
        assert_eq!(archived.archived_by.as_deref(), Some("operator"));
        let again = store.archive_usage_event(events[0].id, "another").unwrap();
        assert_eq!(again.archived_at, archived.archived_at);
        assert_eq!(again.archived_by.as_deref(), Some("operator"));

        assert_eq!(store.usage_totals(None, Some("/repo")).unwrap().events, 2);
        assert_eq!(
            store
                .usage_totals_including_archived(None, Some("/repo"))
                .unwrap()
                .events,
            3
        );
        assert_eq!(store.list_usage_events(Some(&run.id), 10).unwrap().len(), 2);
        assert_eq!(
            store
                .list_usage_events_including_archived(Some(&run.id), 10)
                .unwrap()
                .len(),
            3
        );
        assert_eq!(store.list_archived_usage_events(10).unwrap().len(), 1);
        assert_eq!(store.active_usage_event_count().unwrap(), 2);
        assert_eq!(store.archived_usage_event_count().unwrap(), 1);
        assert_eq!(store.archive_counts().unwrap().usage_events, 1);

        // The default report's retained count must describe the same rows as
        // its totals; the archive-inclusive report describes its own window.
        let report = store.usage_report(None, Some("/repo"), 10).unwrap();
        assert_eq!(report.retained_events, 2);
        assert_eq!(report.retained_events, report.totals.events);
        let archived_report = store
            .usage_report_including_archived(None, Some("/repo"), 10)
            .unwrap();
        assert_eq!(archived_report.retained_events, 3);
        assert_eq!(archived_report.totals.events, 3);

        // Archiving the run hides its remaining events by default too.
        store.archive_run(&run.id, "operator").unwrap();
        assert_eq!(store.usage_totals(None, Some("/repo")).unwrap().events, 0);
        assert_eq!(store.active_usage_event_count().unwrap(), 0);
        assert_eq!(store.archived_usage_event_count().unwrap(), 3);
        assert_eq!(store.list_archived_usage_events(10).unwrap().len(), 3);
        let report = store.usage_report(None, Some("/repo"), 10).unwrap();
        assert_eq!(report.retained_events, 0);
        assert_eq!(report.retained_events, report.totals.events);
        let archived_report = store
            .usage_report_including_archived(None, Some("/repo"), 10)
            .unwrap();
        assert_eq!(archived_report.retained_events, 3);
        assert_eq!(store.list_usage_events(Some(&run.id), 10).unwrap().len(), 0);
        assert_eq!(
            store
                .usage_totals_including_archived(None, Some("/repo"))
                .unwrap()
                .events,
            3
        );
        store.unarchive_run(&run.id).unwrap();
        assert_eq!(store.usage_totals(None, Some("/repo")).unwrap().events, 2);
        assert_eq!(store.list_archived_usage_events(10).unwrap().len(), 1);
        assert!(store.unarchive_usage_event(events[0].id).unwrap());
        assert_eq!(store.usage_totals(None, Some("/repo")).unwrap().events, 3);
    }

    #[test]
    fn scope_backfill_and_archive_columns_survive_reopen_twice() {
        let path = std::env::temp_dir().join(format!(
            "kongchi-store-scope-{}.sqlite",
            uuid::Uuid::new_v4().simple()
        ));
        let (run_id, task_id) = {
            let store = Store::open(&path).unwrap();
            let run = store.create_run(NewRun::new("backfill", "/repo")).unwrap();
            let task = create_scoped_task(&store, &run.id, "legacy scope", &["src/a.rs", "docs/"]);
            assert_eq!(
                store.task_files(&task.id).unwrap(),
                vec!["src/a.rs", "docs"]
            );
            (run.id, task.id)
        };
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute(
                "UPDATE task_files SET files_json = ?1 WHERE task_id = ?2",
                rusqlite::params![r#"["./src\\a.rs","src/a.rs","src//b.rs","docs/"]"#, task_id],
            )
            .unwrap();
        }
        for _ in 0..2 {
            let store = Store::open(&path).unwrap();
            assert_eq!(
                store.task_files(&task_id).unwrap(),
                vec!["src/a.rs", "src/b.rs", "docs"]
            );
            assert_eq!(store.get_run(&run_id).unwrap().unwrap().state, "running");
            assert_eq!(store.active_usage_event_count().unwrap(), 0);
        }
        std::fs::remove_file(&path).ok();
        std::fs::remove_file(path.with_extension("sqlite-wal")).ok();
        std::fs::remove_file(path.with_extension("sqlite-shm")).ok();
    }

    #[test]
    fn blocked_task_with_unmerged_changeset_retains_scope_until_release() {
        let store = Store::open_in_memory().unwrap();
        let run = store.create_run(NewRun::new("retain", "/repo")).unwrap();

        let blocker = create_scoped_task(&store, &run.id, "blocker", &["src/a.js"]);
        store
            .create_changeset(
                &blocker.id,
                "base",
                "head",
                "work",
                "hash",
                &["src/a.js".to_owned()],
            )
            .unwrap();
        store.update_task_state(&blocker.id, "blocked").unwrap();
        assert!(store.task_has_unmerged_changeset(&blocker.id).unwrap());
        assert!(store.task_retains_blocked_scope(&blocker.id).unwrap());
        assert_eq!(
            store.task_retained_scope(&blocker.id).unwrap(),
            Some(vec!["src/a.js".to_owned()])
        );
        assert_eq!(store.retained_blocked_scopes().unwrap().len(), 1);

        let waiter = create_scoped_task(&store, &run.id, "waiter", &["src/a.js"]);
        store.update_task_state(&waiter.id, "ready").unwrap();
        assert_eq!(
            store.scope_blocker(&waiter.id).unwrap().unwrap().id,
            blocker.id
        );

        // A different blocked+unmerged task with disjoint files does not block.
        let other = create_scoped_task(&store, &run.id, "other", &["src/other.js"]);
        store
            .create_changeset(
                &other.id,
                "base",
                "other-head",
                "work",
                "hash",
                &["src/other.js".to_owned()],
            )
            .unwrap();
        store.update_task_state(&other.id, "blocked").unwrap();
        assert_eq!(store.retained_blocked_scopes().unwrap().len(), 2);
        assert_eq!(
            store.scope_blocker(&waiter.id).unwrap().unwrap().id,
            blocker.id
        );

        // An explicit scope change replaces the retained files; clearing the
        // scope releases the path entirely.
        store
            .edit_task(
                &blocker.id,
                None,
                "operator",
                TaskEdit {
                    files: Some(vec!["docs/".to_owned()]),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(store.scope_blocker(&waiter.id).unwrap().is_none());
        assert_eq!(
            store.task_retained_scope(&blocker.id).unwrap(),
            Some(vec!["docs".to_owned()])
        );
        store
            .edit_task(
                &blocker.id,
                None,
                "operator",
                TaskEdit {
                    files: Some(Vec::new()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(store.task_retained_scope(&blocker.id).unwrap().is_none());

        // Merge releases the path.
        let merged = create_scoped_task(&store, &run.id, "merged", &["src/b.js"]);
        store
            .create_changeset(
                &merged.id,
                "base",
                "merged-head",
                "work",
                "hash",
                &["src/b.js".to_owned()],
            )
            .unwrap();
        store.update_task_state(&merged.id, "blocked").unwrap();
        let merged_waiter = create_scoped_task(&store, &run.id, "merged waiter", &["src/b.js"]);
        store.update_task_state(&merged_waiter.id, "ready").unwrap();
        assert_eq!(
            store.scope_blocker(&merged_waiter.id).unwrap().unwrap().id,
            merged.id
        );
        store.update_task_state(&merged.id, "merged").unwrap();
        assert!(!store.task_retains_blocked_scope(&merged.id).unwrap());
        assert!(store.scope_blocker(&merged_waiter.id).unwrap().is_none());

        // Cancel releases the path too.
        let cancelled = create_scoped_task(&store, &run.id, "cancelled", &["src/c.js"]);
        store
            .create_changeset(
                &cancelled.id,
                "base",
                "cancel-head",
                "work",
                "hash",
                &["src/c.js".to_owned()],
            )
            .unwrap();
        store.update_task_state(&cancelled.id, "blocked").unwrap();
        let cancel_waiter = create_scoped_task(&store, &run.id, "cancel waiter", &["src/c.js"]);
        store.update_task_state(&cancel_waiter.id, "ready").unwrap();
        assert_eq!(
            store.scope_blocker(&cancel_waiter.id).unwrap().unwrap().id,
            cancelled.id
        );
        store.cancel_task(&cancelled.id).unwrap().unwrap();
        assert!(!store.task_retains_blocked_scope(&cancelled.id).unwrap());
        assert!(store.scope_blocker(&cancel_waiter.id).unwrap().is_none());
    }

    #[test]
    fn backfill_preserves_but_never_canonicalizes_denied_nested_paths() {
        let files = vec![
            "./vendor/.git/config".to_owned(),
            "sub/.kongchi/repo.toml".to_owned(),
            "config/.env.local".to_owned(),
        ];
        for file in &files {
            assert!(canonical_task_file(file).is_err(), "{file}");
        }
        // Legacy rows are preserved verbatim rather than dropped, so a backfill
        // never makes a denied path canonical or silently weakens a scope.
        assert_eq!(canonicalize_legacy_task_files(&files), files);
    }

    #[test]
    fn usage_since_compares_instants_not_lexical_offsets() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("offset usage", "/repo"))
            .unwrap();
        store
            .record_usage_event(NewUsageEvent {
                event: serde_json::json!({
                    "at": "2026-01-01T00:00:00+00:00",
                    "run_id": run.id.as_str(),
                    "kind": telemetry_kinds::SCOPE_WAIT,
                    "waited_ms": 3_u64
                }),
            })
            .unwrap();
        let totals = store
            .usage_totals(Some("2026-01-01T00:00:00.000Z"), Some("/repo"))
            .unwrap();
        assert_eq!(totals.events, 1);
    }

    #[test]
    fn usage_including_archived_reads_newest_events_and_keeps_archived_run_history() {
        let store = Store::open_in_memory().unwrap();
        let archived_run = store
            .create_run(NewRun::new("archived usage", "/repo"))
            .unwrap();
        let archived_task = create_scoped_task(&store, &archived_run.id, "archived task", &[]);
        store
            .record_usage_event(NewUsageEvent {
                event: serde_json::json!({
                    "run_id": archived_run.id.as_str(),
                    "task_id": archived_task.id.as_str(),
                    "kind": telemetry_kinds::SCOPE_WAIT,
                    "waited_ms": 7_u64
                }),
            })
            .unwrap();
        store.archive_run(&archived_run.id, "operator").unwrap();

        let live_run = store
            .create_run(NewRun::new("live usage", "/repo"))
            .unwrap();
        let live_task = create_scoped_task(&store, &live_run.id, "live task", &[]);
        let oldest_live_id = store
            .record_usage_event(NewUsageEvent {
                event: serde_json::json!({
                    "run_id": live_run.id.as_str(),
                    "task_id": live_task.id.as_str(),
                    "kind": telemetry_kinds::SCOPE_WAIT,
                    "waited_ms": 0_u64
                }),
            })
            .unwrap()
            .id;
        for waited in 1..USAGE_EVENT_RETENTION {
            store
                .record_usage_event(NewUsageEvent {
                    event: serde_json::json!({
                        "run_id": live_run.id.as_str(),
                        "task_id": live_task.id.as_str(),
                        "kind": telemetry_kinds::SCOPE_WAIT,
                        "waited_ms": waited
                    }),
                })
                .unwrap();
        }
        store
            .archive_usage_event(oldest_live_id, "operator")
            .unwrap();
        store
            .record_usage_event(NewUsageEvent {
                event: serde_json::json!({
                    "run_id": live_run.id.as_str(),
                    "task_id": live_task.id.as_str(),
                    "kind": telemetry_kinds::SCOPE_WAIT,
                    "waited_ms": 999_999_u64
                }),
            })
            .unwrap();

        // The newest live event survives the archive-inclusive window; reading
        // the oldest N rows would drop it behind the archived/older rows.
        let including = store.usage_totals_including_archived(None, None).unwrap();
        assert_eq!(including.events, USAGE_EVENT_RETENTION);
        assert_eq!(including.scope_wait_max_ms, 999_999);
        let default = store.usage_totals(None, None).unwrap();
        assert_eq!(default.events, USAGE_EVENT_RETENTION);
        assert_eq!(default.scope_wait_max_ms, 999_999);

        // A second live repo pushes global live rows above the filtered
        // window, and archived-run history pushes total rows above the
        // retention cap. `retained_events` must still describe the rows that
        // produced `totals`, not the global row count.
        let other_run = store
            .create_run(NewRun::new("other usage", "/other"))
            .unwrap();
        let other_task = create_scoped_task(&store, &other_run.id, "other task", &[]);
        for waited in 0..5_u64 {
            store
                .record_usage_event(NewUsageEvent {
                    event: serde_json::json!({
                        "run_id": other_run.id.as_str(),
                        "task_id": other_task.id.as_str(),
                        "kind": telemetry_kinds::SCOPE_WAIT,
                        "waited_ms": waited
                    }),
                })
                .unwrap();
        }

        assert!(store.total_usage_event_count().unwrap() > USAGE_EVENT_RETENTION);
        assert!(
            store.retained_usage_event_count().unwrap()
                > store.usage_totals(None, Some("/repo")).unwrap().events
        );

        let filtered = store.usage_report(None, Some("/repo"), 10).unwrap();
        assert_eq!(filtered.retained_events, filtered.totals.events);
        assert_eq!(
            filtered.retained_events,
            store.usage_totals(None, Some("/repo")).unwrap().events
        );

        let filtered_archived = store
            .usage_report_including_archived(None, Some("/repo"), 10)
            .unwrap();
        assert_eq!(
            filtered_archived.retained_events,
            filtered_archived.totals.events
        );
        assert_eq!(
            filtered_archived.retained_events,
            store
                .usage_totals_including_archived(None, Some("/repo"))
                .unwrap()
                .events
        );
        assert!(filtered_archived.retained_events < store.total_usage_event_count().unwrap());

        let capped = store
            .usage_report_including_archived(None, None, 10)
            .unwrap();
        assert_eq!(capped.retained_events, USAGE_EVENT_RETENTION);
        assert_eq!(capped.retained_events, capped.totals.events);
        assert!(store.total_usage_event_count().unwrap() > capped.retained_events);

        // Archiving the run exempts its events from the live retention prune.
        assert_eq!(
            store
                .list_usage_events_including_archived(Some(&archived_run.id), 10)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn archived_rows_reject_state_mutations() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("archived mutations", "/repo"))
            .unwrap();
        let task = create_scoped_task(&store, &run.id, "task", &[]);
        store.archive_task(&task.id, "operator").unwrap();

        let err = store.update_task_state(&task.id, "running").unwrap_err();
        assert!(matches!(&err, StoreError::Conflict(_)), "{err}");
        assert_eq!(
            store
                .get_task_including_archived(&task.id)
                .unwrap()
                .unwrap()
                .state,
            "draft"
        );
        assert!(store.cancel_task(&task.id).is_err());
        assert!(matches!(
            store.add_task_spend(&task.id, 0.1),
            Err(StoreError::Conflict(_))
        ));
        store.unarchive_task(&task.id).unwrap();

        store.archive_run(&run.id, "operator").unwrap();
        assert!(matches!(
            store.add_task_spend(&task.id, 0.1),
            Err(StoreError::Conflict(_))
        ));
        assert!(matches!(
            store.add_run_spend(&run.id, 0.1),
            Err(StoreError::Conflict(_))
        ));
        assert!(matches!(
            store.set_run_base_sha(&run.id, "abc123"),
            Err(StoreError::Conflict(_))
        ));
        assert!(matches!(
            store.set_reviewer_budget(&run.id, 1.0),
            Err(StoreError::Conflict(_))
        ));
        assert!(matches!(
            store.add_reviewer_spend(&run.id, 0.1),
            Err(StoreError::Conflict(_))
        ));
        let err = store.update_run_state(&run.id, "paused").unwrap_err();
        assert!(matches!(&err, StoreError::Conflict(_)), "{err}");
        assert_eq!(
            store
                .get_run_including_archived(&run.id)
                .unwrap()
                .unwrap()
                .state,
            "running"
        );
        let err = store.update_task_state(&task.id, "running").unwrap_err();
        assert!(matches!(&err, StoreError::Conflict(_)), "{err}");
    }

    #[test]
    fn archive_refuses_runs_and_tasks_with_active_agents() {
        let store = Store::open_in_memory().unwrap();
        let run = store.create_run(NewRun::new("active", "/repo")).unwrap();
        let task = create_scoped_task(&store, &run.id, "task", &[]);
        let agent = store
            .create_agent_session(&task.id, "implementer", "ses_active_task", None)
            .unwrap();

        let err = store.archive_task(&task.id, "operator").unwrap_err();
        assert!(matches!(&err, StoreError::Conflict(_)), "{err}");
        assert!(store.task_archived_at(&task.id).unwrap().is_none());

        store
            .finish_agent_session(&agent.session_id, "completed")
            .unwrap();
        assert!(store.archive_task(&task.id, "operator").is_ok());
        assert!(store.unarchive_task(&task.id).unwrap());

        let agent = store
            .create_agent_session(&task.id, "implementer", "ses_active_run", None)
            .unwrap();
        let err = store.archive_run(&run.id, "operator").unwrap_err();
        assert!(matches!(&err, StoreError::Conflict(_)), "{err}");
        assert!(store.run_archived_at(&run.id).unwrap().is_none());

        store
            .finish_agent_session(&agent.session_id, "completed")
            .unwrap();
        assert!(store.archive_run(&run.id, "operator").is_ok());
    }

    #[test]
    fn failed_check_counts_groups_verify_failures() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("checks analytics", "/repo-a"))
            .unwrap();
        let task = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "implement".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 0.2,
            })
            .unwrap();
        for (command, code) in [
            ("cargo test --workspace", 1),
            ("cargo test --workspace", 1),
            ("npm test", 1),
            ("cargo test --workspace", 0),
        ] {
            store
                .create_evidence(NewEvidence {
                    task_id: task.id.clone(),
                    changeset_id: None,
                    kind: "verify".into(),
                    name: "check 1".into(),
                    command: Some(command.into()),
                    cwd: None,
                    exit_code: Some(code),
                    duration_ms: None,
                    output_sha256: None,
                    output_tail: None,
                    attestation: serde_json::json!({}),
                })
                .unwrap();
        }
        let counts = store.failed_check_counts(None, None, 10).unwrap();
        assert_eq!(
            counts,
            vec![
                ("cargo test --workspace".to_owned(), 2),
                ("npm test".to_owned(), 1),
            ],
            "passing checks excluded, failures grouped by command"
        );
        // The repo filter narrows to one repository.
        let other = store
            .create_run(NewRun::new("other repo", "/repo-b"))
            .unwrap();
        let other_task = store
            .create_task(NewTask {
                run_id: other.id.clone(),
                title: "implement".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 0.2,
            })
            .unwrap();
        store
            .create_evidence(NewEvidence {
                task_id: other_task.id,
                changeset_id: None,
                kind: "verify".into(),
                name: "check 1".into(),
                command: Some("go test ./...".into()),
                cwd: None,
                exit_code: Some(1),
                duration_ms: None,
                output_sha256: None,
                output_tail: None,
                attestation: serde_json::json!({}),
            })
            .unwrap();
        let filtered = store
            .failed_check_counts(Some("/repo-b"), None, 10)
            .unwrap();
        assert_eq!(filtered, vec![("go test ./...".to_owned(), 1)]);
    }

    #[test]
    fn conflict_file_counts_groups_conflict_paths() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("conflict analytics", "/repo"))
            .unwrap();
        let task = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "implement".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 0.2,
            })
            .unwrap();
        store
            .create_merge_conflict(
                &run.id,
                &task.id,
                "run-head-1",
                "task-head-1",
                &["src/a.rs".to_owned(), "src/b.rs".to_owned()],
            )
            .unwrap();
        store
            .create_merge_conflict(
                &run.id,
                &task.id,
                "run-head-2",
                "task-head-2",
                &["src/a.rs".to_owned()],
            )
            .unwrap();
        // A conflict belonging to an archived task drops out of the counts.
        let archived_task = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "archived".into(),
                name: None,
                role: "implementer".into(),
                priority: 10,
                budget_usd: 0.1,
            })
            .unwrap();
        store
            .create_merge_conflict(
                &run.id,
                &archived_task.id,
                "run-head-3",
                "task-head-3",
                &["src/archived.rs".to_owned()],
            )
            .unwrap();
        store.archive_task(&archived_task.id, "operator").unwrap();
        let counts = store.conflict_file_counts(None, None, 10).unwrap();
        assert_eq!(
            counts,
            vec![("src/a.rs".to_owned(), 2), ("src/b.rs".to_owned(), 1),],
            "conflict file entries counted across conflicts; archived task excluded"
        );
        let filtered = store
            .conflict_file_counts(Some("/other"), None, 10)
            .unwrap();
        assert!(
            filtered.is_empty(),
            "repo filter excludes other repositories"
        );
    }

    #[test]
    fn failure_class_counts_summarizes_breaker_state() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("failure analytics", "/repo"))
            .unwrap();
        let a = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "a".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 0.2,
            })
            .unwrap();
        let b = store
            .create_task(NewTask {
                run_id: run.id.clone(),
                title: "b".into(),
                name: None,
                role: "implementer".into(),
                priority: 50,
                budget_usd: 0.2,
            })
            .unwrap();
        // Task a trips the breaker after three identical failures; task b
        // fails once.
        for _ in 0..3 {
            store
                .record_task_failure(&a.id, failure_classes::NO_OP_SUBMIT, "fp-a", 3)
                .unwrap();
        }
        store
            .record_task_failure(&b.id, failure_classes::EMPTY_WORKTREE, "fp-b", 3)
            .unwrap();
        let counts = store.failure_class_counts(None).unwrap();
        assert_eq!(
            counts,
            vec![
                ("empty_worktree".to_owned(), 1, 0),
                ("no_op_submit".to_owned(), 1, 1),
            ],
            "one tripped no_op_submit task, one empty_worktree task"
        );
        let filtered = store.failure_class_counts(Some("/repo-b")).unwrap();
        assert!(filtered.is_empty());
    }

    #[test]
    fn abandoned_spend_by_repo_groups_dropped_work() {
        let store = Store::open_in_memory().unwrap();
        let a = store.create_run(NewRun::new("repo a", "/repo-a")).unwrap();
        let b = store.create_run(NewRun::new("repo b", "/repo-b")).unwrap();
        let task = |run_id: String, title: &str| {
            store
                .create_task(NewTask {
                    run_id,
                    title: title.into(),
                    name: None,
                    role: "implementer".into(),
                    priority: 50,
                    budget_usd: 2.0,
                })
                .unwrap()
        };
        let cancelled = task(a.id.clone(), "dropped in a");
        store.update_task_state(&cancelled.id, "cancelled").unwrap();
        store.add_task_spend(&cancelled.id, 1.25).unwrap();
        let blocked = task(a.id.clone(), "blocked in a");
        store.update_task_state(&blocked.id, "blocked").unwrap();
        store.add_task_spend(&blocked.id, 0.75).unwrap();
        let dropped = task(b.id.clone(), "dropped in b");
        store.update_task_state(&dropped.id, "cancelled").unwrap();
        store.add_task_spend(&dropped.id, 3.5).unwrap();
        // Merged tasks are not abandoned spend.
        let merged = task(b.id.clone(), "merged in b");
        store.update_task_state(&merged.id, "merged").unwrap();
        store.add_task_spend(&merged.id, 9.0).unwrap();

        let counts = store.abandoned_spend_by_repo().unwrap();
        assert_eq!(
            counts,
            vec![("/repo-b".to_owned(), 3.5), ("/repo-a".to_owned(), 2.0),],
            "cancelled/blocked spend grouped by repo, merged excluded"
        );
    }
}
