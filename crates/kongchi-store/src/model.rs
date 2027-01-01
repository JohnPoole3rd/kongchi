use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Run {
    pub id: String,
    /// Short, git-style name chosen by the operator (e.g. `fix-login-bug`).
    /// It names the run's git branches (`kongchi/<name>/…`); when unset the
    /// generated `id` is used instead. Unique within the repo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub goal: String,
    pub repo: String,
    pub base_branch: String,
    pub base_sha: Option<String>,
    pub state: String,
    pub mode: String,
    pub plan_approved_at: Option<String>,
    /// End of the run's working window (RFC3339). Persistent runs require it;
    /// the scheduler wraps the run up once it passes.
    pub ends_at: Option<String>,
    /// Per-run landing mode override (`land` or `pr`). When set, it wins over
    /// the repository-level setting for this run's landing; when absent the
    /// repository setting (or the `land` default) applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landing_mode: Option<String>,
    /// Soft planning envelope for the run (USD). Task budgets are independent
    /// of it: a small run budget does not shrink or reject task budgets, it
    /// only bounds the run-level spend report.
    pub budget_usd: f64,
    pub spent_usd: f64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewRun {
    pub goal: String,
    /// Optional operator-chosen short git-style name. When absent (or empty)
    /// the store derives one from `goal` and de-duplicates it per repo, so
    /// the run's branches get readable names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub repo: String,
    #[serde(default = "default_base_branch")]
    pub base_branch: String,
    /// Base commit resolved from `base_branch`. Persisted with the run so all
    /// worktrees and change sets share one immutable base.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha: Option<String>,
    /// Soft planning envelope for the run (USD). Task budgets are independent
    /// of it: this bounds the run-level spend report, not per-task budgets.
    #[serde(default = "default_budget")]
    pub budget_usd: f64,
    #[serde(default = "default_mode")]
    pub mode: String,
    /// End of the working window (RFC3339). Required for `persistent` mode;
    /// optional elsewhere, where it still gates new dispatch once it passes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<String>,
    /// Optional per-run landing mode override (`land` or `pr`). When absent,
    /// the repository-level setting (or the `land` default) applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landing_mode: Option<String>,
}

fn default_mode() -> String {
    "auto".into()
}

fn default_base_branch() -> String {
    "main".into()
}

fn default_budget() -> f64 {
    2.0
}

impl NewRun {
    pub fn new(goal: impl Into<String>, repo: impl Into<String>) -> Self {
        Self {
            goal: goal.into(),
            name: None,
            repo: repo.into(),
            base_branch: "main".into(),
            base_sha: None,
            budget_usd: 2.0,
            mode: "auto".into(),
            ends_at: None,
            landing_mode: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewTask {
    pub run_id: String,
    pub title: String,
    /// Optional operator-chosen short git-style name. When absent (or empty)
    /// the store derives one from `title` and de-duplicates it per run, so
    /// the task's branch gets a readable name (`kongchi/<run>/<name>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default = "default_role")]
    pub role: String,
    #[serde(default = "default_priority")]
    pub priority: i64,
    #[serde(default = "default_task_budget")]
    pub budget_usd: f64,
}

fn default_role() -> String {
    "implementer".into()
}

fn default_priority() -> i64 {
    50
}

fn default_task_budget() -> f64 {
    0.25
}

/// Partial edit of user-editable task fields.
///
/// `files` is the canonical write scope. The HTTP layer may accept the
/// documented `scope` alias; sending both keys is rejected by serde.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskEdit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i64>,
    #[serde(default, alias = "scope", skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskEditOutcome {
    pub task: Task,
    pub files: Vec<String>,
    /// Canonical field names that actually changed, in a stable order.
    pub changed: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSession {
    pub id: String,
    pub task_id: String,
    pub role: String,
    pub session_id: String,
    pub host: Option<String>,
    pub state: String,
    pub created_at: String,
    pub ended_at: Option<String>,
}

/// One labeled slice of the exact prompt context sent to an agent session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentContextSection {
    pub label: String,
    pub kind: String,
    pub text: String,
    pub bytes: u64,
    pub estimated_tokens: u64,
}

/// The prompt and section breakdown captured for one agent session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentContext {
    pub id: String,
    pub agent_session_id: String,
    pub task_id: String,
    pub run_id: Option<String>,
    pub role: String,
    pub prompt: String,
    pub sections: Vec<AgentContextSection>,
    pub bytes: u64,
    pub estimated_tokens: u64,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct NewAgentContext {
    pub agent_session_id: String,
    pub run_id: Option<String>,
    pub prompt: String,
    pub sections: Vec<AgentContextSection>,
    pub bytes: u64,
    pub estimated_tokens: u64,
}

/// The raw OpenCode message stream captured for one agent session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentTranscript {
    pub id: String,
    pub agent_session_id: String,
    pub task_id: String,
    pub run_id: Option<String>,
    pub role: String,
    pub messages: serde_json::Value,
    pub bytes: u64,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct NewAgentTranscript {
    pub agent_session_id: String,
    pub run_id: Option<String>,
    pub messages: serde_json::Value,
    pub bytes: u64,
}

/// One transcript search result: the producing session's role, task, and
/// timestamp, plus a bounded excerpt of the matched transcript text.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TranscriptMatch {
    pub agent_session_id: String,
    pub role: String,
    pub task_id: String,
    pub created_at: String,
    pub excerpt: String,
}

/// Search parameters for [`Store::search_transcripts`]. Transcripts are
/// searched directly; scope is the caller's run (default) or repository.
#[derive(Debug, Clone, Default)]
pub struct TranscriptSearch<'a> {
    /// Repository for `"repo"`-scope search; the caller's repository.
    pub repo: Option<&'a str>,
    /// Run for `"run"`-scope search; the caller's current run.
    pub run_id: Option<&'a str>,
    /// `"run"` (default) or `"repo"`.
    pub scope: Option<&'a str>,
    /// Words matched against flattened transcript text. An empty query
    /// returns the newest transcripts in scope.
    pub query: &'a str,
    /// Maximum transcripts returned; `0` selects the default of 10, values
    /// are clamped to 1..=50.
    pub limit: usize,
    /// Role of the caller requesting the search, which decides which
    /// authors' transcripts are visible: `None` leaves the search
    /// unfiltered; `"operator"` sees every transcript; `"reviewer"` sees
    /// only reviewer-authored transcripts; any other (agent) role sees
    /// only agent-authored transcripts. Author roles are matched after
    /// normalizing the `kongchi-` persona prefix, so both `reviewer` and
    /// `kongchi-reviewer` classify as reviewer.
    pub caller_role: Option<&'a str>,
}

/// One recorded event in a run's activity timeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunActivity {
    pub kind: String,
    pub at: String,
    pub task_id: Option<String>,
    pub task_title: Option<String>,
    pub summary: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SearchResults {
    pub runs: Vec<SearchRun>,
    pub tasks: Vec<SearchTask>,
    pub notes: Vec<SearchNote>,
    pub reviews: Vec<SearchReview>,
    pub messages: Vec<SearchMessage>,
    pub files: Vec<FileHit>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchRun {
    pub id: String,
    pub goal: String,
    pub repo: String,
    pub state: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchTask {
    pub id: String,
    pub title: String,
    pub state: String,
    pub role: String,
    pub run_id: String,
    pub run_goal: String,
    pub repo: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchNote {
    pub repo: String,
    pub path: String,
    pub title: Option<String>,
    pub body: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchReview {
    pub task_id: String,
    pub task_title: String,
    pub run_id: String,
    pub repo: String,
    pub verdict: String,
    pub notes: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchMessage {
    pub id: String,
    pub run_id: String,
    pub from_task_id: String,
    pub to_task_id: String,
    pub from_operator: bool,
    pub kind: String,
    pub body: String,
    pub created_at: String,
}

/// One task change set that touched a path, used by file search/history.
#[derive(Debug, Clone, Serialize)]
pub struct FileHit {
    pub path: String,
    pub task_id: String,
    pub task_title: String,
    pub task_state: String,
    pub run_id: String,
    pub run_goal: String,
    pub repo: String,
    pub changeset_id: String,
    pub head_sha: String,
    pub created_at: String,
}

/// A built package environment or a captured repository devshell environment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NixEnv {
    pub hash: String,
    pub kind: String,
    pub repo: Option<String>,
    pub source_sha: Option<String>,
    pub source_hash: Option<String>,
    pub packages: Vec<String>,
    pub env: std::collections::BTreeMap<String, String>,
    pub env_file: String,
    pub store_path: Option<String>,
    pub state: String,
    pub error: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct NewNixEnv {
    pub hash: String,
    pub kind: String,
    pub repo: Option<String>,
    pub source_sha: Option<String>,
    pub source_hash: Option<String>,
    pub packages: Vec<String>,
    pub env: std::collections::BTreeMap<String, String>,
    pub env_file: String,
    pub store_path: Option<String>,
    pub state: String,
    pub error: Option<String>,
}

/// One detected repository devshell revision. Approval is keyed by
/// `source_hash`, so any change to the repository's Nix files creates a new
/// pending revision.
/// A console login. Password hashes are deliberately not part of this model;
/// only the auth path fetches them separately.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleUser {
    pub id: String,
    pub name: String,
    pub color: String,
    pub is_admin: bool,
    pub disabled: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct ConsoleUserSecret {
    pub user: ConsoleUser,
    pub password_hash: String,
}

#[derive(Debug, Clone)]
pub struct NewConsoleUser<'a> {
    pub name: &'a str,
    pub color: &'a str,
    pub password_hash: &'a str,
    pub is_admin: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ConsoleUserUpdate {
    pub name: Option<String>,
    pub color: Option<String>,
    pub is_admin: Option<bool>,
    pub disabled: Option<bool>,
    pub password_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleAudit {
    pub id: String,
    pub user_id: Option<String>,
    pub user_name: String,
    pub user_color: String,
    pub action: String,
    pub repo: Option<String>,
    pub target: Option<String>,
    pub detail: Option<String>,
    pub status: i64,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct NewConsoleAudit {
    pub user_id: Option<String>,
    pub user_name: String,
    pub user_color: String,
    pub action: String,
    pub repo: Option<String>,
    pub target: Option<String>,
    pub detail: Option<String>,
    pub status: i64,
}

/// Default `user_color` for auth audit rows when no identity has been
/// established yet (failed logins, lockouts of unregistered names). The
/// console renders it as a color swatch, so keep it a valid CSS hex color.
pub const CONSOLE_AUTH_EVENT_COLOR: &str = "#888888";

/// Typed console authentication events for the audit trail (WEB-003).
///
/// The daemon's auth handlers record these on login/logout/setup and the
/// login throttle records lockouts. The [`ConsoleAuthEvent::as_str`] values
/// are stable audit `action` strings rendered by the console audit list, so
/// add new variants instead of free-form action strings at call sites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleAuthEvent {
    /// Successful login: credentials verified, session created.
    LoginSuccess,
    /// Failed login attempt (unknown name, wrong password, or disabled
    /// account). `user_name` carries the attempted name.
    LoginFailure,
    /// Login lockout engaged for one name or globally (WEB-001 throttle).
    Lockout,
    /// A session token was issued for an established identity.
    TokenIssued,
    /// Session destroyed by logout.
    Logout,
    /// First-admin bootstrap completed.
    Setup,
}

impl ConsoleAuthEvent {
    /// Stable audit `action` string for this event.
    pub fn as_str(self) -> &'static str {
        match self {
            ConsoleAuthEvent::LoginSuccess => "auth.login.success",
            ConsoleAuthEvent::LoginFailure => "auth.login.failure",
            ConsoleAuthEvent::Lockout => "auth.lockout",
            ConsoleAuthEvent::TokenIssued => "auth.token_issued",
            ConsoleAuthEvent::Logout => "auth.logout",
            ConsoleAuthEvent::Setup => "auth.setup",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoDevshell {
    pub repo: String,
    pub source_hash: String,
    pub source_sha: String,
    /// JSON object mapping each devshell file path to its content at the
    /// base commit, snapshotted when the revision was detected.
    pub files: Option<String>,
    pub status: String,
    pub env_hash: Option<String>,
    pub error: Option<String>,
    pub requested_at: String,
    pub approved_by: Option<String>,
    pub approved_at: Option<String>,
    pub rejected_by: Option<String>,
    pub rejected_at: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoDepApproval {
    pub repo: String,
    pub source_hash: String,
    /// The base commit the dependency diff was computed against, recorded as
    /// metadata (like the devshell's `source_sha`); the identity is the diff
    /// content hash, not the commit.
    pub source_sha: String,
    /// JSON of the changeset's dependency diff (added/changed/removed per
    /// manifest), snapshotted when the request was created.
    pub diff: Option<String>,
    pub status: String,
    pub requested_at: String,
    pub approved_by: Option<String>,
    pub approved_at: Option<String>,
    pub rejected_by: Option<String>,
    pub rejected_at: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewAgentMessage {
    pub run_id: String,
    pub from_task_id: String,
    pub from_session_id: String,
    pub to_task_id: String,
    #[serde(default = "default_message_kind")]
    pub kind: String,
    pub body: String,
}

fn default_message_kind() -> String {
    "note".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokerRequest {
    pub id: String,
    pub host: String,
    pub provider: String,
    pub model: Option<String>,
    pub status: i64,
    pub latency_ms: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokerLease {
    pub id: String,
    pub host: String,
    pub run_id: Option<String>,
    pub task_id: Option<String>,
    pub issued_at: String,
    pub expires_at: String,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentMessage {
    pub id: String,
    pub run_id: String,
    pub from_task_id: String,
    pub from_session_id: String,
    pub to_task_id: String,
    pub kind: String,
    pub body: String,
    pub created_at: String,
    pub read_at: Option<String>,
    /// True when the sender is the repository operator rather than a task.
    #[serde(default)]
    pub from_operator: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperatorMessage {
    pub id: String,
    pub repo: String,
    /// Optional run link: repo-level wakes (e.g. a user answering an inbox
    /// question not tied to a run) leave this `None`.
    pub run_id: Option<String>,
    /// Optional task link. See `run_id`.
    pub task_id: Option<String>,
    pub session_id: String,
    pub kind: String,
    pub body: String,
    pub data: Option<serde_json::Value>,
    pub created_at: String,
    pub read_at: Option<String>,
    pub reply: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewOperatorMessage {
    pub repo: String,
    /// Optional run link. Repo-level wakes (for example a user answering an
    /// inbox question that is not tied to a specific run) may omit it.
    #[serde(default)]
    pub run_id: Option<String>,
    /// Optional task link. Same as `run_id`: may be omitted for repo-level
    /// messages that are not scoped to one task.
    #[serde(default)]
    pub task_id: Option<String>,
    pub session_id: String,
    pub kind: String,
    pub body: String,
    #[serde(default)]
    pub data: Option<serde_json::Value>,
}

/// One question attached to an operator-to-user inbox message. The user
/// answers it in the console either by picking one of `options` (preset
/// answers) or by typing a custom answer. An empty `options` list means the
/// question is answered purely as free text.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MessageQuestion {
    /// Stable id the user's answer is keyed by (generated at creation).
    pub id: String,
    /// The question text shown to the user.
    pub question: String,
    /// Preset answers the user can pick from. May be empty (free-text only).
    #[serde(default)]
    pub options: Vec<String>,
}

/// A direct message from the repository operator to the human user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserMessage {
    pub id: String,
    pub repo: String,
    pub run_id: Option<String>,
    pub task_id: Option<String>,
    pub title: String,
    pub body: String,
    /// Optional questions the user can answer in the console. Empty when the
    /// message is a plain notification with no question.
    #[serde(default)]
    pub questions: Vec<MessageQuestion>,
    /// The user's answers keyed by question id. `None` until the user answers.
    pub answers: Option<serde_json::Value>,
    pub created_at: String,
    pub read_at: Option<String>,
    /// Set once the daemon has pushed the message to the user's notifier.
    pub notified_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewUserMessage {
    pub repo: String,
    pub run_id: Option<String>,
    pub task_id: Option<String>,
    pub title: String,
    pub body: String,
    /// Optional questions for the user to answer. Each may offer preset
    /// answers or be free-text. Not every message needs a question.
    #[serde(default)]
    pub questions: Vec<MessageQuestion>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub id: String,
    pub task_id: String,
    pub changeset_id: Option<String>,
    pub kind: String,
    pub name: String,
    pub command: Option<String>,
    pub cwd: Option<String>,
    pub exit_code: Option<i64>,
    pub duration_ms: Option<i64>,
    pub output_sha256: Option<String>,
    pub output_tail: Option<String>,
    pub attestation: serde_json::Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewEvidence {
    pub task_id: String,
    /// Bind evidence to a specific change set. Defaults to the task's latest.
    #[serde(default)]
    pub changeset_id: Option<String>,
    #[serde(default = "default_evidence_kind")]
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub exit_code: Option<i64>,
    #[serde(default)]
    pub duration_ms: Option<i64>,
    #[serde(default)]
    pub output_sha256: Option<String>,
    #[serde(default)]
    pub output_tail: Option<String>,
    #[serde(default)]
    pub attestation: serde_json::Value,
}

fn default_evidence_kind() -> String {
    "check".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub severity: String,
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default)]
    pub line: Option<u32>,
    pub title: String,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub suggestion: Option<String>,
    #[serde(default)]
    pub confidence: Option<f64>,
}

/// Stable review verdict vocabulary shared by the store and telemetry.
pub mod review_verdicts {
    pub const APPROVE: &str = "approve";
    pub const REQUEST_CHANGES: &str = "request_changes";
    pub const BLOCK: &str = "block";
    pub const ABSTAIN: &str = "abstain";
}

/// Task states added by review/merge hardening. Kept as strings because
/// `tasks.state` is already free-form and older rows must stay readable.
pub mod task_states {
    /// A review could not produce a verdict (transport, cancellation, timeout,
    /// or reviewer-budget exhaustion). This state never approves or merges.
    pub const REVIEW_ERROR: &str = "review_error";
    /// Approval succeeded but auto-merge is disabled, skipped, or failed.
    /// A human or an explicit merge request must finish the merge.
    pub const AWAITING_HUMAN_MERGE: &str = "awaiting_human_merge";
    /// Automatic retries were exhausted before verification or review could
    /// pass (failed checks, reviewer stalls, or implementer timeouts). The
    /// task needs rework: a human should fix, retry, or cancel it. Unlike
    /// [`AWAITING_HUMAN_MERGE`], merge is not the offered action.
    pub const NEEDS_REWORK: &str = "needs_rework";
}

/// Review verdict recorded by the daemon when a review fails before producing
/// an approve/request_changes/block verdict. Not accepted from review clients.
pub const REVIEW_ERROR_VERDICT: &str = "review_error";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Review {
    pub id: String,
    pub task_id: String,
    pub changeset_id: String,
    pub head_sha: String,
    pub reviewer: String,
    pub verdict: String,
    pub confidence: f64,
    pub notes: Option<String>,
    pub findings: Vec<Finding>,
    pub created_at: String,
}

impl Review {
    /// Only real verdicts settle a review. `abstain` and `review_error` never
    /// count as a decision.
    pub fn is_decisive(&self) -> bool {
        matches!(
            self.verdict.as_str(),
            review_verdicts::APPROVE | review_verdicts::REQUEST_CHANGES | review_verdicts::BLOCK
        )
    }
}

/// One row of the append-only review trail (`review_history`). Mirrors
/// [`Review`] plus the `round` counter for the head; rows are never updated
/// or deleted, so the trail outlives the resubmit cleanup of `reviews`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewHistory {
    pub id: String,
    pub task_id: String,
    pub changeset_id: String,
    pub head_sha: String,
    pub reviewer: String,
    pub verdict: String,
    pub confidence: f64,
    pub notes: Option<String>,
    pub findings_json: String,
    pub round: i64,
    pub recorded_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewReview {
    pub task_id: String,
    pub head_sha: String,
    pub reviewer: String,
    pub verdict: String,
    #[serde(default = "default_confidence")]
    pub confidence: f64,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub findings: Vec<Finding>,
}

fn default_confidence() -> f64 {
    1.0
}

/// Stable telemetry event tags emitted by `kongchi::telemetry`.
pub mod telemetry_kinds {
    pub const PROMPT_SIZE: &str = "prompt_size";
    pub const TASK_TITLE_LENGTH: &str = "task_title_length";
    pub const NOTES_USAGE: &str = "notes_usage";
    pub const SCOPE_WAIT: &str = "scope_wait";
    pub const ABANDONED_SPEND: &str = "abandoned_spend";
    pub const REVIEW_CHURN: &str = "review_churn";
}

/// One persistence write for a serialized `TelemetryEvent`.
///
/// The value is the exact wire JSON (`at`, `run_id`, `task_id`, `kind` plus
/// kind-specific fields) so the daemon can deserialize it straight into
/// `kongchi::telemetry::TelemetryEvent`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewUsageEvent {
    pub event: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageEvent {
    pub id: i64,
    pub at: String,
    pub run_id: Option<String>,
    pub task_id: Option<String>,
    pub kind: String,
    pub event: serde_json::Value,
    pub created_at: String,
    /// Set when an operator archives this retained event. Archived events are
    /// hidden from default aggregates but are never hard-deleted by archiving.
    #[serde(default)]
    pub archived_at: Option<String>,
    #[serde(default)]
    pub archived_by: Option<String>,
}

/// Aggregate field names match `kongchi::telemetry::RunUsage`/`UsageSummary`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsageTotals {
    pub events: i64,
    pub prompt_bytes: i64,
    pub prompt_tokens_estimated: i64,
    pub task_title_events: i64,
    pub task_title_max_length: i64,
    pub notes_injected: i64,
    pub notes_bytes: i64,
    pub plan_notes: i64,
    pub spec_notes: i64,
    pub handoff_notes: i64,
    pub scope_wait_ms: i64,
    pub scope_wait_max_ms: i64,
    pub abandoned_micros_usd: i64,
    pub review_verdict_changes: i64,
    pub review_changes_requested: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageRunSummary {
    pub run_id: String,
    pub usage: UsageTotals,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReviewChurn {
    pub verdict_changes: i64,
    pub changes_requested_rounds: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageReport {
    pub since: Option<String>,
    pub repo: Option<String>,
    /// Number of events in the same filtered window used for `totals` and
    /// `runs`; always equals `totals.events`.
    pub retained_events: i64,
    pub totals: UsageTotals,
    pub runs: Vec<UsageRunSummary>,
}

/// One archived run plus the archive metadata. Archive rows are additive and
/// keep the underlying `runs` row readable forever.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchivedRun {
    pub run: Run,
    pub archived_at: String,
    pub archived_by: String,
}

/// One archived task plus the archive metadata. Archiving a task never deletes
/// its changesets, evidence, reviews, or scope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchivedTask {
    pub task: Task,
    pub archived_at: String,
    pub archived_by: String,
}

/// Default-excluded archive counts for the console archive view.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArchiveCounts {
    pub runs: i64,
    pub tasks: i64,
    pub usage_events: i64,
}

/// A blocked task whose unmerged changeset still owns its normalized file
/// scope. The scheduler/claim path must treat these files as busy until the
/// task merges, is cancelled, or an explicit scope edit replaces the files.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetainedScope {
    pub task_id: String,
    pub run_id: String,
    pub title: String,
    pub changeset_id: String,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeSet {
    pub id: String,
    pub task_id: String,
    pub base_sha: String,
    pub head_sha: String,
    pub summary: String,
    pub diff_sha256: String,
    pub files: Vec<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeConflict {
    pub id: String,
    pub run_id: String,
    pub task_id: String,
    pub resolution_task_id: Option<String>,
    pub run_head: String,
    pub task_head: String,
    pub files: Vec<String>,
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Worktree {
    pub id: String,
    pub task_id: String,
    pub path: String,
    pub branch: String,
    pub base_sha: Option<String>,
    pub head_sha: Option<String>,
    pub state: String,
    pub created_at: String,
}

/// One explicit dependency edge between two tasks in the same run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskDependency {
    pub task_id: String,
    pub depends_on_task_id: String,
    pub created_at: String,
}

/// Two planned tasks that claim overlapping file scopes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeConflict {
    pub left_task_id: String,
    pub right_task_id: String,
    pub left_file: String,
    pub right_file: String,
}

/// A pair of tasks whose file scopes overlap but that carry no dependency
/// edge. They would serialize at merge time anyway, so an explicit dependency
/// (or a scope split) makes the ordering intentional instead of accidental.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImplicitSerialPair {
    pub left_task_id: String,
    pub right_task_id: String,
    /// The first file (deterministic scan order) the two scopes share.
    pub file: String,
}

/// Parallelism analysis of a run's plan: how much of the work can proceed
/// concurrently given dependency edges and file-scope overlaps. This is the
/// deterministic core of the split advisor — the checkable rules the
/// architect role's semantic decomposition is judged against.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanParallelism {
    /// Active tasks (merged and cancelled tasks are excluded).
    pub task_count: usize,
    /// The largest number of tasks sharing one topological level — an upper
    /// bound on how many tasks the scheduler can run concurrently. A value of
    /// 1 means the plan is a single serial chain.
    pub max_width: usize,
    /// Fraction of active task pairs joined by a direct dependency edge
    /// (0.0 = fully parallel, 1.0 = fully serial). Zero when fewer than two
    /// tasks are active.
    pub serial_ratio: f64,
    /// Overlapping-scope pairs with no dependency edge; see
    /// [`ImplicitSerialPair`].
    pub implicit_serial_pairs: Vec<ImplicitSerialPair>,
}

/// Reviewer spend tracked separately from implementer task and run budgets.
///
/// `budget_usd == 0` means uncapped, matching the run-budget convention. The
/// spent amount is only incremented through reviewer-specific store calls, so
/// it never consumes a task's `spent_usd` or a run's implementer spend.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewerSpend {
    pub run_id: String,
    pub budget_usd: f64,
    pub spent_usd: f64,
    pub updated_at: String,
}

/// Scheduler retry bookkeeping for one task: the last failure class and
/// reason plus the earliest time the scheduler may try again.
///
/// Kept in its own table so adding scheduler hardening does not change the
/// `Task` shape that older rows and tests already construct.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskDispatchState {
    pub task_id: String,
    pub attempts: i64,
    pub error_class: Option<String>,
    pub reason: Option<String>,
    pub next_attempt_at: Option<String>,
    pub retryable: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Task {
    pub id: String,
    pub run_id: String,
    pub title: String,
    /// Short, git-style name chosen by the operator (e.g. `fix-api-key`), or
    /// derived from `title` when unset. It names the task's git branch
    /// (`kongchi/<run>/<name>`); unique within the run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub role: String,
    pub state: String,
    pub priority: i64,
    pub budget_usd: f64,
    pub spent_usd: f64,
    pub created_at: String,
    pub updated_at: String,
}

/// Failure classes understood by `kongchi::circuit_breaker` and persisted here.
pub mod failure_classes {
    pub const NO_OP_SUBMIT: &str = "no_op_submit";
    pub const EMPTY_WORKTREE: &str = "empty_worktree";
    pub const IDENTICAL_FAILURE: &str = "identical_failure";
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskFailureState {
    pub task_id: String,
    pub failure_class: String,
    pub fingerprint: String,
    pub streak: i64,
    pub tripped: bool,
    pub reason: Option<String>,
    pub last_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoEntry {
    pub path: String,
    pub name: String,
    pub added_at: String,
}

/// Repository-level Kongchi settings, persisted in the database rather than in
/// a repo file. These are daemon-managed knobs (the same category as runs,
/// tasks, and worktrees) shared by every run of a repo. Repo-level *checks*
/// are deliberately not here: they live in the tracked `kongchi_checks.toml`
/// at the repo root so they travel with the branch they guard.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RepoSettings {
    pub base_branch: String,
    pub landing_mode: String,
    pub paths: Vec<String>,
    pub deny_paths: Vec<String>,
    pub agent_timeout_enabled: bool,
    pub agent_timeout_minutes: u64,
    pub implementer_retry_enabled: bool,
    pub implementer_retry_budget: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoNote {
    pub id: String,
    pub repo: String,
    pub path: String,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub pinned: bool,
    pub author_kind: String,
    pub author_task_id: Option<String>,
    pub author_role: Option<String>,
    pub revision: i64,
    pub created_at: String,
    pub updated_at: String,
    pub deleted_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoPlaybook {
    pub repo: String,
    pub body: String,
    pub revision: i64,
    pub updated_by_kind: String,
    pub updated_by_id: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoPlaybookVersion {
    pub id: String,
    pub repo: String,
    pub revision: i64,
    pub body: String,
    pub author_kind: String,
    pub author_id: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoPlaybookProposal {
    pub id: String,
    pub repo: String,
    pub body: String,
    pub base_revision: i64,
    pub status: String,
    pub proposed_by_kind: String,
    pub proposed_by_id: Option<String>,
    pub created_at: String,
    pub decided_at: Option<String>,
    pub decided_by: Option<String>,
    pub decision_note: Option<String>,
}

/// A Web Push subscription for the console PWA (one row per device/browser).
/// The endpoint URL is the device key; `p256dh` and `auth` are the base64url
/// encryption keys reported by `PushSubscription.toJSON()` in the browser.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushSubscription {
    pub endpoint: String,
    pub p256dh: String,
    pub auth: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Input for registering a push subscription.
#[derive(Debug, Clone)]
pub struct NewPushSubscription {
    pub endpoint: String,
    pub p256dh: String,
    pub auth: String,
}
