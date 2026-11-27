use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Run {
    pub id: String,
    pub goal: String,
    pub repo: String,
    pub base_branch: String,
    pub base_sha: Option<String>,
    pub state: String,
    pub mode: String,
    pub plan_approved_at: Option<String>,
    pub risk: String,
    pub budget_usd: f64,
    pub spent_usd: f64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewRun {
    pub goal: String,
    pub repo: String,
    #[serde(default = "default_base_branch")]
    pub base_branch: String,
    #[serde(default = "default_risk")]
    pub risk: String,
    #[serde(default = "default_budget")]
    pub budget_usd: f64,
    #[serde(default = "default_mode")]
    pub mode: String,
}

fn default_mode() -> String {
    "auto".into()
}

fn default_base_branch() -> String {
    "main".into()
}

fn default_risk() -> String {
    "medium".into()
}

fn default_budget() -> f64 {
    2.0
}

impl NewRun {
    pub fn new(goal: impl Into<String>, repo: impl Into<String>) -> Self {
        Self {
            goal: goal.into(),
            repo: repo.into(),
            base_branch: "main".into(),
            risk: "medium".into(),
            budget_usd: 2.0,
            mode: "auto".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewTask {
    pub run_id: String,
    pub title: String,
    #[serde(default = "default_role")]
    pub role: String,
    #[serde(default = "default_risk")]
    pub risk: String,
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
    pub run_id: String,
    pub task_id: String,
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
    pub run_id: String,
    pub task_id: String,
    pub session_id: String,
    pub kind: String,
    pub body: String,
    #[serde(default)]
    pub data: Option<serde_json::Value>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Task {
    pub id: String,
    pub run_id: String,
    pub title: String,
    pub role: String,
    pub risk: String,
    pub state: String,
    pub priority: i64,
    pub budget_usd: f64,
    pub spent_usd: f64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoEntry {
    pub path: String,
    pub name: String,
    pub added_at: String,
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
