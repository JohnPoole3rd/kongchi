use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Run {
    pub id: String,
    pub goal: String,
    pub repo: String,
    pub base_branch: String,
    pub base_sha: Option<String>,
    pub state: String,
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
}

fn default_base_branch() -> String {
    "main".into()
}

fn default_risk() -> String {
    "medium".into()
}

fn default_budget() -> f64 {
    50.0
}

impl NewRun {
    pub fn new(goal: impl Into<String>, repo: impl Into<String>) -> Self {
        Self {
            goal: goal.into(),
            repo: repo.into(),
            base_branch: "main".into(),
            risk: "medium".into(),
            budget_usd: 50.0,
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
    10.0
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
