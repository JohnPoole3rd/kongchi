use std::path::Path;
use std::sync::Mutex;

use chrono::{SecondsFormat, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;

use crate::error::{Result, StoreError};
use crate::model::{
    AgentMessage, AgentSession, BrokerLease, BrokerRequest, ChangeSet, Evidence, MergeConflict,
    NewAgentMessage, NewEvidence, NewOperatorMessage, NewReview, NewRun, NewTask, OperatorMessage,
    RepoEntry, RepoNote, RepoPlaybook, RepoPlaybookProposal, RepoPlaybookVersion, Review, Run,
    Task, Worktree,
};

const NOTE_BODY_MAX_BYTES: usize = 8 * 1024;
const NOTE_PATH_MAX_CHARS: usize = 120;
const NOTE_SEGMENT_MAX_CHARS: usize = 64;
const NOTE_MAX_DEPTH: usize = 4;
const NOTES_PER_REPO_MAX: usize = 200;
const NOTE_TAGS_MAX: usize = 8;
const PLAYBOOK_BODY_MAX_BYTES: usize = 16 * 1024;
const PLAYBOOK_VERSIONS_KEPT: i64 = 50;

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

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    goal TEXT NOT NULL,
    repo TEXT NOT NULL,
    base_branch TEXT NOT NULL,
    base_sha TEXT,
    state TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'auto',
    plan_approved_at TEXT,
    risk TEXT NOT NULL,
    budget_usd REAL NOT NULL,
    spent_usd REAL NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS runs_state_idx ON runs(state);

CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    role TEXT NOT NULL,
    risk TEXT NOT NULL,
    state TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 50,
    budget_usd REAL NOT NULL DEFAULT 0,
    spent_usd REAL NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS tasks_run_idx ON tasks(run_id, state);
CREATE UNIQUE INDEX IF NOT EXISTS tasks_integrator_unique
    ON tasks(run_id) WHERE role = 'integrator' AND state != 'cancelled';

CREATE TABLE IF NOT EXISTS task_files (
    task_id TEXT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    files_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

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
    run_id TEXT NOT NULL,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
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

CREATE TABLE IF NOT EXISTS merge_conflicts (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    resolution_task_id TEXT,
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
        let conn = self.lock()?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        conn.execute_batch(SCHEMA)?;
        ensure_column(&conn, "runs", "mode", "TEXT NOT NULL DEFAULT 'auto'")?;
        ensure_column(&conn, "runs", "plan_approved_at", "TEXT")?;
        ensure_column(
            &conn,
            "agent_messages",
            "from_operator",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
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
        let id = format!("run_{}", Uuid::new_v4().simple());
        let now = now();
        let state = if input.mode == "auto" {
            "running"
        } else {
            "plan_review"
        };
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO runs
             (id, goal, repo, base_branch, base_sha, state, mode, plan_approved_at,
              risk, budget_usd, spent_usd, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6, NULL, ?7, ?8, 0, ?9, ?9)",
            params![
                id,
                input.goal,
                input.repo,
                input.base_branch,
                state,
                input.mode,
                input.risk,
                input.budget_usd,
                now,
            ],
        )?;
        drop(conn);
        self.get_run(&id)?
            .ok_or_else(|| StoreError::NotFound(id.clone()))
    }

    pub fn get_run(&self, id: &str) -> Result<Option<Run>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, goal, repo, base_branch, base_sha, state, mode, plan_approved_at, risk,
                    budget_usd, spent_usd, created_at, updated_at
             FROM runs WHERE id = ?1",
            params![id],
            map_run,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn list_runs(&self) -> Result<Vec<Run>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, goal, repo, base_branch, base_sha, state, mode, plan_approved_at, risk,
                    budget_usd, spent_usd, created_at, updated_at
             FROM runs ORDER BY created_at DESC, id DESC LIMIT 200",
        )?;
        let rows = statement.query_map([], map_run)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn count_runs(&self) -> Result<usize> {
        let conn = self.lock()?;
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM runs", [], |row| row.get(0))?;
        Ok(count as usize)
    }

    pub fn active_runs(&self) -> Result<Vec<Run>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, goal, repo, base_branch, base_sha, state, mode, plan_approved_at, risk,
                    budget_usd, spent_usd, created_at, updated_at
             FROM runs WHERE state = 'running' ORDER BY created_at ASC",
        )?;
        let rows = statement.query_map([], map_run)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn delete_run(&self, id: &str) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn.execute("DELETE FROM runs WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    pub fn approve_plan(&self, run_id: &str) -> Result<Run> {
        let now = now();
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE runs SET state = 'running', plan_approved_at = ?1, updated_at = ?1
             WHERE id = ?2 AND state = 'plan_review'",
            params![now, run_id],
        )?;
        if changed == 0 {
            return Err(StoreError::Conflict(format!(
                "run {run_id} is not awaiting plan approval"
            )));
        }
        conn.execute(
            "UPDATE tasks SET state = 'ready', updated_at = ?1
             WHERE run_id = ?2 AND state = 'draft'",
            params![now, run_id],
        )?;
        drop(conn);
        self.get_run(run_id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))
    }

    pub fn list_tasks_by_state(&self, run_id: &str, state: &str) -> Result<Vec<Task>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, run_id, title, role, risk, state, priority,
                    budget_usd, spent_usd, created_at, updated_at
             FROM tasks WHERE run_id = ?1 AND state = ?2
             ORDER BY priority DESC, created_at ASC",
        )?;
        let rows = statement.query_map(params![run_id, state], map_task)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn ready_tasks(&self, run_id: &str) -> Result<Vec<Task>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, run_id, title, role, risk, state, priority,
                    budget_usd, spent_usd, created_at, updated_at
             FROM tasks WHERE run_id = ?1 AND state = 'ready'
             ORDER BY priority DESC, created_at ASC",
        )?;
        let rows = statement.query_map(params![run_id], map_task)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn count_active_tasks(&self) -> Result<u32> {
        let conn = self.lock()?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM tasks
             WHERE state IN ('assigned','running','submitted','verifying','reviewing',
                             'changes_requested','merging')",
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
        if input.title.chars().count() > 200 {
            return Err(StoreError::Conflict(
                "task title must be 200 characters or fewer; put the spec in a task note".into(),
            ));
        }
        let Some(run) = self.get_run(&input.run_id)? else {
            return Err(StoreError::NotFound(format!("run {}", input.run_id)));
        };
        if matches!(run.state.as_str(), "done" | "deleting") {
            return Err(StoreError::Conflict(format!(
                "run {} is closed for new tasks",
                run.id
            )));
        }
        let integration_started = self
            .list_tasks(&run.id)?
            .iter()
            .any(|task| task.role == "integrator" && task.state != "cancelled");
        if integration_started
            && !matches!(input.role.as_str(), "conflict" | "redteam" | "red-team")
        {
            return Err(StoreError::Conflict(format!(
                "run {} is closed for new tasks: final integration has started",
                run.id
            )));
        }
        let files = if matches!(
            input.role.as_str(),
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
        tx.execute(
            "INSERT INTO tasks
             (id, run_id, title, role, risk, state, priority, budget_usd, spent_usd, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'draft', ?6, ?7, 0, ?8, ?8)",
            params![
                id,
                input.run_id,
                input.title,
                input.role,
                input.risk,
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
                    serde_json::to_string(&files).unwrap_or_else(|_| "[]".into()),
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

    /// Return the task that currently owns an overlapping file scope, if any.
    ///
    /// Overlap is a scheduling constraint, not a creation error. An active task
    /// (assigned/running/reviewing/etc.) blocks a later task; among ready
    /// tasks, the older one wins. Draft and blocked tasks do not block, so the
    /// run cannot deadlock on work that is not actually running.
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
            if matches!(
                other.state.as_str(),
                "merged" | "cancelled" | "draft" | "blocked"
            ) {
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

    pub fn get_task(&self, id: &str) -> Result<Option<Task>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, run_id, title, role, risk, state, priority,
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
            "SELECT COUNT(*) FROM agent_sessions WHERE state IN ('starting','running')",
            [],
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

    /// Every agent session left in `starting` or `running`. Used at daemon
    /// startup to reconcile work that was interrupted by a restart.
    pub fn list_active_agents(&self) -> Result<Vec<AgentSession>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, task_id, role, session_id, host, state, created_at, ended_at
             FROM agent_sessions WHERE state IN ('starting','running')
             ORDER BY created_at ASC, id ASC",
        )?;
        let rows = statement.query_map([], map_agent)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn add_task_spend(&self, task_id: &str, usd: f64) -> Result<f64> {
        let conn = self.lock()?;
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

    pub fn create_agent_message(&self, input: NewAgentMessage) -> Result<AgentMessage> {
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
        let id = format!("op_{}", Uuid::new_v4().simple());
        let data = input.data.as_ref().map(serde_json::to_string).transpose()?;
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

    pub fn create_broker_lease(
        &self,
        host: &str,
        run_id: Option<&str>,
        task_id: Option<&str>,
        expires_at: &str,
    ) -> Result<BrokerLease> {
        let id = format!("lease_{}", Uuid::new_v4().simple());
        let issued_at = now();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO broker_leases
             (id, host, run_id, task_id, issued_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, host, run_id, task_id, issued_at, expires_at],
        )?;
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
        let id = format!("chg_{}", Uuid::new_v4().simple());
        let now = now();
        let files_json = serde_json::to_string(files).unwrap_or_else(|_| "[]".into());
        let conn = self.lock()?;
        conn.execute(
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
        conn.execute(
            "UPDATE tasks SET state = 'submitted', updated_at = ?1 WHERE id = ?2",
            params![now, task_id],
        )?;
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

    pub fn create_evidence(&self, input: NewEvidence) -> Result<Evidence> {
        if self.get_task(&input.task_id)?.is_none() {
            return Err(StoreError::NotFound(format!("task {}", input.task_id)));
        }
        let changeset_id = match input.changeset_id.clone() {
            Some(id) => Some(id),
            None => self
                .get_changeset(&input.task_id)?
                .map(|changeset| changeset.id),
        };
        let id = format!("evd_{}", Uuid::new_v4().simple());
        let now = now();
        let attestation = serde_json::to_string(&input.attestation).unwrap_or_else(|_| "{}".into());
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
                input.output_tail,
                attestation,
                now,
            ],
        )?;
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

    pub fn create_review(&self, input: NewReview) -> Result<Review> {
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
            "approve" | "request_changes" | "block" | "abstain"
        ) {
            return Err(StoreError::Conflict(format!(
                "invalid verdict {}",
                input.verdict
            )));
        }
        let findings_json = serde_json::to_string(&input.findings).unwrap_or_else(|_| "[]".into());
        let id = format!("rev_{}", Uuid::new_v4().simple());
        let now = now();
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
                input.confidence.clamp(0.0, 1.0),
                input.notes,
                findings_json,
                now,
            ],
        )?;
        let next_state = match input.verdict.as_str() {
            "approve" => "approved",
            "request_changes" => "changes_requested",
            "block" => "blocked",
            _ => "reviewing",
        };
        conn.execute(
            "UPDATE tasks SET state = ?1, updated_at = ?2 WHERE id = ?3",
            params![next_state, now, task.id],
        )?;
        drop(conn);
        self.list_reviews(&task.id)?
            .into_iter()
            .find(|review| review.id == id)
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

    pub fn update_run_state(&self, id: &str, state: &str) -> Result<Run> {
        let now = now();
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE runs SET state = ?1, updated_at = ?2 WHERE id = ?3",
            params![state, now, id],
        )?;
        drop(conn);
        if changed == 0 {
            return Err(StoreError::NotFound(format!("run {id}")));
        }
        self.get_run(id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {id}")))
    }

    pub fn update_task_state(&self, id: &str, state: &str) -> Result<Task> {
        let now = now();
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE tasks SET state = ?1, updated_at = ?2 WHERE id = ?3",
            params![state, now, id],
        )?;
        drop(conn);
        if changed == 0 {
            return Err(StoreError::NotFound(format!("task {id}")));
        }
        self.get_task(id)?
            .ok_or_else(|| StoreError::NotFound(format!("task {id}")))
    }

    pub fn cancel_task(&self, id: &str) -> Result<Option<Task>> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE tasks SET state = 'cancelled', updated_at = ?1
             WHERE id = ?2 AND state NOT IN ('merged', 'cancelled')",
            params![now(), id],
        )?;
        drop(conn);
        if changed == 0 {
            return Ok(None);
        }
        self.get_task(id)
    }

    pub fn assign_task(&self, id: &str) -> Result<Option<Task>> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE tasks SET state = 'assigned', updated_at = ?1
             WHERE id = ?2 AND state IN ('ready', 'changes_requested')",
            params![now(), id],
        )?;
        drop(conn);
        if changed == 0 {
            return Ok(None);
        }
        self.get_task(id)
    }

    pub fn set_task_running(&self, id: &str) -> Result<Option<Task>> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE tasks SET state = 'running', updated_at = ?1
             WHERE id = ?2 AND state IN ('assigned', 'ready', 'changes_requested')",
            params![now(), id],
        )?;
        drop(conn);
        if changed == 0 {
            return Ok(None);
        }
        self.get_task(id)
    }

    pub fn list_tasks(&self, run_id: &str) -> Result<Vec<Task>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, run_id, title, role, risk, state, priority,
                    budget_usd, spent_usd, created_at, updated_at
             FROM tasks WHERE run_id = ?1 ORDER BY priority DESC, created_at ASC",
        )?;
        let rows = statement.query_map(params![run_id], map_task)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn list_all_tasks(&self, limit: usize) -> Result<Vec<Task>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, run_id, title, role, risk, state, priority,
                    budget_usd, spent_usd, created_at, updated_at
             FROM tasks ORDER BY created_at DESC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![limit as i64], map_task)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn list_recent_agent_sessions(&self, limit: usize) -> Result<Vec<AgentSession>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, task_id, role, session_id, host, state, created_at, ended_at
             FROM agent_sessions ORDER BY created_at DESC, id DESC LIMIT ?1",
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
        Ok(true)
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
}

fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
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
        repo: row.get(2)?,
        base_branch: row.get(3)?,
        base_sha: row.get(4)?,
        state: row.get(5)?,
        mode: row.get(6)?,
        plan_approved_at: row.get(7)?,
        risk: row.get(8)?,
        budget_usd: row.get(9)?,
        spent_usd: row.get(10)?,
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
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

fn normalize_task_files(files: &[String]) -> Result<Vec<String>> {
    let mut normalized = Vec::new();
    for raw in files {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.chars().count() > 256 {
            return Err(StoreError::Conflict(
                "task file scope entries must be 256 characters or fewer".into(),
            ));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(StoreError::Conflict(
                "task file scope entries must not contain control characters".into(),
            ));
        }
        if trimmed.starts_with('/') || trimmed.split(['/', '\\']).any(|segment| segment == "..") {
            return Err(StoreError::Conflict(format!(
                "task file scope {trimmed:?} must be relative and must not contain .."
            )));
        }
        let mut value = trimmed
            .trim_start_matches("./")
            .trim_end_matches('/')
            .to_owned();
        while value.contains("//") {
            value = value.replace("//", "/");
        }
        if value.is_empty() {
            continue;
        }
        if value == ".git"
            || value.starts_with(".git/")
            || value == ".kongchi"
            || value.starts_with(".kongchi/")
            || value == ".env"
            || value.starts_with(".env.")
        {
            return Err(StoreError::Conflict(format!(
                "task file scope {value:?} is always denied"
            )));
        }
        if !normalized.contains(&value) {
            normalized.push(value);
        }
    }
    if normalized.len() > 64 {
        return Err(StoreError::Conflict(
            "task file scope may list at most 64 paths".into(),
        ));
    }
    if serde_json::to_string(&normalized)
        .map(|value| value.len())
        .unwrap_or(0)
        > 8192
    {
        return Err(StoreError::Conflict(
            "task file scope must be 8 KiB or smaller".into(),
        ));
    }
    Ok(normalized)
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

fn map_task(row: &rusqlite::Row<'_>) -> rusqlite::Result<Task> {
    Ok(Task {
        id: row.get(0)?,
        run_id: row.get(1)?,
        title: row.get(2)?,
        role: row.get(3)?,
        risk: row.get(4)?,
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
                    role: "implementer".into(),
                    risk: "medium".into(),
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
        assert!(parent.to_string().contains("must not contain .."));
        let denied = create("denied", &[".git/config"]).unwrap_err();
        assert!(denied.to_string().contains("always denied"));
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
                    role: "architect".into(),
                    risk: "medium".into(),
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
                role: "implementer".into(),
                risk: "medium".into(),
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
                "kongchi/run/task",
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
                role: "implementer".into(),
                risk: "medium".into(),
                priority: 50,
                budget_usd: 0.25,
            })
            .unwrap();
        assert_eq!(task.state, "draft");
        assert!(store.ready_tasks(&run.id).unwrap().is_empty());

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
                role: "implementer".into(),
                risk: "low".into(),
                priority: 50,
                budget_usd: 1.0,
            })
            .unwrap();
        let message = store
            .create_operator_message(NewOperatorMessage {
                repo: "/repo".into(),
                run_id: run.id.clone(),
                task_id: task.id.clone(),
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
                    role: "implementer".into(),
                    risk: "low".into(),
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
}
