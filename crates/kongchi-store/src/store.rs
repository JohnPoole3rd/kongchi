use std::path::Path;
use std::sync::Mutex;

use chrono::{SecondsFormat, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;

use crate::error::{Result, StoreError};
use crate::model::{ChangeSet, NewRun, NewTask, Run, Task, Worktree};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    goal TEXT NOT NULL,
    repo TEXT NOT NULL,
    base_branch TEXT NOT NULL,
    base_sha TEXT,
    state TEXT NOT NULL,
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

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT,
    event_type TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS events_run_idx ON events(run_id, id);
"#;

/// A single-writer SQLite store with WAL enabled.
pub struct Store {
    conn: Mutex<Connection>,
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
        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.conn.lock().map_err(|_| StoreError::Lock)
    }

    pub fn create_run(&self, input: NewRun) -> Result<Run> {
        let id = format!("run_{}", Uuid::new_v4().simple());
        let now = now();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO runs
             (id, goal, repo, base_branch, base_sha, state, risk, budget_usd, spent_usd, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, NULL, 'created', ?5, ?6, 0, ?7, ?7)",
            params![
                id,
                input.goal,
                input.repo,
                input.base_branch,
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
            "SELECT id, goal, repo, base_branch, base_sha, state, risk,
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
            "SELECT id, goal, repo, base_branch, base_sha, state, risk,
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

    pub fn create_task(&self, input: NewTask) -> Result<Task> {
        if self.get_run(&input.run_id)?.is_none() {
            return Err(StoreError::NotFound(format!("run {}", input.run_id)));
        }
        let id = format!("tsk_{}", Uuid::new_v4().simple());
        let now = now();
        let conn = self.lock()?;
        conn.execute(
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
        drop(conn);
        self.get_task(&id)?
            .ok_or_else(|| StoreError::NotFound(id.clone()))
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
             (id, task_id, path, branch, base_sha, head_sha, state, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, 'active', ?6)",
            params![id, task_id, path, branch, base_sha, now],
        )?;
        conn.execute(
            "UPDATE tasks SET state = 'assigned', updated_at = ?1 WHERE id = ?2",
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
}

fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn map_run(row: &rusqlite::Row<'_>) -> rusqlite::Result<Run> {
    Ok(Run {
        id: row.get(0)?,
        goal: row.get(1)?,
        repo: row.get(2)?,
        base_branch: row.get(3)?,
        base_sha: row.get(4)?,
        state: row.get(5)?,
        risk: row.get(6)?,
        budget_usd: row.get(7)?,
        spent_usd: row.get(8)?,
        created_at: row.get(9)?,
        updated_at: row.get(10)?,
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
    fn creates_and_lists_runs() {
        let store = Store::open_in_memory().unwrap();
        let run = store
            .create_run(NewRun::new("add rate limiting", "/repo"))
            .unwrap();
        assert!(run.id.starts_with("run_"));
        assert_eq!(run.state, "created");
        assert_eq!(store.count_runs().unwrap(), 1);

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
}
