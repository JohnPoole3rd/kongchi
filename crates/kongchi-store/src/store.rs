use std::path::Path;
use std::sync::Mutex;

use chrono::{SecondsFormat, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;

use crate::error::{Result, StoreError};
use crate::model::{NewRun, Run, Task};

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
