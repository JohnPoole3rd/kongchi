//! Read-only Git browser for the operator console.

use std::collections::{BTreeMap, HashMap};

use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use kongchi_git::Repo;
use kongchi_store::Run;
use serde::Deserialize;
use serde_json::{json, Value};

use super::validate_repo;
use crate::commands::daemon::{resolve_run_integration_branch, run_slug, ApiError, AppState};

const GIT_LOG_LIMIT: usize = 160;
const GIT_DIFF_MAX_BYTES: usize = 512 * 1024;
const GIT_RUN_LIMIT: usize = 12;
const GIT_TASK_LIMIT: usize = 16;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/ui/git", get(git_overview))
        .route("/api/v1/ui/git/diff", get(git_diff))
}

#[derive(Debug, Deserialize)]
struct GitQuery {
    repo: String,
}

#[derive(Debug, Deserialize)]
struct GitDiffQuery {
    repo: String,
    kind: String,
    id: String,
    path: Option<String>,
}

async fn git_overview(
    State(state): State<AppState>,
    Query(query): Query<GitQuery>,
) -> Result<Json<Value>, ApiError> {
    let repo_path = validate_repo(&query.repo)?;
    let repo = Repo::discover(&repo_path).map_err(git_error)?;
    let branches = repo.branches().map_err(git_error)?;
    let mut refs_by_sha: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for branch in &branches {
        refs_by_sha
            .entry(branch.sha.clone())
            .or_default()
            .push(branch.name.clone());
    }
    let commits: Vec<Value> = repo
        .log_commits(GIT_LOG_LIMIT)
        .map_err(git_error)?
        .into_iter()
        .map(|commit| {
            json!({
                "sha": commit.sha,
                "short": short_sha(&commit.sha),
                "parents": commit.parents,
                "author": commit.author,
                "date": commit.date,
                "subject": commit.subject,
                "refs": refs_by_sha.get(&commit.sha).cloned().unwrap_or_default(),
            })
        })
        .collect();

    let mut runs: Vec<Run> = state
        .store
        .list_runs()?
        .into_iter()
        .filter(|run| run.repo == repo_path.to_string_lossy().as_ref())
        .take(GIT_RUN_LIMIT)
        .collect();
    runs.sort_by(|left, right| right.created_at.cmp(&left.created_at));
    let run_values: Vec<Value> = runs
        .iter()
        .map(|run| {
            let branch = resolve_run_integration_branch(&repo, run_slug(&run));
            let head = repo.branch_head(&branch).ok();
            json!({
                "id": run.id,
                "goal": run.goal,
                "state": run.state,
                "base_branch": run.base_branch,
                "base": run.base_sha,
                "branch": branch,
                "head": head,
            })
        })
        .collect();

    let runs_by_id: HashMap<String, &Run> = runs.iter().map(|run| (run.id.clone(), run)).collect();
    let mut tasks = state.store.list_all_tasks(500)?;
    tasks.retain(|task| runs_by_id.contains_key(&task.run_id));
    tasks.sort_by(|left, right| right.updated_at.cmp(&left.updated_at));
    let mut task_values = Vec::new();
    for task in tasks.into_iter().take(GIT_TASK_LIMIT) {
        let Some(changeset) = state.store.get_changeset(&task.id)? else {
            continue;
        };
        let run = runs_by_id.get(&task.run_id).copied();
        task_values.push(json!({
            "id": task.id,
            "title": task.title,
            "state": task.state,
            "role": task.role,
            "run_id": task.run_id,
            "run_goal": run.map(|run| run.goal.clone()),
            "base": changeset.base_sha,
            "head": changeset.head_sha,
            "files": changeset.files,
        }));
    }

    Ok(Json(json!({
        "repo": repo_path.to_string_lossy(),
        "head": repo.current_branch().unwrap_or_else(|_| "detached".to_owned()),
        "branches": branches,
        "commits": commits,
        "runs": run_values,
        "tasks": task_values,
    })))
}

async fn git_diff(
    State(state): State<AppState>,
    Query(query): Query<GitDiffQuery>,
) -> Result<Json<Value>, ApiError> {
    let repo_path = validate_repo(&query.repo)?;
    let repo = Repo::discover(&repo_path).map_err(git_error)?;
    let path = normalize_diff_path(query.path.as_deref())?;

    let (title, from, to, files) = match query.kind.as_str() {
        "commit" => {
            let sha = repo
                .resolve_commit(&query.id)
                .map_err(|_| ApiError::bad_request("invalid commit id"))?;
            let parents = repo.commit_parents(&sha).map_err(git_error)?;
            let from = parents.first().cloned().unwrap_or_default();
            let files = repo.commit_files(&sha).map_err(git_error)?;
            (format!("Commit {}", short_sha(&sha)), from, sha, files)
        }
        "task" => {
            let task = state
                .store
                .get_task(&query.id)?
                .ok_or_else(|| ApiError::not_found(format!("task {} not found", query.id)))?;
            let run = state
                .store
                .get_run(&task.run_id)?
                .ok_or_else(|| ApiError::not_found(format!("run {} not found", task.run_id)))?;
            if run.repo != repo_path.to_string_lossy().as_ref() {
                return Err(ApiError::not_found(format!(
                    "task {} is not in this repository",
                    task.id
                )));
            }
            let changeset = state
                .store
                .get_changeset(&task.id)?
                .ok_or_else(|| ApiError::conflict("task has no submitted change set"))?;
            let files = repo
                .diff_files_between(&changeset.base_sha, &changeset.head_sha)
                .map_err(git_error)?;
            (task.title, changeset.base_sha, changeset.head_sha, files)
        }
        "run" => {
            let run = state
                .store
                .get_run(&query.id)?
                .ok_or_else(|| ApiError::not_found(format!("run {} not found", query.id)))?;
            if run.repo != repo_path.to_string_lossy().as_ref() {
                return Err(ApiError::not_found(format!(
                    "run {} is not in this repository",
                    run.id
                )));
            }
            let branch = resolve_run_integration_branch(&repo, run_slug(&run));
            let to = repo.branch_head(&branch).map_err(|error| {
                ApiError::conflict(format!("run branch {branch} is not available: {error}"))
            })?;
            let from = match run.base_sha.clone() {
                Some(sha) => sha,
                None => repo.branch_head(&run.base_branch).map_err(git_error)?,
            };
            let files = repo.diff_files_between(&from, &to).map_err(git_error)?;
            (run.goal, from, to, files)
        }
        _ => return Err(ApiError::bad_request("kind must be commit, task, or run")),
    };

    let diff = match query.kind.as_str() {
        "commit" => repo.commit_diff(&to, path.as_deref()),
        _ => repo.diff_between(&from, &to, path.as_deref()),
    }
    .map_err(git_error)?;
    let truncated = diff.len() > GIT_DIFF_MAX_BYTES;
    let diff = truncate_text(&diff, GIT_DIFF_MAX_BYTES);

    Ok(Json(json!({
        "kind": query.kind,
        "id": query.id,
        "title": title,
        "path": path,
        "from": from,
        "to": to,
        "files": files,
        "diff": diff,
        "truncated": truncated,
    })))
}

fn git_error(error: kongchi_git::GitError) -> ApiError {
    ApiError::internal(format!("git: {error}"))
}

fn short_sha(sha: &str) -> String {
    sha.chars().take(10).collect()
}

fn normalize_diff_path(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let path = raw.replace('\\', "/");
    if path.starts_with('/')
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(ApiError::bad_request(
            "path must be a repository-relative file",
        ));
    }
    Ok(Some(path))
}

fn truncate_text(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_paths_must_stay_relative() {
        assert_eq!(
            normalize_diff_path(Some("src/main.rs")).unwrap(),
            Some("src/main.rs".into())
        );
        assert!(normalize_diff_path(Some("/etc/passwd")).is_err());
        assert!(normalize_diff_path(Some("../secret")).is_err());
        assert!(normalize_diff_path(Some("src//main.rs")).is_err());
        assert!(normalize_diff_path(Some("./src/main.rs")).is_err());
    }

    #[test]
    fn long_diffs_are_cut_on_a_character_boundary() {
        let text = "aébc";
        let cut = truncate_text(text, 2);
        assert_eq!(cut, "a");
    }
}
