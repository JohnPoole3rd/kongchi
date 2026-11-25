use std::process::ExitCode;
use std::sync::Arc;

use anyhow::Context;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use kongchi_core::{KongchiConfig, Paths};
use kongchi_store::{NewRun, Run, Store, StoreError, Task};
use serde_json::{json, Value};
use tokio::net::TcpListener;

use crate::cli::DaemonArgs;

#[derive(Clone)]
struct AppState {
    config: Arc<KongchiConfig>,
    paths: Paths,
    store: Arc<Store>,
    bind: String,
}

pub async fn run(args: DaemonArgs) -> anyhow::Result<ExitCode> {
    let paths = Paths::discover();
    let config_path = paths.config_file();
    let (config, existed) = KongchiConfig::load_or_default(&config_path)
        .with_context(|| format!("reading {}", config_path.display()))?;
    if !existed {
        tracing::warn!(
            path = %config_path.display(),
            "user configuration not found; using defaults"
        );
    }

    paths.ensure().context("creating Kongchi directories")?;
    let database = paths.database_file();
    let store = Store::open(&database)
        .with_context(|| format!("opening state store {}", database.display()))?;

    let bind = args.bind.unwrap_or_else(|| config.server.bind.clone());
    let listener = TcpListener::bind(&bind)
        .await
        .with_context(|| format!("binding {bind}"))?;
    let local = listener.local_addr().context("reading local address")?;

    let state = AppState {
        config: Arc::new(config),
        paths: paths.clone(),
        store: Arc::new(store),
        bind: local.to_string(),
    };

    tracing::info!(address = %local, database = %database.display(), "kongchi daemon listening");
    axum::serve(listener, app(state))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("serving HTTP API")?;

    tracing::info!("kongchi daemon stopped");
    Ok(ExitCode::SUCCESS)
}

fn app(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/api/v1/info", get(info))
        .route("/api/v1/runs", get(list_runs).post(create_run))
        .route("/api/v1/runs/{id}", get(get_run))
        .route("/api/v1/runs/{id}/tasks", get(list_tasks))
        .with_state(state)
}

async fn health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "name": "kongchi",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn info(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "name": "kongchi",
        "version": env!("CARGO_PKG_VERSION"),
        "bind": state.bind,
        "config_dir": state.paths.config_dir,
        "data_dir": state.paths.data_dir,
        "database": state.paths.database_file(),
        "opencode_min_version": state.config.opencode.min_version,
        "limits": {
            "max_agents": state.config.limits.max_agents,
            "max_sessions_per_host": state.config.limits.max_sessions_per_host,
            "run_budget_usd": state.config.limits.run_budget_usd,
        },
        "milestone": "run-store",
    }))
}

async fn list_runs(State(state): State<AppState>) -> Result<Json<Vec<Run>>, ApiError> {
    state.store.list_runs().map(Json).map_err(ApiError::from)
}

async fn create_run(
    State(state): State<AppState>,
    Json(input): Json<NewRun>,
) -> Result<(StatusCode, Json<Run>), ApiError> {
    if input.goal.trim().is_empty() {
        return Err(ApiError::bad_request("goal must not be empty"));
    }
    if input.repo.trim().is_empty() {
        return Err(ApiError::bad_request("repo must not be empty"));
    }
    let run = state.store.create_run(input)?;
    Ok((StatusCode::CREATED, Json(run)))
}

async fn get_run(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Run>, ApiError> {
    state
        .store
        .get_run(&id)?
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("run {id} not found")))
}

async fn list_tasks(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Vec<Task>>, ApiError> {
    // Treat a missing run as 404 rather than returning an empty list.
    if state.store.get_run(&id)?.is_none() {
        return Err(ApiError::not_found(format!("run {id} not found")));
    }
    state
        .store
        .list_tasks(&id)
        .map(Json)
        .map_err(ApiError::from)
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_request",
            message: message.into(),
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code: "not_found",
            message: message.into(),
        }
    }
}

impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotFound(message) => Self::not_found(message),
            other => Self {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                code: "internal",
                message: other.to_string(),
            },
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({
                "error": {
                    "code": self.code,
                    "message": self.message,
                }
            })),
        )
            .into_response()
    }
}

async fn shutdown_signal() {
    if tokio::signal::ctrl_c().await.is_ok() {
        tracing::info!("shutdown signal received");
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;

    fn test_state() -> AppState {
        AppState {
            config: Arc::new(KongchiConfig::default()),
            paths: Paths {
                config_dir: "/tmp/config".into(),
                data_dir: "/tmp/data".into(),
                cache_dir: "/tmp/cache".into(),
                runtime_dir: "/tmp/run".into(),
            },
            store: Arc::new(Store::open_in_memory().unwrap()),
            bind: "127.0.0.1:0".into(),
        }
    }

    async fn body_json(response: Response) -> Value {
        let body = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn health_returns_ok() {
        let response = app(test_state())
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let value = body_json(response).await;
        assert_eq!(value["status"], "ok");
        assert_eq!(value["name"], "kongchi");
    }

    #[tokio::test]
    async fn creates_lists_and_reads_runs() {
        let state = test_state();
        let create = Request::builder()
            .method("POST")
            .uri("/api/v1/runs")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"goal":"add rate limiting","repo":"/repo"}"#))
            .unwrap();
        let response = app(state.clone()).oneshot(create).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let created = body_json(response).await;
        let id = created["id"].as_str().unwrap().to_string();
        assert_eq!(created["state"], "created");

        let response = app(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/api/v1/runs")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let runs = body_json(response).await;
        assert_eq!(runs.as_array().unwrap().len(), 1);

        let response = app(state)
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/runs/{id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let fetched = body_json(response).await;
        assert_eq!(fetched["goal"], "add rate limiting");
    }

    #[tokio::test]
    async fn rejects_empty_goal() {
        let response = app(test_state())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/runs")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"goal":"  ","repo":"/repo"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let value = body_json(response).await;
        assert_eq!(value["error"]["code"], "invalid_request");
    }
}
