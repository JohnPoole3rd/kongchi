use std::process::ExitCode;
use std::sync::Arc;

use anyhow::Context;
use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use kongchi_core::{KongchiConfig, Paths};
use serde_json::{json, Value};
use tokio::net::TcpListener;

use crate::cli::DaemonArgs;

#[derive(Clone)]
struct AppState {
    config: Arc<KongchiConfig>,
    paths: Paths,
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

    let bind = args.bind.unwrap_or_else(|| config.server.bind.clone());
    let listener = TcpListener::bind(&bind)
        .await
        .with_context(|| format!("binding {bind}"))?;
    let local = listener.local_addr().context("reading local address")?;

    let state = AppState {
        config: Arc::new(config),
        paths: paths.clone(),
        bind: local.to_string(),
    };

    tracing::info!(address = %local, "kongchi daemon listening");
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
        "milestone": "daemon-skeleton",
    }))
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
            bind: "127.0.0.1:0".into(),
        }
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
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["status"], "ok");
        assert_eq!(value["name"], "kongchi");
    }
}
