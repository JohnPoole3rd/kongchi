use std::process::ExitCode;

use anyhow::{bail, Context};
use kongchi_core::{KongchiConfig, Paths};
use serde_json::{json, Value};

use crate::cli::{
    RunAddTaskArgs, RunApproveArgs, RunCli, RunCommand, RunCreateArgs, RunListArgs, RunShowArgs,
};

pub async fn run(cli: RunCli) -> anyhow::Result<ExitCode> {
    let paths = Paths::discover();
    let config_path = paths.config_file();
    let (config, _) = KongchiConfig::load_or_default(&config_path)
        .with_context(|| format!("reading {}", config_path.display()))?;
    match cli.command {
        RunCommand::Create(args) => create(&config, args).await,
        RunCommand::List(args) => list(&config, args).await,
        RunCommand::Show(args) => show(&config, args).await,
        RunCommand::Approve(args) => approve(&config, args).await,
        RunCommand::AddTask(args) => add_task(&config, args).await,
    }
}

async fn create(config: &KongchiConfig, args: RunCreateArgs) -> anyhow::Result<ExitCode> {
    let repo = std::fs::canonicalize(&args.repo)
        .with_context(|| format!("resolving repo {}", args.repo.display()))?;
    let mut body = json!({
        "goal": args.goal,
        "repo": repo.to_string_lossy(),
        "base_branch": args.base_branch,
        "mode": args.mode,
        "risk": args.risk,
        "budget_usd": args.budget,
    });
    if let Some(ends_at) = args.ends_at.filter(|value| !value.trim().is_empty()) {
        body["ends_at"] = json!(ends_at);
    }
    let url = format!("{}/api/v1/runs", server(config, args.server));
    let run = request(reqwest::Method::POST, &url, Some(&body)).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&run)?);
    } else {
        print_run_summary(&run);
    }
    Ok(ExitCode::SUCCESS)
}

async fn list(config: &KongchiConfig, args: RunListArgs) -> anyhow::Result<ExitCode> {
    let url = format!("{}/api/v1/runs", server(config, args.server));
    let value = request(reqwest::Method::GET, &url, None).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(ExitCode::SUCCESS);
    }
    let runs = value.as_array().cloned().unwrap_or_default();
    if runs.is_empty() {
        println!("no runs");
        return Ok(ExitCode::SUCCESS);
    }
    println!("{:<34} {:<14} {:<13} GOAL", "ID", "STATE", "MODE");
    for run in runs {
        println!(
            "{:<34} {:<14} {:<13} {}",
            field(&run, "id"),
            field(&run, "state"),
            field(&run, "mode"),
            short_goal(&field(&run, "goal"), 48),
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn show(config: &KongchiConfig, args: RunShowArgs) -> anyhow::Result<ExitCode> {
    let url = format!("{}/api/v1/runs/{}", server(config, args.server), args.run);
    let run = request(reqwest::Method::GET, &url, None).await?;
    println!("{}", serde_json::to_string_pretty(&run)?);
    Ok(ExitCode::SUCCESS)
}

async fn approve(config: &KongchiConfig, args: RunApproveArgs) -> anyhow::Result<ExitCode> {
    let url = format!(
        "{}/api/v1/runs/{}/plan/approve",
        server(config, args.server),
        args.run
    );
    let run = request(reqwest::Method::POST, &url, None).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&run)?);
    } else {
        print_run_summary(&run);
    }
    Ok(ExitCode::SUCCESS)
}

async fn add_task(config: &KongchiConfig, args: RunAddTaskArgs) -> anyhow::Result<ExitCode> {
    let base = server(config, args.server);
    let body = json!({
        "title": args.title,
        "role": args.role,
        "risk": args.risk,
        "priority": args.priority,
        "budget_usd": args.budget,
        "files": args.files,
    });
    let url = format!("{base}/api/v1/runs/{}/tasks", args.run);
    let task = request(reqwest::Method::POST, &url, Some(&body)).await?;
    let task = if args.draft {
        task
    } else {
        let task_id = field(&task, "id");
        request(
            reqwest::Method::PATCH,
            &format!("{base}/api/v1/tasks/{task_id}"),
            Some(&json!({ "state": "ready" })),
        )
        .await?
    };
    if args.json {
        println!("{}", serde_json::to_string_pretty(&task)?);
    } else {
        println!("task:   {}", field(&task, "id"));
        println!("run:    {}", field(&task, "run_id"));
        println!("state:  {}", field(&task, "state"));
        println!("title:  {}", field(&task, "title"));
    }
    Ok(ExitCode::SUCCESS)
}

fn print_run_summary(run: &Value) {
    println!("run:   {}", field(run, "id"));
    println!("state: {}", field(run, "state"));
    println!("mode:  {}", field(run, "mode"));
    println!("goal:  {}", field(run, "goal"));
}

fn field(value: &Value, name: &str) -> String {
    value
        .get(name)
        .map(|value| match value {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        })
        .unwrap_or_else(|| "-".to_owned())
}

fn short_goal(goal: &str, max: usize) -> String {
    let mut out: String = goal.chars().take(max).collect();
    if goal.chars().count() > max {
        out.push('…');
    }
    out
}

async fn request(
    method: reqwest::Method,
    url: &str,
    body: Option<&Value>,
) -> anyhow::Result<Value> {
    // The console's CSRF guard expects a browser-style signal plus a JSON
    // content type on every mutation; the CLI is a same-origin machine
    // client, so declare both on every request (the guard only enforces
    // them on mutations, and they are harmless elsewhere).
    let mut builder = reqwest::Client::new()
        .request(method, url)
        .header("sec-fetch-site", "same-origin")
        .header("content-type", "application/json");
    if let Some(token) = crate::commands::local_control_token() {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    if let Some(body) = body {
        builder = builder.json(body);
    }
    let response = builder.send().await.with_context(|| url.to_owned())?;
    let status = response.status();
    let value: Value = response.json().await.unwrap_or(Value::Null);
    if !status.is_success() {
        bail!("{url} failed ({status}): {value}");
    }
    Ok(value)
}

fn server(config: &KongchiConfig, value: Option<String>) -> String {
    let url = value.unwrap_or_else(|| daemon_url(&config.server.bind));
    url.trim_end_matches('/').to_owned()
}

fn daemon_url(bind: &str) -> String {
    let address = bind
        .strip_prefix("0.0.0.0")
        .or_else(|| bind.strip_prefix("[::]"))
        .map(|rest| format!("127.0.0.1{rest}"))
        .unwrap_or_else(|| bind.to_owned());
    format!("http://{address}")
}

#[cfg(test)]
mod tests {
    use axum::Json;

    use super::*;

    #[test]
    fn shortens_goals_on_character_boundaries() {
        assert_eq!(short_goal("short", 10), "short");
        assert_eq!(short_goal("abcdef", 3), "abc…");
        assert_eq!(short_goal("日本語のゴール", 3), "日本語…");
    }

    #[test]
    fn normalizes_wildcard_binds() {
        assert_eq!(daemon_url("0.0.0.0:8787"), "http://127.0.0.1:8787");
        assert_eq!(daemon_url("[::]:8787"), "http://127.0.0.1:8787");
        assert_eq!(daemon_url("127.0.0.1:9"), "http://127.0.0.1:9");
    }

    #[tokio::test]
    async fn console_mutations_carry_csrf_and_json_content_type() {
        // The console's mutation guard requires a CSRF signal and a JSON
        // content type; echo the received headers back so the CLI request
        // builder is checked end to end.
        let app = axum::Router::new().route(
            "/api/v1/runs",
            axum::routing::post(|headers: axum::http::HeaderMap| async move {
                Json(json!({
                    "sec-fetch-site": headers
                        .get("sec-fetch-site")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default(),
                    "content-type": headers
                        .get("content-type")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default(),
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let value = request(
            reqwest::Method::POST,
            &format!("http://127.0.0.1:{port}/api/v1/runs"),
            Some(&json!({ "goal": "header check" })),
        )
        .await
        .unwrap();
        assert_eq!(value["sec-fetch-site"], "same-origin");
        assert!(
            value["content-type"]
                .as_str()
                .unwrap_or_default()
                .starts_with("application/json"),
            "{}",
            value["content-type"]
        );
    }
}
