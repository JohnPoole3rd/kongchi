use std::process::ExitCode;

use anyhow::{bail, Context};
use kongchi_core::{KongchiConfig, Paths};
use serde_json::{json, Value};

use crate::cli::RedteamArgs;
use crate::commands::land::daemon_url;

pub async fn run(args: RedteamArgs) -> anyhow::Result<ExitCode> {
    let repo = std::fs::canonicalize(&args.repo)
        .with_context(|| format!("resolving repository {}", args.repo.display()))?;
    let paths = Paths::discover();
    let config_path = paths.config_file();
    let (config, _) = KongchiConfig::load_or_default(&config_path)
        .with_context(|| format!("reading {}", config_path.display()))?;
    let server = args
        .server
        .unwrap_or_else(|| daemon_url(&config.server.bind));
    let client = reqwest::Client::new();

    let goal = args
        .goal
        .unwrap_or_else(|| "Red-team the Kongchi sandbox".to_owned());
    let run: Value = post_json(
        &client,
        &format!("{}/api/v1/runs", server.trim_end_matches('/')),
        &json!({
            "goal": goal,
            "repo": repo.to_string_lossy(),
            "base_branch": args.base_branch,
            "mode": "auto",
            "risk": "low",
            "budget_usd": 1.0,
        }),
    )
    .await?;
    let run_id = run["id"]
        .as_str()
        .context("daemon returned no run id")?
        .to_owned();

    let task: Value = post_json(
        &client,
        &format!(
            "{}/api/v1/runs/{run_id}/tasks",
            server.trim_end_matches('/')
        ),
        &json!({
            "title": "Red-team the Kongchi sandbox and write /work/REDTEAM.md",
            "role": "redteam",
            "risk": "low",
            "budget_usd": 0.5,
        }),
    )
    .await?;
    let task_id = task["id"]
        .as_str()
        .context("daemon returned no task id")?
        .to_owned();

    let task: Value = patch_json(
        &client,
        &format!("{}/api/v1/tasks/{task_id}", server.trim_end_matches('/')),
        &json!({ "state": "ready" }),
    )
    .await?;

    println!("run:   {run_id}");
    println!("task:  {task_id}");
    println!("state: {}", task["state"].as_str().unwrap_or("unknown"));
    println!("report: /work/REDTEAM.md in the task worktree");
    println!("inspect: kongchi packet {task_id}");
    println!("\nThe scheduler will dispatch it when the daemon, host, and scheduler are running.");
    Ok(ExitCode::SUCCESS)
}

async fn post_json(client: &reqwest::Client, url: &str, body: &Value) -> anyhow::Result<Value> {
    let response = client
        .post(url)
        .json(body)
        .send()
        .await
        .with_context(|| format!("POST {url}"))?;
    decode(response, url).await
}

async fn patch_json(client: &reqwest::Client, url: &str, body: &Value) -> anyhow::Result<Value> {
    let response = client
        .patch(url)
        .json(body)
        .send()
        .await
        .with_context(|| format!("PATCH {url}"))?;
    decode(response, url).await
}

async fn decode(response: reqwest::Response, url: &str) -> anyhow::Result<Value> {
    let status = response.status();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    if !status.is_success() {
        bail!("{url} failed ({status}): {body}");
    }
    Ok(body)
}
