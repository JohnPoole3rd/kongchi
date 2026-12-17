use std::process::ExitCode;

use anyhow::{bail, Context};
use kongchi_core::{KongchiConfig, Paths};
use serde_json::Value;

use crate::cli::LandArgs;

pub async fn run(args: LandArgs) -> anyhow::Result<ExitCode> {
    let paths = Paths::discover();
    let config_path = paths.config_file();
    let (config, _) = KongchiConfig::load_or_default(&config_path)
        .with_context(|| format!("reading {}", config_path.display()))?;
    let server = args
        .server
        .unwrap_or_else(|| daemon_url(&config.server.bind));
    let url = format!(
        "{}/api/v1/runs/{}/land",
        server.trim_end_matches('/'),
        args.run
    );

    // Same console mutation headers as the run CLI: CSRF signal plus JSON
    // content type, even though this POST carries no body.
    let mut request = reqwest::Client::new()
        .post(&url)
        .header("sec-fetch-site", "same-origin")
        .header("content-type", "application/json");
    if let Some(token) = crate::commands::local_control_token() {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = request
        .send()
        .await
        .with_context(|| format!("POST {url}"))?;
    let status = response.status();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    if !status.is_success() {
        bail!("landing failed ({status}): {body}");
    }
    println!("{}", serde_json::to_string_pretty(&body)?);
    Ok(ExitCode::SUCCESS)
}

fn daemon_url(bind: &str) -> String {
    let address = bind
        .strip_prefix("0.0.0.0")
        .or_else(|| bind.strip_prefix("[::]"))
        .map(|rest| format!("127.0.0.1{rest}"))
        .unwrap_or_else(|| bind.to_owned());
    format!("http://{address}")
}
