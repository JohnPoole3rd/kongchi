use std::process::ExitCode;

use anyhow::Context;
use kongchi_opencode::{discover, ConfigEntry, OpencodeClient};
use serde_json::Value;

use crate::cli::ConfigArgs;
use crate::output::print_json;

pub async fn run(args: ConfigArgs) -> anyhow::Result<ExitCode> {
    let location = std::fs::canonicalize(&args.location)
        .with_context(|| format!("resolving location {}", args.location.display()))?;
    let endpoint = discover(args.server.as_deref()).context("discovering OpenCode")?;
    let client = OpencodeClient::new(&endpoint).context("building OpenCode client")?;
    let mut entries = client
        .config(&location)
        .await
        .context("reading OpenCode configuration")?;

    if args.json {
        for entry in &mut entries {
            redact_entry(entry);
        }
        print_json(&entries)?;
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "OpenCode config for {} ({} entries, lowest to highest priority)",
        location.display(),
        entries.len()
    );
    for (index, entry) in entries.iter().enumerate() {
        match entry {
            ConfigEntry::Document { path, info } => {
                println!(
                    "{}. document {}",
                    index + 1,
                    path.as_deref().unwrap_or("(inline)")
                );
                print_document_summary(info);
            }
            ConfigEntry::Directory { path } => {
                println!("{}. directory {path}", index + 1);
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn print_document_summary(info: &Value) {
    if let Some(shell) = info.get("shell").and_then(Value::as_str) {
        println!("   shell:   {shell}");
    }
    if let Some(plugins) = info.get("plugins").and_then(Value::as_array) {
        println!("   plugins: {}", plugins.len());
    }
    if let Some(agents) = info.get("agents").and_then(Value::as_object) {
        println!("   agents:  {}", agents.len());
    }
    if let Some(servers) = info
        .get("mcp")
        .and_then(|mcp| mcp.get("servers"))
        .and_then(Value::as_object)
    {
        let names = servers.keys().cloned().collect::<Vec<_>>().join(", ");
        println!("   mcp:     {names}");
    }
    if let Some(policies) = info.get("policies").and_then(Value::as_array) {
        println!("   policies: {}", policies.len());
    }
}

fn redact_entry(entry: &mut ConfigEntry) {
    if let ConfigEntry::Document { info, .. } = entry {
        redact_value(info);
    }
}

/// v2 S-04: secret-key detection comes from the shared secrets module; this
/// wrapper keeps the config report's shape (secret-shaped keys become
/// `[redacted]`).
fn redact_value(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                if crate::commands::daemon::secrets_config::is_secret_key(key) {
                    *value = Value::String("[redacted]".into());
                } else {
                    redact_value(value);
                }
            }
        }
        Value::Array(values) => {
            for value in values {
                redact_value(value);
            }
        }
        _ => {}
    }
}
