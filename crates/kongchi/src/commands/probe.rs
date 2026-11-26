use std::process::ExitCode;
use std::time::{Duration, Instant};

use anyhow::{bail, Context};
use kongchi_opencode::{discover, OpencodeClient};
use serde::Serialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::cli::ProbeArgs;
use crate::output::print_json;

const PROMPT: &str = "Reply with exactly KONGCHI_PROBE_OK and nothing else. Do not use any tools.";

#[derive(Debug, Serialize)]
struct ProbeReport {
    opencode_version: String,
    session_id: String,
    agent: String,
    model: Option<String>,
    outcome: Option<String>,
    reply: String,
    cost_usd: Option<f64>,
    tokens: Option<Value>,
    duration_ms: u128,
}

pub async fn run(args: ProbeArgs) -> anyhow::Result<ExitCode> {
    if !args.yes {
        bail!("this makes a real model call and may cost money; rerun with --yes");
    }

    let endpoint = discover(args.server.as_deref()).context("discovering OpenCode")?;
    let client = OpencodeClient::new(&endpoint).context("building OpenCode client")?;
    let server = client.info().await.context("reading OpenCode info")?;

    let dir = std::env::temp_dir().join(format!("kongchi-probe-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("creating probe directory {}", dir.display()))?;

    let title = format!("kongchi-probe-{}", Uuid::new_v4().simple());
    let mut body = json!({
        "title": title,
        "agent": args.agent.clone(),
        "location": { "directory": dir.to_string_lossy() },
    });
    if let Some(model) = &args.model {
        body["model"] = parse_model(model)?;
    }

    let created = match client.create_session(&body).await {
        Ok(created) => created,
        Err(err) => {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(err).context("creating probe session");
        }
    };

    let Some(session_id) = extract_session_id(&created) else {
        let _ = std::fs::remove_dir_all(&dir);
        bail!("OpenCode returned a session without an id: {created}");
    };

    let started = Instant::now();
    let result = run_session(&client, &session_id, &args, server.version.clone()).await;
    let duration_ms = started.elapsed().as_millis();

    let _ = client.delete_session(&session_id).await;
    let _ = std::fs::remove_dir_all(&dir);

    let mut report = result?;
    report.duration_ms = duration_ms;

    if args.json {
        print_json(&report)?;
    } else {
        println!("OpenCode probe");
        println!("  version:  {}", report.opencode_version);
        println!("  session:  {}", report.session_id);
        println!("  agent:    {}", report.agent);
        if let Some(model) = &report.model {
            println!("  model:    {model}");
        }
        println!(
            "  outcome:  {}",
            report.outcome.as_deref().unwrap_or("unknown")
        );
        println!("  reply:    {}", report.reply);
        if let Some(cost) = report.cost_usd {
            println!("  cost:     ${cost:.6}");
        }
        println!("  duration: {} ms", report.duration_ms);
    }

    Ok(ExitCode::SUCCESS)
}

async fn run_session(
    client: &OpencodeClient,
    session_id: &str,
    args: &ProbeArgs,
    version: String,
) -> anyhow::Result<ProbeReport> {
    client
        .prompt(session_id, PROMPT)
        .await
        .context("sending probe prompt")?;

    client
        .wait_session(session_id, Duration::from_secs(args.timeout))
        .await
        .with_context(|| format!("waiting for session {session_id}"))?;

    let messages = client
        .messages(session_id)
        .await
        .context("reading messages")?;
    let reply =
        assistant_text(&messages).context("probe completed without an assistant text reply")?;

    let info = client.session(session_id).await.ok();
    let info = info.as_ref().map(data_of);
    let outcome = info
        .and_then(|info| info.get("outcome"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let cost_usd = info
        .and_then(|info| info.get("cost"))
        .and_then(Value::as_f64);
    let tokens = info.and_then(|info| info.get("tokens")).cloned();

    Ok(ProbeReport {
        opencode_version: version,
        session_id: session_id.to_owned(),
        agent: args.agent.clone(),
        model: args.model.clone(),
        outcome,
        reply,
        cost_usd,
        tokens,
        duration_ms: 0,
    })
}

fn parse_model(value: &str) -> anyhow::Result<Value> {
    let (provider, rest) = value
        .split_once('/')
        .with_context(|| format!("model must be provider/model, got {value}"))?;
    if provider.is_empty() || rest.is_empty() {
        bail!("model must be provider/model, got {value}");
    }
    let (id, variant) = match rest.split_once('#') {
        Some((id, variant)) => (id, Some(variant)),
        None => (rest, None),
    };
    let mut model = json!({ "providerID": provider, "id": id });
    if let Some(variant) = variant {
        model["variant"] = Value::String(variant.to_owned());
    }
    Ok(model)
}

fn extract_session_id(value: &Value) -> Option<String> {
    let value = data_of(value);
    value.get("id").and_then(Value::as_str).map(str::to_owned)
}

fn data_of(value: &Value) -> &Value {
    value.get("data").unwrap_or(value)
}

fn assistant_text(messages: &Value) -> Option<String> {
    let messages = messages
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| messages.as_array())?;

    let mut newest: Option<(i64, String)> = None;
    let mut fallback: Option<String> = None;
    for (index, message) in messages.iter().enumerate() {
        if message.get("type").and_then(Value::as_str) != Some("assistant") {
            continue;
        }
        let Some(content) = message.get("content").and_then(Value::as_array) else {
            continue;
        };
        let text = content
            .iter()
            .filter(|part| part.get("type").and_then(Value::as_str) == Some("text"))
            .filter_map(|part| part.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("");
        if text.trim().is_empty() {
            continue;
        }
        let created = message
            .pointer("/time/created")
            .and_then(Value::as_i64)
            .or_else(|| message.get("created").and_then(Value::as_i64))
            .unwrap_or(-(index as i64));
        if newest.as_ref().is_none_or(|(best, _)| created > *best) {
            newest = Some((created, text.clone()));
        }
        if fallback.is_none() {
            fallback = Some(text);
        }
    }
    newest.map(|(_, text)| text).or(fallback)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_model_with_variant() {
        assert_eq!(
            parse_model("anthropic/claude#high").unwrap(),
            json!({ "providerID": "anthropic", "id": "claude", "variant": "high" })
        );
        assert!(parse_model("nope").is_err());
    }

    #[test]
    fn extracts_last_assistant_text() {
        let messages = json!({
            "data": [
                { "type": "assistant", "time": { "created": 30 }, "content": [
                    { "type": "text", "text": "KONGCHI_PROBE_OK" }
                ]},
                { "type": "assistant", "time": { "created": 20 }, "content": [
                    { "type": "reasoning", "text": "thinking" },
                    { "type": "text", "text": "first" }
                ]},
                { "type": "user", "time": { "created": 10 }, "content": [] }
            ]
        });
        assert_eq!(
            assistant_text(&messages).as_deref(),
            Some("KONGCHI_PROBE_OK")
        );
    }

    #[test]
    fn handles_unwrapped_session_payload() {
        let wrapped = json!({ "data": { "id": "ses_1" } });
        let bare = json!({ "id": "ses_2" });
        assert_eq!(extract_session_id(&wrapped).as_deref(), Some("ses_1"));
        assert_eq!(extract_session_id(&bare).as_deref(), Some("ses_2"));
    }
}
