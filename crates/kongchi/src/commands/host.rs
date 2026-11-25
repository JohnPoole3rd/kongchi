use std::path::Path;
use std::process::ExitCode;

use anyhow::{bail, Context};
use serde_json::json;
use uuid::Uuid;

use crate::cli::{HostCli, HostCommand, HostConfigArgs};

pub fn run(cli: HostCli) -> anyhow::Result<ExitCode> {
    match cli.command {
        HostCommand::Config(args) => config(args),
    }
}

fn config(args: HostConfigArgs) -> anyhow::Result<ExitCode> {
    let dir = args.dir;
    let config_dir = dir.join("config");
    let agents_dir = config_dir.join("agents");
    let state_dir = dir.join("state");
    let empty_dir = dir.join("empty");
    let config_path = config_dir.join("opencode.jsonc");

    if config_path.exists() && !args.force {
        bail!(
            "{} already exists; pass --force to overwrite",
            config_path.display()
        );
    }

    for path in [&config_dir, &agents_dir, &state_dir, &empty_dir] {
        std::fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))?;
    }

    let password = Uuid::new_v4().simple().to_string();
    let config = json!({
        "$schema": "https://opencode.ai/config.json",
        "shell": "/bin/false",
        "plugins": [],
        "formatter": false,
        "snapshots": false,
        "permissions": [
            { "action": "*", "resource": "*", "effect": "deny" },
            { "action": "kongchi_*", "resource": "*", "effect": "allow" }
        ],
        "mcp": {
            "servers": {
                "kongchi": {
                    "type": "remote",
                    "url": args.mcp_url,
                    "oauth": false,
                    "headers": { "Authorization": format!("Bearer {}", args.mcp_token) },
                    "codemode": false
                }
            }
        }
    });
    std::fs::write(&config_path, serde_json::to_string_pretty(&config)?)
        .with_context(|| format!("writing {}", config_path.display()))?;

    for (name, description, prompt) in agents() {
        let path = agents_dir.join(format!("{name}.md"));
        let body = format!(
            "---\ndescription: {description}\nmode: primary\nhidden: true\n---\n{prompt}\n"
        );
        std::fs::write(&path, body).with_context(|| format!("writing {}", path.display()))?;
    }

    println!("host config: {}", config_path.display());
    println!("agents:      {}", agents_dir.display());
    println!("empty dir:   {}", empty_dir.display());
    println!("state dir:   {}", state_dir.display());
    println!("\nStart the host with:\n");
    print_start(&dir, &password);
    Ok(ExitCode::SUCCESS)
}

fn print_start(dir: &Path, password: &str) {
    println!(
        "OPENCODE_CONFIG_DIR={} \\\nOPENCODE_DB={} \\\nOPENCODE_SERVER_PASSWORD={} \\\nHOME={} \\\nopencode serve --hostname 127.0.0.1 --port 4100",
        dir.join("config").display(),
        dir.join("state/opencode.db").display(),
        password,
        dir.join("state").display()
    );
}

fn agents() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        (
            "kongchi-architect",
            "Kongchi architect: read-only planning and task decomposition",
            "You are Kongchi's architect. You can read the task workspace but must not edit files or run shell commands. Produce a compact, testable plan and use the Kongchi MCP tools for all reads.",
        ),
        (
            "kongchi-implementer",
            "Kongchi implementer: edits one task worktree through MCP file and shell tools",
            "You are Kongchi's implementation worker. Use the Kongchi MCP file tools for reads and edits, and kongchi_shell_run for commands. Stay inside the task scope. Never use native shell, edit, read, or execute tools. Submit when the change and tests are complete.",
        ),
        (
            "kongchi-verifier",
            "Kongchi verifier: runs trusted checks and interprets results",
            "You are Kongchi's verifier. Do not edit files. Use kongchi_verify_run with the task's configured checks, interpret the evidence, and report a verdict. Never invent test output.",
        ),
        (
            "kongchi-reviewer",
            "Kongchi reviewer: blind, SHA-bound review",
            "You are Kongchi's reviewer. Read the review packet and diff, then submit findings with severity, file, line, and rationale. Do not contact the author during blind review. Do not edit files.",
        ),
        (
            "kongchi-integrator",
            "Kongchi integrator: combined-diff and merge judgment",
            "You are Kongchi's integrator. Review the combined run diff for conflicts, duplication, and API drift. Request a controller merge when satisfied; do not edit code.",
        ),
    ]
}
