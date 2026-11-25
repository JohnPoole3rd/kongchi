use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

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

    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    set_mode(&dir, 0o700)?;
    for path in [&config_dir, &agents_dir, &state_dir, &empty_dir] {
        std::fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))?;
        set_mode(path, 0o700)?;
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
    set_mode(&config_path, 0o600)?;

    let models = Models {
        implementer: args.model_implementer,
        reviewer: args.model_reviewer,
    };
    for (name, description, prompt) in agents() {
        let path = agents_dir.join(format!("{name}.md"));
        let model = if name == "kongchi-implementer" {
            models.implementer.as_deref()
        } else {
            models.reviewer.as_deref()
        };
        let model_line = model
            .map(|model| format!("model: {model}\n"))
            .unwrap_or_default();
        let body = format!(
            "---\ndescription: {description}\nmode: primary\nhidden: true\n{model_line}---\n{prompt}\n"
        );
        std::fs::write(&path, body).with_context(|| format!("writing {}", path.display()))?;
        set_mode(&path, 0o600)?;
    }

    if args.auth_from_default {
        import_default_auth(&dir)?;
    }
    let env_file = if args.env_file {
        Some(write_provider_env(&dir)?)
    } else {
        None
    };

    println!("host config: {}", config_path.display());
    println!("agents:      {}", agents_dir.display());
    println!("empty dir:   {}", empty_dir.display());
    println!("state dir:   {}", state_dir.display());
    if let Some(model) = &models.implementer {
        println!("implementer: {model}");
    }
    if let Some(model) = &models.reviewer {
        println!("reviewer:    {model}");
    }
    if let Some(path) = &env_file {
        println!("provider env: {}", path.display());
    }
    println!("\nStart the host with:\n");
    print_start(&dir, &password, env_file.as_deref());
    Ok(ExitCode::SUCCESS)
}

fn write_provider_env(dir: &Path) -> anyhow::Result<PathBuf> {
    let key = std::env::var("DEEPSEEK_API_KEY")
        .context("--env-file requires DEEPSEEK_API_KEY in the current environment")?;
    if key.trim().is_empty() {
        bail!("DEEPSEEK_API_KEY is empty");
    }
    let path = dir.join("state/provider.env");
    std::fs::write(&path, format!("DEEPSEEK_API_KEY={key}\n"))
        .with_context(|| format!("writing {}", path.display()))?;
    set_mode(&path, 0o600)?;
    Ok(path)
}

struct Models {
    implementer: Option<String>,
    reviewer: Option<String>,
}

fn set_mode(path: &Path, mode: u32) -> anyhow::Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("setting permissions on {}", path.display()))
}

fn import_default_auth(dir: &Path) -> anyhow::Result<()> {
    let export = Command::new("opencode")
        .args(["auth", "export"])
        .output()
        .context("running `opencode auth export`")?;
    if !export.status.success() {
        bail!(
            "`opencode auth export` failed: {}",
            String::from_utf8_lossy(&export.stderr).trim()
        );
    }
    let payload = String::from_utf8_lossy(&export.stdout);
    if payload.trim().is_empty() || payload.trim() == "[]" {
        bail!("default OpenCode profile has no credentials to import");
    }

    let auth_file = dir.join("state/auth-export.json");
    std::fs::write(&auth_file, payload.as_bytes())
        .with_context(|| format!("writing {}", auth_file.display()))?;
    std::fs::set_permissions(&auth_file, std::fs::Permissions::from_mode(0o600))?;

    let imported = Command::new("opencode")
        .args(["auth", "import", "--standalone"])
        .arg(&auth_file)
        .env("OPENCODE_CONFIG_DIR", dir.join("config"))
        .env("OPENCODE_DB", dir.join("state/opencode.db"))
        .env("HOME", dir.join("state"))
        .output()
        .context("running `opencode auth import --standalone`")?;
    let _ = std::fs::remove_file(&auth_file);

    if !imported.status.success() {
        bail!(
            "importing credentials failed: {}",
            String::from_utf8_lossy(&imported.stderr).trim()
        );
    }
    println!(
        "auth:        imported into host profile ({})",
        String::from_utf8_lossy(&imported.stdout).trim()
    );
    Ok(())
}

fn print_start(dir: &Path, password: &str, env_file: Option<&Path>) {
    println!(
        "OPENCODE_CONFIG_DIR={} \\\nOPENCODE_DB={} \\\nOPENCODE_SERVER_PASSWORD={} \\\nHOME={} \\\nopencode serve --hostname 127.0.0.1 --port 4100",
        dir.join("config").display(),
        dir.join("state/opencode.db").display(),
        password,
        dir.join("state").display()
    );
    if let Some(env_file) = env_file {
        println!(
            "\n# or with the provider environment file:\nset -a; . {}; set +a\nOPENCODE_CONFIG_DIR={} OPENCODE_DB={} OPENCODE_SERVER_PASSWORD={} HOME={} opencode serve --hostname 127.0.0.1 --port 4100",
            env_file.display(),
            dir.join("config").display(),
            dir.join("state/opencode.db").display(),
            password,
            dir.join("state").display()
        );
    }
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
