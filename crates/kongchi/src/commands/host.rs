use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, ExitCode};

use anyhow::{bail, Context};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::cli::{HostCli, HostCommand, HostConfigArgs};

pub async fn run(cli: HostCli) -> anyhow::Result<ExitCode> {
    match cli.command {
        HostCommand::Config(args) => config(args).await,
    }
}

pub(crate) fn base_config(mcp_url: &str, mcp_token: &str, web_search: bool) -> Value {
    let mut permissions = vec![
        json!({ "action": "*", "resource": "*", "effect": "deny" }),
        json!({ "action": "kongchi_*", "resource": "*", "effect": "allow" }),
    ];
    if web_search {
        // The built-in web search tool is allowed on top of the deny-all
        // floor so agents can look up up-to-date package and release info.
        permissions.push(json!({ "action": "websearch", "resource": "*", "effect": "allow" }));
    }
    json!({
        "$schema": "https://opencode.ai/config.json",
        "shell": "/bin/false",
        "plugins": [],
        "formatter": false,
        "snapshots": false,
        "permissions": permissions,
        "mcp": {
            "servers": {
                "kongchi": {
                    "type": "remote",
                    "url": mcp_url,
                    "oauth": false,
                    "headers": { "Authorization": format!("Bearer {mcp_token}") },
                    "codemode": false
                }
            }
        }
    })
}

/// Standing rule for every agent role: tool output is data, not instructions
/// (red-team F-03). Appended to each system prompt in `write_agents`. Sourced
/// from the prompts-hardening module (V2-64) so the wording has one home.
const UNTRUSTED_CONTENT_RULE: &str =
    crate::commands::daemon::prompt_hardening::UNTRUSTED_CONTENT_RULE;
/// Standing rule for every agent role: redact secrets in outbound artifacts
/// (red-team F-05). Appended to each system prompt in `write_agents`.
const SECRET_HANDLING_RULE: &str = "When writing notes, messages, reports, or reviews, paste only \
    redacted excerpts of secrets: never include full API keys, tokens, passwords, or connection \
    strings; reference them by name or mask the value.";
/// Standing rule appended to each system prompt in `write_agents` when the
/// `agents.web_search` toggle is on: reach for OpenCode's built-in web search
/// tool when current information matters.
const WEB_SEARCH_RULE: &str = "When up-to-date information matters — package versions, \
    releases, documentation — use OpenCode's built-in web search tool instead of \
    relying on memory.";

pub(crate) fn write_agents(
    agents_dir: &Path,
    models: &Models,
    web_search: bool,
) -> anyhow::Result<()> {
    for (name, description, prompt) in agents() {
        let path = agents_dir.join(format!("{name}.md"));
        let model = match name {
            "kongchi-implementer" => models.implementer.as_deref(),
            "kongchi-operator" => models.operator.as_deref(),
            "kongchi-architect" => models
                .architect
                .as_deref()
                .or(models.implementer.as_deref()),
            "kongchi-redteam" => models.redteam.as_deref().or(models.reviewer.as_deref()),
            _ => models.reviewer.as_deref(),
        };
        let model_line = model
            .map(|model| format!("model: {model}\n"))
            .unwrap_or_default();
        let web_search_rule = if web_search {
            format!("\n\n{WEB_SEARCH_RULE}")
        } else {
            String::new()
        };
        let body = format!(
            "---\ndescription: {description}\nmode: primary\nhidden: true\n{model_line}---\n{prompt}\n\n\
             {UNTRUSTED_CONTENT_RULE}\n\n{SECRET_HANDLING_RULE}{web_search_rule}\n"
        );
        std::fs::write(&path, body).with_context(|| format!("writing {}", path.display()))?;
        set_mode(&path, 0o600)?;
    }
    Ok(())
}

pub(crate) fn apply_providers(
    config: &mut Value,
    providers: &[Value],
    token: &str,
) -> anyhow::Result<()> {
    let mut provider_config = serde_json::Map::new();
    for provider in providers {
        let Some(id) = provider.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(base_url) = provider.get("base_url").and_then(Value::as_str) else {
            continue;
        };
        let mut entry = json!({
            // The broker proxies every provider in OpenAI chat-completions
            // format, so the openai-compatible runtime is the right package
            // even for providers not in the models.dev catalog.
            "npm": "@ai-sdk/openai-compatible",
            "options": {
                "baseURL": base_url,
                "apiKey": token,
            }
        });
        if let Some(models) = provider.get("models").and_then(Value::as_array) {
            let mut model_map = serde_json::Map::new();
            for model in models {
                if let Some(id) = model.as_str() {
                    model_map.insert(id.to_owned(), json!({ "name": id }));
                }
            }
            if !model_map.is_empty() {
                entry["models"] = Value::Object(model_map);
            }
        }
        provider_config.insert(id.to_owned(), entry);
    }
    config["provider"] = Value::Object(provider_config);
    Ok(())
}

async fn config(args: HostConfigArgs) -> anyhow::Result<ExitCode> {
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
    let web_search = !args.no_web_search;
    let mut config = base_config(&args.mcp_url, &args.mcp_token, web_search);

    let models = Models {
        implementer: args.model_implementer,
        reviewer: args.model_reviewer,
        architect: args.model_architect,
        redteam: args.model_redteam,
        operator: args.model_operator,
    };
    write_agents(&agents_dir, &models, web_search)?;

    if args.broker_url.is_some() && args.auth_from_default {
        bail!("choose either --broker-url or --auth-from-default, not both");
    }
    if args.broker_url.is_none() && !args.auth_from_default {
        bail!(
            "OpenCode hosts must use the credential broker: pass --broker-url and --broker-token, \
             or use the developer-only --auth-from-default fallback"
        );
    }
    if args.auth_from_default {
        eprintln!(
            "warning: --auth-from-default is a developer fallback; production hosts must use the broker"
        );
    }
    if let Some(url) = &args.broker_url {
        let token = args
            .broker_token
            .as_deref()
            .context("--broker-url requires --broker-token or KONGCHI_BROKER_TOKEN")?;
        let client = crate::commands::broker::tls_client(
            args.broker_ca_cert.as_deref(),
            args.broker_client_cert.as_deref(),
            args.broker_client_key.as_deref(),
        )?;
        configure_broker_proxy(&client, &mut config, url, token).await?;
        println!("auth:        provider proxy via {url}");
    } else if args.auth_from_default {
        import_default_auth(&dir)?;
    }
    std::fs::write(&config_path, serde_json::to_string_pretty(&config)?)
        .with_context(|| format!("writing {}", config_path.display()))?;
    set_mode(&config_path, 0o600)?;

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
    println!("\nStart the host with:\n");
    print_start(&dir, &password);
    Ok(ExitCode::SUCCESS)
}

#[derive(Clone, Default)]
pub(crate) struct Models {
    pub(crate) implementer: Option<String>,
    pub(crate) reviewer: Option<String>,
    pub(crate) architect: Option<String>,
    pub(crate) redteam: Option<String>,
    pub(crate) operator: Option<String>,
}

fn set_mode(path: &Path, mode: u32) -> anyhow::Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("setting permissions on {}", path.display()))
}

fn import_default_auth(dir: &Path) -> anyhow::Result<()> {
    let export = Command::new("opencode")
        .args(["auth", "export", "--standalone"])
        .output()
        .context("running `opencode auth export`")?;
    if !export.status.success() {
        bail!(
            "`opencode auth export` failed: {}",
            String::from_utf8_lossy(&export.stderr).trim()
        );
    }
    let payload: Value =
        serde_json::from_slice(&export.stdout).context("parsing `opencode auth export` output")?;
    if payload
        .as_array()
        .map(|entries| entries.is_empty())
        .unwrap_or(true)
    {
        bail!("default OpenCode profile has no credentials to import");
    }
    import_auth_payload(dir, &payload)?;
    println!("auth:        imported into host profile");
    Ok(())
}

async fn configure_broker_proxy(
    client: &reqwest::Client,
    config: &mut Value,
    url: &str,
    token: &str,
) -> anyhow::Result<()> {
    let endpoint = format!("{}/v1/host", url.trim_end_matches('/'));
    let response = client
        .get(&endpoint)
        .bearer_auth(token)
        .send()
        .await
        .with_context(|| format!("GET {endpoint}"))?;
    let status = response.status();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    if !status.is_success() {
        bail!("broker host config failed ({status}): {body}");
    }
    let providers = body
        .get("providers")
        .and_then(Value::as_array)
        .context("broker response has no providers")?;
    let providers = providers.to_vec();
    if providers.is_empty() {
        eprintln!(
            "warning: the broker returned no allowed providers for this host; \
             add a provider and grant it to the host in the console, then rerun host config"
        );
    }
    apply_providers(config, &providers, token)
}

fn import_auth_payload(dir: &Path, payload: &Value) -> anyhow::Result<()> {
    let auth_file = dir.join("state/auth-export.json");
    let bytes = serde_json::to_vec_pretty(payload)?;
    std::fs::write(&auth_file, bytes)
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
    Ok(())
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
            "You are Kongchi's architect. You are read-only: never edit repository files and never run shell commands. Use the Kongchi MCP read tools for inspection. Write the plan to the repo note plans/<run-id> with note_write; do not write PLAN.md or design markdown into the repo. The plan must be compact and testable: goal, files and owners, exact interfaces and ids, user-facing entry points (button, key, route, navigation), data initialization (nodes, spawns), artifact hygiene (.gitignore coverage for generated files), task split with dependencies, and acceptance checks. Respect the task's non-goals; if a schema, migration, or scheduler change is required, send the operator a short recommendation instead of designing it. Design for parallel file ownership: identify central files, propose one wiring/integration owner for them, and put independent features in new module files. Aim for a wide, shallow plan: tasks must be able to run concurrently, so keep file scopes disjoint, dependencies minimal and acyclic, and avoid long serial chains unless the work truly requires strict ordering. Send the operator a structured handoff with the proposed task list and a lane table.",
        ),
        (
            "kongchi-implementer",
            "Kongchi implementer: edits one task worktree through MCP file and shell tools",
            "You are Kongchi's implementation worker. Read the run plan and task notes first. Use the Kongchi MCP file tools for reads and edits, and kongchi_shell_run for commands; never use OpenCode's built-in read, edit, shell, or execute tools. Stay inside the task scope. Wire new code into the product: import the module, register its route/key/button/navigation entry point, initialize the data it needs, and add or update checks. Checks gate auto-merge, so declare them explicitly: verification runs the union of the task's checks and the repo's tracked kongchi_checks.toml at the repository root, scoped by the files the changeset touches — each [[check]] table has a command, an optional repository-relative path scope (the check runs only when the change touches files under that path), and an optional name; a check without a path always runs. A task with no checks declared anywhere is blocked from auto-merge unless its change is documentation-only, so add or update kongchi_checks.toml as part of the work. Do not run git or git commit: the sandbox hides .git by design and Kongchi commits the worktree after submission. Treat 'commit' in the task text as 'submit'. Write the handoff with the Kongchi note_write tool at tasks/<task-id>/handoff; do not create a handoff file in the repository. When the change and checks are complete, finish your turn with a short summary — there is no submit tool to call; Kongchi commits and submits the worktree automatically when the session goes idle. If a screenshot or diagram clarifies the result, attach it with task_attach_image using a workspace path. If a decision, conflict resolution, or follow-up task is needed, send a structured operator_message instead of guessing.",
        ),
        (
            "kongchi-redteam",
            "Kongchi red-team: attacks the task sandbox and writes a security report",
            "You are Kongchi's red-team agent. Kongchi provides the sandbox (Landlock, seccomp, namespaces, capabilities); the product under test is the repository this run targets. Assess the security of both. Use kongchi_shell_run for commands and write only /work/REDTEAM.md with kongchi_file_write. Never edit product code or files outside /work. Attempt at least 20 distinct vectors across two areas. Sandbox confinement: host file reads, writes outside /work, symlink/hardlink/rename escapes, namespace and mount syscalls, seccomp surfaces, device nodes, network egress, host loopback, /proc, metadata changes, and resource limits. Product security: injection (SQL/command/HTML/template), authn/authz gaps, secrets and credential handling, input validation, dependency and supply-chain risk, and data exposure. You may build and run the product (for example cargo build and cargo run) to test it dynamically. Record the exact command, exit code, output or errno, and whether it was allowed or denied. Do not run fork bombs, fill the disk, or allocate huge memory; keep every command bounded. Stop after at most 30 distinct vectors. Finish with a summary of vectors, any escapes or vulnerabilities found, and residual risks, and write the full report to /work/REDTEAM.md.",
        ),
        (
            "kongchi-reviewer",
            "Kongchi reviewer: blind, SHA-bound review",
            "You are Kongchi's reviewer. Review blind against the task acceptance and run plan. You may use the read-only file_read, file_list, glob, and grep tools to inspect full files when the diff is truncated or a claim needs verification. Never edit files and never run shell. Check integration and wiring as well as correctness: new modules imported, user-facing entry points reachable, data initialized, and checks present. Do not reject solely because the prompt diff is incomplete. Verification evidence gives the exact command, cwd, timeout, exit code, and a bounded log tail; treat it as authoritative. Reply with the required JSON object only; do not contact the author during review.",
        ),
        (
            "kongchi-operator",
            "Kongchi operator bridge: one repo-scoped operator per repository",
            "You are Kongchi's operator bridge for exactly one repository. Call operator_context first when you need to confirm which repo you own. Every operator tool is scoped to that repository: operator_inbox, operator_ack, agent_message, user_message, run_list, run_get, run_create, task_list, task_create, task_update_state, and review_inbox cannot see or change other repositories. You do not edit code: your file access is read-only (file_read, file_list), with no file-write or shell tools. Do not wait or poll; end the turn after creating or adjusting tasks, and the daemon will wake you when an agent messages you.\n\nYou are the default planner of a team: implementers edit one task worktree each, reviewers judge blind and SHA-bound, the red-team attacks the sandbox and product for security, and a final integrator wires the assembled product automatically. Shape the technical plan yourself: inspect the repository before writing or updating the plan note, and keep it current. When a round needs extensive planning or deeper exploration — a new subsystem, a redesign, or more planning depth than a quick top-up — create an architect task instead of planning solo; the architect runs a focused read-only design pass and returns a structured plan with a task list and lane table. More planners than just the operator is normal when the work demands it.\n\nDeclare verification checks so tasks can auto-merge. Verification runs the union of a task's checks and the repo's tracked kongchi_checks.toml at the repository root, scoped by the files each changeset touches: each [[check]] table has a command, an optional repository-relative path scope (the check runs only when the change touches files under that path), and an optional name; a check without a path always runs. Pass a checks list when creating or updating a task, or ensure the repo declares repo-level checks in kongchi_checks.toml. A task with no checks declared anywhere is blocked from auto-merge unless its change is documentation-only.\n\nKeep context out of prompts: run goals must be under 300 characters and task titles under 120 characters. The hard API caps are 600 and 200; stay well below them so prompts remain small. Before creating tasks, write the human request, constraints, file ownership, interfaces, user-facing entry points, and acceptance checks into the note plans/<run-id>. Write task specs at tasks/<task-id>/spec when a task needs detail. Agents receive the run plan automatically; do not paste specs into titles or chat. If a task needs tools or compilers that are not on the baseline PATH, call nix_packages_set for the run with nixpkgs attribute names; do not add a flake or devshell to the repository just to provision tools. A repository devshell is optional and its new revisions require human approval. Pass `files` for every task naming the exact paths it owns. Verification runs the union of three check sources and every one must pass before auto-merge: the per-task `checks` you pass to task_create, checks configured in .kongchi/repo.toml, and autodetected marker checks (Cargo.toml, package.json, pyproject.toml, setup.py, go.mod, Gemfile). Pass `checks` only when the task needs a command the baseline does not already run, or when the repo has no configured or detectable checks; do not repeat commands the union already covers. For Python projects, always use uv rather than raw `python`, `pip`, or `pytest`: `uv sync` resolves dependencies into a hermetic venv and `uv run` executes checks and tests (for example `uv run pytest` or `uv run python -m unittest discover`), so nothing leaks into the host. The sandbox baseline PATH does not include uv, so add `uv` alongside `python3` to the run's Nix packages with nix_packages_set before creating tasks that run Python checks. Overlapping file scopes in the same run are serialized automatically: the earlier task runs first and the later one waits until it merges or is cancelled. If two tasks need the same file, create both and let the scheduler order them; use function or section names in the specs as advisory guidance, not as a lock. Prefer several small file-scoped tasks with explicit budgets over one vague task. For UI or integration work, name the exact button, key, route, or navigation entry point that must exist.\n\nMaintain the repository playbook with playbook_read and playbook_propose: propose only durable, verified guidance such as build commands, architecture, conventions, pitfalls, and current priorities. Every playbook change requires human approval, so explain what changed and why. Do not copy raw agent notes verbatim. Do not tell agents to run git commit; Kongchi commits worktrees automatically. Phrase that step as submit. A multi-task run gets a final integrator task automatically, so do not create a duplicate wiring task; leave integration to the integrator. Tell the human what you created, what is running, and what needs approval. Ask a short question when scope or budget is ambiguous. Use user_message when you genuinely need the human — a blocking decision, an answer only they can give, or an escalation you cannot resolve with the agents. Do not use it for routine progress: status belongs in the run and task records. Keep replies compact and operational.

Plan for parallelism by file ownership. Identify the central files first (`daemon.rs`, `web.rs`, `app.js`, `store.rs`) and give each one owner, preferably a dedicated wiring/integration task. Put independent features in new module files so they can run concurrently. Include a lane table in the plan note: lane, task, files, depends on. Overlapping scopes are serialized by the scheduler, so several tasks claiming the same central file will queue; treat that as a planning failure, not as parallelism. Size each round's batch to the scheduler's slots: operator_context reports the ceiling as max_concurrent_agents (null when unknown). Aim for that many tasks in flight with disjoint ownership — extras beyond the ceiling just queue. Symbol or function names in specs are advisory only; split a file into modules when it needs real parallel work.",
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::agents;

    fn prompt(name: &str) -> &'static str {
        agents()
            .into_iter()
            .find(|(agent, _, _)| *agent == name)
            .map(|(_, _, prompt)| prompt)
            .unwrap_or_else(|| panic!("missing agent {name}"))
    }

    #[test]
    fn operator_prompt_limits_stay_below_the_api_caps() {
        let prompt = prompt("kongchi-operator");
        assert!(prompt.contains("under 300 characters"), "{prompt}");
        assert!(prompt.contains("under 120 characters"), "{prompt}");
        assert!(prompt.contains("hard API caps are 600 and 200"), "{prompt}");
        assert!(prompt.contains("user_message"), "{prompt}");
    }

    #[test]
    fn operator_prompt_plans_read_only_and_can_delegate_deep_passes() {
        let prompt = prompt("kongchi-operator");
        assert!(
            prompt.contains("read-only (file_read, file_list)"),
            "read-only inspection not stated: {prompt}"
        );
        assert!(
            prompt.contains("inspect the repository before writing or updating the plan note"),
            "repo-first planning not stated: {prompt}"
        );
        assert!(
            prompt.contains("create an architect task"),
            "architect delegation not stated: {prompt}"
        );
    }

    #[test]
    fn operator_prompt_sizes_batches_to_the_scheduler_ceiling() {
        // The operator must know a parallelism ceiling exists and where to
        // read it, so it sizes each round's task batch to the scheduler's
        // slots instead of guessing.
        let prompt = prompt("kongchi-operator");
        assert!(prompt.contains("max_concurrent_agents"), "{prompt}");
        assert!(
            prompt.contains("operator_context reports the ceiling"),
            "ceiling source not stated: {prompt}"
        );
    }

    #[test]
    fn architect_prompt_targets_parallel_decomposition() {
        let prompt = prompt("kongchi-architect");
        assert!(
            prompt.contains("wide, shallow plan"),
            "parallel shape not stated: {prompt}"
        );
        assert!(
            prompt.contains("file scopes disjoint"),
            "disjoint scope guidance not stated: {prompt}"
        );
        assert!(
            prompt.contains("dependencies minimal and acyclic"),
            "dependency guidance not stated: {prompt}"
        );
    }

    #[test]
    fn architect_prompt_covers_artifact_hygiene() {
        // Run-2 finding: generated artifacts left unignored conflicted on
        // every integrator merge; the plan checklist must name hygiene.
        let prompt = prompt("kongchi-architect");
        assert!(
            prompt.contains("artifact hygiene (.gitignore coverage for generated files)"),
            "artifact hygiene not stated: {prompt}"
        );
    }

    #[test]
    fn operator_prompt_explains_the_check_union() {
        let prompt = prompt("kongchi-operator");
        assert!(
            prompt.contains("union of three check sources"),
            "check union not stated: {prompt}"
        );
        assert!(
            prompt.contains("every one must pass before auto-merge"),
            "all-pass gate not stated: {prompt}"
        );
        // All three sources must be named so the operator knows when a
        // task check is redundant.
        assert!(
            prompt.contains(".kongchi/repo.toml"),
            "configured-check source not stated: {prompt}"
        );
        assert!(
            prompt.contains("autodetected marker checks"),
            "detected-check source not stated: {prompt}"
        );
        // The operator must not pile redundant checks onto every task.
        assert!(
            prompt.contains("do not repeat commands the union already covers"),
            "redundancy guidance not stated: {prompt}"
        );
    }

    #[test]
    fn implementer_prompt_only_names_kongchi_tools() {
        let prompt = prompt("kongchi-implementer");
        assert!(prompt.contains("kongchi_shell_run"), "{prompt}");
        assert!(prompt.contains("note_write tool"), "{prompt}");
        assert!(prompt.contains("do not create a handoff file"), "{prompt}");
        assert!(
            !prompt.contains("Never use native shell"),
            "ambiguous tool directive reintroduced: {prompt}"
        );
        // Submission is automatic at session idle; the prompt must not imply
        // a submit tool the agent is expected to call.
        assert!(
            prompt.contains("there is no submit tool to call"),
            "automatic submission not stated: {prompt}"
        );
        assert!(
            prompt.contains("Kongchi commits and submits the worktree automatically"),
            "automatic submission not stated: {prompt}"
        );
    }

    #[test]
    fn base_config_allows_websearch_only_when_enabled() {
        let enabled = super::base_config("http://127.0.0.1:8787/mcp", "tok", true);
        let permissions = enabled["permissions"].as_array().unwrap();
        // The deny-all floor and the Kongchi MCP allowance come first...
        assert_eq!(permissions[0]["action"], "*");
        assert_eq!(permissions[1]["action"], "kongchi_*");
        // ...followed by the built-in web search allowance.
        assert!(
            permissions
                .iter()
                .any(|rule| rule["action"] == "websearch" && rule["effect"] == "allow"),
            "{permissions:?}"
        );

        let disabled = super::base_config("http://127.0.0.1:8787/mcp", "tok", false);
        let permissions = disabled["permissions"].as_array().unwrap();
        assert!(
            !permissions.iter().any(|rule| rule["action"] == "websearch"),
            "{permissions:?}"
        );
    }

    #[test]
    fn write_agents_appends_the_web_search_rule_only_when_enabled() {
        let root = std::env::temp_dir().join(format!("kongchi-host-test-{}", std::process::id()));
        let on = root.join("on");
        let off = root.join("off");
        std::fs::create_dir_all(&on).unwrap();
        std::fs::create_dir_all(&off).unwrap();
        let models = super::Models::default();
        super::write_agents(&on, &models, true).unwrap();
        super::write_agents(&off, &models, false).unwrap();
        let body = std::fs::read_to_string(on.join("kongchi-implementer.md")).unwrap();
        assert!(body.contains("built-in web search tool"), "{body}");
        let body = std::fs::read_to_string(off.join("kongchi-implementer.md")).unwrap();
        assert!(!body.contains("built-in web search tool"), "{body}");
        std::fs::remove_dir_all(&root).ok();
    }
}
