use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "kongchi",
    version,
    about = "Rust orchestrator for OpenCode coding agents",
    arg_required_else_help = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Check host, sandbox, OpenCode, and configuration readiness.
    Doctor(DoctorArgs),
    /// Print the running OpenCode server info.
    Info(InfoArgs),
    /// Inspect the effective OpenCode configuration for a location.
    Config(ConfigArgs),
    /// Run a disposable OpenCode session through create → prompt → wait → cleanup.
    Probe(ProbeArgs),
    /// Serve the task-scoped MCP tools over stdio.
    Mcp(McpArgs),
    /// Run the Kongchi daemon in the foreground.
    Daemon(DaemonArgs),
    /// Create user config and a repository-local .kongchi/repo.toml.
    Init(InitArgs),
    /// Show local configuration and state locations.
    Status(StatusArgs),
    /// List tasks for a run.
    Tasks(TasksArgs),
    /// Show one task.
    Task(TaskArgs),
    /// Show the latest submitted change set for a task.
    Changeset(ChangesetArgs),
    /// Show a task's change set, evidence, and reviews.
    Packet(PacketArgs),
    /// Land a run's branch onto its target branch through the daemon.
    Land(LandArgs),
    /// Create, list, inspect, or approve runs through the daemon.
    Run(RunCli),
    /// Inspect and administer the local credential broker.
    Broker(BrokerCli),
    /// Manage dedicated OpenCode hosts.
    Host(HostCli),
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Treat warnings as failures.
    #[arg(long)]
    pub strict: bool,
    /// OpenCode server URL; otherwise discovery is used.
    #[arg(long, env = "OPENCODE_SERVER")]
    pub server: Option<String>,
}

#[derive(Debug, Args)]
pub struct InfoArgs {
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// OpenCode server URL; otherwise discovery is used.
    #[arg(long, env = "OPENCODE_SERVER")]
    pub server: Option<String>,
}

#[derive(Debug, Args)]
pub struct ConfigArgs {
    /// Location to inspect; defaults to the current directory.
    #[arg(long, default_value = ".")]
    pub location: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// OpenCode server URL; otherwise discovery is used.
    #[arg(long, env = "OPENCODE_SERVER")]
    pub server: Option<String>,
}

#[derive(Debug, Args)]
pub struct ProbeArgs {
    /// Confirm that this will make a real model call and may incur cost.
    #[arg(long)]
    pub yes: bool,
    /// Agent to use. `plan` is read-only.
    #[arg(long, default_value = "plan")]
    pub agent: String,
    /// Model as provider/model (optionally #variant).
    #[arg(long)]
    pub model: Option<String>,
    /// Seconds to wait for the agent to stop.
    #[arg(long, default_value_t = 120)]
    pub timeout: u64,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// OpenCode server URL; otherwise discovery is used.
    #[arg(long, env = "OPENCODE_SERVER")]
    pub server: Option<String>,
}

#[derive(Debug, Args)]
pub struct McpArgs {
    /// Task workspace root exposed by the file tools.
    #[arg(long, default_value = ".")]
    pub root: PathBuf,
}

#[derive(Debug, Args)]
pub struct DaemonArgs {
    /// Override the configured bind address.
    #[arg(long)]
    pub bind: Option<String>,
    /// Serve MCP file tools over Streamable HTTP for this task workspace.
    #[arg(long)]
    pub mcp_root: Option<PathBuf>,
    /// Bearer token required by the HTTP MCP endpoint.
    #[arg(long, env = "KONGCHI_MCP_TOKEN")]
    pub mcp_token: Option<String>,
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Repository to initialize.
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
}

#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct TasksArgs {
    /// Run ID.
    pub run: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct TaskArgs {
    /// Task ID.
    pub task: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ChangesetArgs {
    /// Task ID.
    pub task: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct PacketArgs {
    /// Task ID.
    pub task: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct LandArgs {
    /// Run ID to land.
    pub run: String,
    /// Kongchi daemon URL; defaults to the configured bind address.
    #[arg(long)]
    pub server: Option<String>,
}

#[derive(Debug, Args)]
pub struct RunCli {
    #[command(subcommand)]
    pub command: RunCommand,
}

#[derive(Debug, Subcommand)]
pub enum RunCommand {
    /// Create a run.
    Create(RunCreateArgs),
    /// List runs.
    List(RunListArgs),
    /// Show one run.
    Show(RunShowArgs),
    /// Approve a plan_approval run's plan.
    Approve(RunApproveArgs),
    /// Add a task to a run.
    AddTask(RunAddTaskArgs),
}

#[derive(Debug, Args)]
pub struct RunCreateArgs {
    /// Goal for the run.
    #[arg(long)]
    pub goal: String,
    /// Repository to work in; defaults to the current directory.
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
    /// Target branch.
    #[arg(long, default_value = "main")]
    pub base_branch: String,
    /// Run mode. `persistent` keeps working until `--ends-at` (or an early
    /// wrap-up), then waits for the user to approve landing; it is never
    /// merged automatically.
    #[arg(long, default_value = "auto", value_parser = ["auto", "plan_approval", "persistent"])]
    pub mode: String,
    /// End of the working window (RFC3339, e.g. 2026-12-12T18:00:00Z).
    /// Required for `persistent` mode; optional elsewhere.
    #[arg(long)]
    pub ends_at: Option<String>,
    /// Risk level.
    #[arg(long, default_value = "medium", value_parser = ["low", "medium", "high"])]
    pub risk: String,
    /// Run budget in USD; 0 disables the cap.
    #[arg(long, default_value_t = 2.0)]
    pub budget: f64,
    /// Kongchi daemon URL; defaults to the configured bind address.
    #[arg(long)]
    pub server: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RunListArgs {
    /// Kongchi daemon URL; defaults to the configured bind address.
    #[arg(long)]
    pub server: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RunShowArgs {
    /// Run ID.
    pub run: String,
    /// Kongchi daemon URL; defaults to the configured bind address.
    #[arg(long)]
    pub server: Option<String>,
}

#[derive(Debug, Args)]
pub struct RunApproveArgs {
    /// Run ID.
    pub run: String,
    /// Kongchi daemon URL; defaults to the configured bind address.
    #[arg(long)]
    pub server: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RunAddTaskArgs {
    /// Run ID.
    pub run: String,
    /// Task title.
    #[arg(long)]
    pub title: String,
    /// Task role.
    #[arg(long, default_value = "implementer", value_parser = ["implementer", "architect", "reviewer", "redteam", "integrator"])]
    pub role: String,
    /// Task risk.
    #[arg(long, default_value = "medium", value_parser = ["low", "medium", "high"])]
    pub risk: String,
    /// Scheduling priority; higher runs first.
    #[arg(long, default_value_t = 50)]
    pub priority: i64,
    /// Task budget in USD; 0 disables the cap.
    #[arg(long, default_value_t = 0.5)]
    pub budget: f64,
    /// Relative file or directory this task owns; repeat for multiple paths.
    #[arg(long = "file")]
    pub files: Vec<String>,
    /// Leave the task in draft instead of marking it ready for the scheduler.
    #[arg(long)]
    pub draft: bool,
    /// Kongchi daemon URL; defaults to the configured bind address.
    #[arg(long)]
    pub server: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct BrokerHttpArgs {
    /// Broker URL; defaults to the configured public URL or bind address.
    #[arg(long)]
    pub url: Option<String>,
    /// Broker admin token; defaults to KONGCHI_BROKER_ADMIN_TOKEN.
    #[arg(long, env = "KONGCHI_BROKER_ADMIN_TOKEN")]
    pub token: Option<String>,
    /// Optional PEM client certificate for mutual TLS.
    #[arg(long)]
    pub client_cert: Option<PathBuf>,
    /// Optional PEM client private key for mutual TLS.
    #[arg(long)]
    pub client_key: Option<PathBuf>,
    /// Optional PEM CA certificate for a self-signed broker.
    #[arg(long)]
    pub ca_cert: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct BrokerCli {
    #[command(subcommand)]
    pub command: BrokerCommand,
}

#[derive(Debug, Subcommand)]
pub enum BrokerCommand {
    /// List hosts and their policy.
    Hosts(BrokerHttpArgs),
    /// List providers without credentials.
    Providers(BrokerHttpArgs),
    /// List recent proxied requests.
    Requests(BrokerHttpArgs),
    /// Disable a host.
    Disable {
        #[command(flatten)]
        http: BrokerHttpArgs,
        name: String,
    },
    /// Enable a host.
    Enable {
        #[command(flatten)]
        http: BrokerHttpArgs,
        name: String,
    },
    /// Rotate a host token.
    Rotate {
        #[command(flatten)]
        http: BrokerHttpArgs,
        name: String,
    },
    /// Replace a host's provider allowlist.
    SetProviders {
        #[command(flatten)]
        http: BrokerHttpArgs,
        name: String,
        #[arg(long = "provider")]
        providers: Vec<String>,
    },
    /// Generate (or validate) a high-entropy broker encryption key file.
    Keygen {
        /// Key file path; defaults to `<config dir>/broker.key`.
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Encrypt a broker JSON file with a 32-byte key file.
    Encrypt {
        /// Plaintext or previously encrypted broker JSON.
        file: PathBuf,
        /// Key file containing 32 bytes as hex or base64.
        #[arg(long)]
        key_file: PathBuf,
        /// Output path; defaults to `<file>.enc`.
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
pub struct HostCli {
    #[command(subcommand)]
    pub command: HostCommand,
}

#[derive(Debug, Subcommand)]
pub enum HostCommand {
    /// Generate a strict-mode OpenCode host config.
    Config(HostConfigArgs),
}

#[derive(Debug, Args)]
pub struct HostConfigArgs {
    /// Host directory to create (config, agents, empty location).
    #[arg(long)]
    pub dir: PathBuf,
    /// Kongchi MCP URL, e.g. http://127.0.0.1:8787/mcp.
    #[arg(long)]
    pub mcp_url: String,
    /// Bearer token for the Kongchi MCP endpoint.
    #[arg(long, env = "KONGCHI_MCP_TOKEN")]
    pub mcp_token: String,
    /// Copy credentials from the default OpenCode profile into this host.
    #[arg(long)]
    pub auth_from_default: bool,
    /// Fetch credentials from a running Kongchi broker instead.
    #[arg(long)]
    pub broker_url: Option<String>,
    /// Host token for the Kongchi broker.
    #[arg(long, env = "KONGCHI_BROKER_TOKEN")]
    pub broker_token: Option<String>,
    /// Optional PEM CA certificate for a self-signed broker.
    #[arg(long)]
    pub broker_ca_cert: Option<PathBuf>,
    /// Optional PEM client certificate for broker mutual TLS.
    #[arg(long)]
    pub broker_client_cert: Option<PathBuf>,
    /// Optional PEM client private key for broker mutual TLS.
    #[arg(long)]
    pub broker_client_key: Option<PathBuf>,
    /// Model for the implementer agent.
    #[arg(long, default_value = "deepseek/deepseek-flash")]
    pub model_implementer: Option<String>,
    /// Model for reviewer/verifier agents.
    #[arg(long, default_value = "deepseek/deepseek-flash")]
    pub model_reviewer: Option<String>,
    /// Model for the architect agent.
    #[arg(long, default_value = "deepseek/deepseek-flash")]
    pub model_architect: Option<String>,
    /// Model for the red-team agent.
    #[arg(long, default_value = "deepseek/deepseek-flash")]
    pub model_redteam: Option<String>,
    /// Model for the operator bridge agent.
    #[arg(long, default_value = "deepseek/deepseek-flash")]
    pub model_operator: Option<String>,
    /// Disable OpenCode's built-in web search tool for agents (on by default).
    #[arg(long)]
    pub no_web_search: bool,
    /// Overwrite an existing config.
    #[arg(long)]
    pub force: bool,
}
