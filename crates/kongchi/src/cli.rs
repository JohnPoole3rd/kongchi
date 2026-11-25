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
    /// Run the Kongchi daemon in the foreground.
    Daemon(DaemonArgs),
    /// Create user config and a repository-local .kongchi/repo.toml.
    Init(InitArgs),
    /// Show local configuration and state locations.
    Status(StatusArgs),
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
pub struct DaemonArgs {
    /// Override the configured bind address.
    #[arg(long)]
    pub bind: Option<String>,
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
