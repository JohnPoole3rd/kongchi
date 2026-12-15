mod broker;
mod build_cache;
mod build_queue;
mod check_commands;
mod circuit_breaker;
mod cli;
mod commands;
mod dep_approvals;
mod host_config;
mod output;
mod telemetry;

use std::process::ExitCode;

use clap::Parser;
use tracing_subscriber::EnvFilter;

use crate::cli::{Cli, Command};

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();
    let cli = Cli::parse();

    let result = match cli.command {
        Command::Doctor(args) => commands::doctor::run(args).await,
        Command::Info(args) => commands::info::run(args).await,
        Command::Config(args) => commands::config::run(args).await,
        Command::Probe(args) => commands::probe::run(args).await,
        Command::Mcp(args) => commands::mcp::run(args).await,
        Command::Daemon(args) => commands::daemon::run(args).await,
        Command::Init(args) => commands::init::run(args),
        Command::Status(args) => commands::status::run(args),
        Command::Tasks(args) => commands::task::list(args),
        Command::Task(args) => commands::task::show(args),
        Command::Changeset(args) => commands::changeset::run(args),
        Command::Packet(args) => commands::packet::run(args),
        Command::Land(args) => commands::land::run(args).await,
        Command::Run(args) => commands::run::run(args).await,
        Command::Broker(args) => commands::broker::run(args).await,
        Command::Host(args) => commands::host::run(args).await,
    };

    match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing() {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("kongchi=info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .try_init();
}
