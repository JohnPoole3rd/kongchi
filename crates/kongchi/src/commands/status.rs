use std::process::ExitCode;

use kongchi_core::{KongchiConfig, Paths};
use serde::Serialize;

use crate::cli::StatusArgs;
use crate::output::print_json;

#[derive(Debug, Serialize)]
struct Status {
    config_file: String,
    config_exists: bool,
    data_dir: String,
    database_file: String,
    database_exists: bool,
    runs_dir: String,
    runs: usize,
    daemon: &'static str,
}

pub fn run(args: StatusArgs) -> anyhow::Result<ExitCode> {
    let paths = Paths::discover();
    let config_path = paths.config_file();
    let database = paths.database_file();
    let runs = paths.runs_dir();

    let config_exists = config_path.exists();
    let (config, _) = KongchiConfig::load_or_default(&config_path)?;
    let run_count = count_runs(&runs);

    let status = Status {
        config_file: config_path.display().to_string(),
        config_exists,
        data_dir: paths.data_dir.display().to_string(),
        database_file: database.display().to_string(),
        database_exists: database.exists(),
        runs_dir: runs.display().to_string(),
        runs: run_count,
        daemon: "not implemented in this milestone",
    };

    if args.json {
        print_json(&status)?;
    } else {
        println!("Kongchi status");
        println!(
            "config:   {}{}",
            status.config_file,
            if config_exists { "" } else { " (missing)" }
        );
        println!("data:     {}", status.data_dir);
        println!(
            "database: {}{}",
            status.database_file,
            if status.database_exists {
                ""
            } else {
                " (missing)"
            }
        );
        println!("runs:     {} in {}", status.runs, status.runs_dir);
        println!("daemon:   {}", status.daemon);
        println!(
            "limits:   {} agents, {} per host, ${:.2}/run",
            config.limits.max_agents,
            config.limits.max_sessions_per_host,
            config.limits.run_budget_usd
        );
    }

    Ok(ExitCode::SUCCESS)
}

fn count_runs(path: &std::path::Path) -> usize {
    std::fs::read_dir(path)
        .map(|entries| entries.flatten().count())
        .unwrap_or(0)
}
