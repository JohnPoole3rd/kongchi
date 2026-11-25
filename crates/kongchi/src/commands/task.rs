use std::process::ExitCode;

use anyhow::{bail, Context};
use kongchi_core::Paths;
use kongchi_store::{Store, Task};

use crate::cli::{TaskArgs, TasksArgs};
use crate::output::print_json;

pub fn list(args: TasksArgs) -> anyhow::Result<ExitCode> {
    let store = open_store()?;
    if store.get_run(&args.run)?.is_none() {
        bail!("run {} not found", args.run);
    }
    let tasks = store.list_tasks(&args.run)?;

    if args.json {
        print_json(&tasks)?;
    } else {
        println!(
            "{:<36} {:<14} {:<10} {:>4} {:>9}  TITLE",
            "ID", "ROLE", "STATE", "PRI", "BUDGET"
        );
        for task in &tasks {
            println!(
                "{:<36} {:<14} {:<10} {:>4} {:>9.2}  {}",
                task.id,
                task.role,
                task.state,
                task.priority,
                task.budget_usd,
                truncate(&task.title, 60)
            );
        }
        println!("\n{} task(s)", tasks.len());
    }
    Ok(ExitCode::SUCCESS)
}

pub fn show(args: TaskArgs) -> anyhow::Result<ExitCode> {
    let store = open_store()?;
    let task = store
        .get_task(&args.task)?
        .with_context(|| format!("task {} not found", args.task))?;

    if args.json {
        print_json(&task)?;
    } else {
        print_task(&task);
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn open_store() -> anyhow::Result<Store> {
    let paths = Paths::discover();
    let database = paths.database_file();
    if !database.exists() {
        bail!(
            "no state store at {}; start the daemon or create a run first",
            database.display()
        );
    }
    Store::open(&database).with_context(|| format!("opening {}", database.display()))
}

fn print_task(task: &Task) {
    println!("{}", task.title);
    println!("  id:       {}", task.id);
    println!("  run:      {}", task.run_id);
    println!("  role:     {}", task.role);
    println!("  state:    {}", task.state);
    println!("  risk:     {}", task.risk);
    println!("  priority: {}", task.priority);
    println!("  budget:   ${:.2}", task.budget_usd);
    println!("  spent:    ${:.2}", task.spent_usd);
    println!("  created:  {}", task.created_at);
    println!("  updated:  {}", task.updated_at);
}

fn truncate(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_owned();
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &value[..end])
}
