use std::process::ExitCode;

use anyhow::Context;
use kongchi_store::ChangeSet;

use crate::cli::ChangesetArgs;
use crate::commands::task::open_store;
use crate::output::print_json;

pub fn run(args: ChangesetArgs) -> anyhow::Result<ExitCode> {
    let store = open_store()?;
    let changeset = store
        .get_changeset(&args.task)?
        .with_context(|| format!("no change set for task {}", args.task))?;

    if args.json {
        print_json(&changeset)?;
    } else {
        print_changeset(&changeset);
    }
    Ok(ExitCode::SUCCESS)
}

fn print_changeset(changeset: &ChangeSet) {
    println!("{}", changeset.summary);
    println!("  id:      {}", changeset.id);
    println!("  task:    {}", changeset.task_id);
    println!("  base:    {}", changeset.base_sha);
    println!("  head:    {}", changeset.head_sha);
    println!("  diff:    {}", changeset.diff_sha256);
    println!("  created: {}", changeset.created_at);
    println!("  files:");
    for file in &changeset.files {
        println!("    {file}");
    }
}
