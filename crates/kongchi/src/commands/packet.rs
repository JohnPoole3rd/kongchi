use std::process::ExitCode;

use anyhow::Context;
use kongchi_store::{AgentMessage, ChangeSet, Evidence, Review, Task};
use serde::Serialize;

use crate::cli::PacketArgs;
use crate::commands::task::open_store;
use crate::output::print_json;

#[derive(Debug, Serialize)]
struct Packet {
    task: Task,
    changeset: Option<ChangeSet>,
    evidence: Vec<Evidence>,
    reviews: Vec<Review>,
    messages: Vec<AgentMessage>,
}

pub fn run(args: PacketArgs) -> anyhow::Result<ExitCode> {
    let store = open_store()?;
    let task = store
        .get_task(&args.task)?
        .with_context(|| format!("task {} not found", args.task))?;
    let packet = Packet {
        changeset: store.get_changeset(&task.id)?,
        evidence: store.list_evidence(&task.id)?,
        reviews: store.list_reviews(&task.id)?,
        messages: store.list_agent_messages(&task.id, false, 100)?,
        task,
    };

    if args.json {
        print_json(&packet)?;
    } else {
        print_packet(&packet);
    }
    Ok(ExitCode::SUCCESS)
}

fn print_packet(packet: &Packet) {
    println!("{}", packet.task.title);
    println!(
        "  task:  {} [{}] role={} risk={}",
        packet.task.id, packet.task.state, packet.task.role, packet.task.risk
    );
    if let Some(changeset) = &packet.changeset {
        println!(
            "  change: {} head={} files={}",
            changeset.id,
            changeset.head_sha,
            changeset.files.len()
        );
        for file in &changeset.files {
            println!("    {file}");
        }
    } else {
        println!("  change: none");
    }

    println!("  evidence: {}", packet.evidence.len());
    for evidence in &packet.evidence {
        println!(
            "    {} [{}] exit={:?} {}",
            evidence.name,
            evidence.kind,
            evidence.exit_code,
            evidence.output_tail.as_deref().unwrap_or("")
        );
    }

    println!("  messages: {}", packet.messages.len());
    for message in &packet.messages {
        println!(
            "    {} -> {} [{}] read={} {}",
            message.from_task_id,
            message.to_task_id,
            message.kind,
            message.read_at.is_some(),
            message.body
        );
    }

    println!("  reviews: {}", packet.reviews.len());
    for review in &packet.reviews {
        println!(
            "    {} {} confidence={:.2} findings={}",
            review.reviewer,
            review.verdict,
            review.confidence,
            review.findings.len()
        );
        for finding in &review.findings {
            println!(
                "      {} {}:{:?} {}",
                finding.severity,
                finding.file.as_deref().unwrap_or("-"),
                finding.line,
                finding.title
            );
        }
    }
}
