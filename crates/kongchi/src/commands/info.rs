use std::process::ExitCode;

use anyhow::Context;
use kongchi_opencode::{discover, OpencodeClient};

use crate::cli::InfoArgs;
use crate::output::print_json;

pub async fn run(args: InfoArgs) -> anyhow::Result<ExitCode> {
    let endpoint = discover(args.server.as_deref()).context("discovering OpenCode")?;
    let client = OpencodeClient::new(&endpoint).context("building OpenCode client")?;
    let info = client.info().await.context("reading OpenCode /api/info")?;

    if args.json {
        print_json(&info)?;
    } else {
        println!("OpenCode {}", info.version);
        println!("url:  {}", endpoint.url);
        if let Some(pid) = info.pid {
            println!("pid:  {pid}");
        }
        if let Some(url) = info.urls.first() {
            println!("api:  {url}");
        }
        if let Some(tmp) = &info.paths.tmp {
            println!("tmp:  {tmp}");
        }
        println!(
            "pty:  {}",
            if info.capabilities.persistent_pty {
                "persistent"
            } else {
                "basic"
            }
        );
        println!(
            "auth: {}",
            if endpoint.password.is_some() {
                "basic"
            } else {
                "none"
            }
        );
    }

    Ok(ExitCode::SUCCESS)
}
