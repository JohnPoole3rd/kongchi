use std::process::ExitCode;

use anyhow::Context;

use crate::cli::McpArgs;

pub async fn run(args: McpArgs) -> anyhow::Result<ExitCode> {
    let root = std::fs::canonicalize(&args.root)
        .with_context(|| format!("resolving workspace root {}", args.root.display()))?;
    kongchi_mcp::serve_stdio(root)
        .await
        .context("serving MCP over stdio")?;
    Ok(ExitCode::SUCCESS)
}
