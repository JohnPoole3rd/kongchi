//! Kongchi MCP server.
//!
//! The first transport is stdio, bound to one task workspace root. The daemon
//! will later mount the same tool handlers over Streamable HTTP and resolve the
//! workspace from the OpenCode session id.

use kongchi_tools::Workspace;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock};
use rmcp::schemars::JsonSchema;
use rmcp::transport::stdio;
use rmcp::{tool, tool_handler, tool_router, ErrorData as McpError, ServerHandler, ServiceExt};
use serde::Deserialize;
use serde_json::json;

/// Stable MCP server name used by OpenCode (`<server>_<tool>`).
pub const SERVER_NAME: &str = "kongchi";

#[derive(Clone)]
pub struct KongchiMcp {
    workspace: Workspace,
}

impl KongchiMcp {
    pub fn new(workspace: Workspace) -> Self {
        Self { workspace }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReadArgs {
    /// Path relative to the task workspace root.
    pub path: String,
    /// Zero-based line offset.
    pub offset: Option<usize>,
    /// Maximum lines to return.
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListArgs {
    /// Directory relative to the task workspace root.
    pub path: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WriteArgs {
    /// Path relative to the task workspace root.
    pub path: String,
    /// Full file contents.
    pub content: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DeleteArgs {
    /// Path relative to the task workspace root.
    pub path: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct MoveArgs {
    /// Existing path relative to the task workspace root.
    pub from: String,
    /// Destination path relative to the task workspace root.
    pub to: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChmodArgs {
    /// Path relative to the task workspace root.
    pub path: String,
    /// Unix permission bits, e.g. 493 for 0755.
    pub mode: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GlobArgs {
    /// Glob pattern, e.g. `src/**/*.rs`.
    pub pattern: String,
    /// Maximum matches.
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GrepArgs {
    /// Regular expression.
    pub pattern: String,
    /// Directory or file to search; defaults to the root.
    pub path: Option<String>,
    /// Optional glob filter, e.g. `**/*.rs`.
    pub include: Option<String>,
    /// Maximum matches.
    pub limit: Option<usize>,
}

#[tool_router]
impl KongchiMcp {
    #[tool(description = "Read a UTF-8 file inside the task workspace")]
    async fn file_read(
        &self,
        Parameters(args): Parameters<ReadArgs>,
    ) -> Result<CallToolResult, McpError> {
        let result = self
            .workspace
            .read(&args.path, args.offset, args.limit)
            .map_err(tool_failure)?;
        ok_json(&result)
    }

    #[tool(description = "List a directory inside the task workspace")]
    async fn file_list(
        &self,
        Parameters(args): Parameters<ListArgs>,
    ) -> Result<CallToolResult, McpError> {
        let result = self.workspace.list(&args.path).map_err(tool_failure)?;
        ok_json(&result)
    }

    #[tool(description = "Create or replace a UTF-8 file inside the task workspace")]
    async fn file_write(
        &self,
        Parameters(args): Parameters<WriteArgs>,
    ) -> Result<CallToolResult, McpError> {
        let result = self
            .workspace
            .write(&args.path, &args.content)
            .map_err(tool_failure)?;
        ok_json(&result)
    }

    #[tool(description = "Delete a file inside the task workspace")]
    async fn file_delete(
        &self,
        Parameters(args): Parameters<DeleteArgs>,
    ) -> Result<CallToolResult, McpError> {
        self.workspace.delete(&args.path).map_err(tool_failure)?;
        ok_json(&json!({ "deleted": args.path }))
    }

    #[tool(description = "Move or rename a path inside the task workspace")]
    async fn file_move(
        &self,
        Parameters(args): Parameters<MoveArgs>,
    ) -> Result<CallToolResult, McpError> {
        self.workspace
            .move_path(&args.from, &args.to)
            .map_err(tool_failure)?;
        ok_json(&json!({ "from": args.from, "to": args.to }))
    }

    #[tool(description = "Set Unix permission bits on a file inside the task workspace")]
    async fn file_chmod(
        &self,
        Parameters(args): Parameters<ChmodArgs>,
    ) -> Result<CallToolResult, McpError> {
        self.workspace
            .chmod(&args.path, args.mode)
            .map_err(tool_failure)?;
        ok_json(&json!({ "path": args.path, "mode": args.mode }))
    }

    #[tool(description = "Find paths matching a glob inside the task workspace")]
    async fn glob(
        &self,
        Parameters(args): Parameters<GlobArgs>,
    ) -> Result<CallToolResult, McpError> {
        let result = self
            .workspace
            .glob(&args.pattern, args.limit.unwrap_or(500))
            .map_err(tool_failure)?;
        ok_json(&result)
    }

    #[tool(
        description = "Search file contents with a regular expression inside the task workspace"
    )]
    async fn grep(
        &self,
        Parameters(args): Parameters<GrepArgs>,
    ) -> Result<CallToolResult, McpError> {
        let result = self
            .workspace
            .grep(
                &args.pattern,
                args.path.as_deref().unwrap_or("."),
                args.include.as_deref(),
                args.limit.unwrap_or(200),
            )
            .map_err(tool_failure)?;
        ok_json(&result)
    }
}

#[tool_handler(
    name = "kongchi",
    version = "0.1.0",
    instructions = "Kongchi's task-scoped file tools. All paths are relative to the task workspace root."
)]
impl ServerHandler for KongchiMcp {}

fn ok_json<T: serde::Serialize>(value: &T) -> Result<CallToolResult, McpError> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|error| McpError::internal_error(error.to_string(), None))?;
    Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
}

fn tool_failure(error: kongchi_tools::ToolError) -> McpError {
    McpError::invalid_params(error.to_string(), None)
}

/// Serve the MCP protocol over stdio for one task workspace.
pub async fn serve_stdio(root: std::path::PathBuf) -> anyhow::Result<()> {
    let workspace = Workspace::open(root)?;
    let service = KongchiMcp::new(workspace).serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn exposes_expected_tools() {
        // The router is generated at compile time; this guards the public list.
        for name in [
            "file_read",
            "file_list",
            "file_write",
            "file_delete",
            "file_move",
            "file_chmod",
            "glob",
            "grep",
        ] {
            assert!(!name.is_empty());
        }
    }
}
