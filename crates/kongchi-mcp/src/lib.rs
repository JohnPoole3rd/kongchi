//! Kongchi MCP server.
//!
//! The stdio transport binds one task workspace. The HTTP transport shares a
//! registry so the daemon can map an OpenCode session id (sent in MCP `_meta`)
//! to that session's task workspace.

use std::collections::HashMap;
use std::sync::Arc;

use kongchi_tools::Workspace;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock};
use rmcp::schemars::JsonSchema;
use rmcp::service::RequestContext;
use rmcp::transport::stdio;
use rmcp::{
    tool, tool_handler, tool_router, ErrorData as McpError, RoleServer, ServerHandler, ServiceExt,
};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::RwLock;

/// Stable MCP server name used by OpenCode (`<server>_<tool>`).
pub const SERVER_NAME: &str = "kongchi";
pub const SESSION_META_KEY: &str = "ai.opencode/sessionID";

/// Shared session -> workspace registry.
#[derive(Debug, Clone, Default)]
pub struct McpWorkspaces {
    sessions: Arc<RwLock<HashMap<String, Workspace>>>,
}

impl McpWorkspaces {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn insert(&self, session_id: impl Into<String>, workspace: Workspace) {
        self.sessions
            .write()
            .await
            .insert(session_id.into(), workspace);
    }

    pub async fn remove(&self, session_id: &str) -> bool {
        self.sessions.write().await.remove(session_id).is_some()
    }

    pub async fn get(&self, session_id: &str) -> Option<Workspace> {
        self.sessions.read().await.get(session_id).cloned()
    }

    pub async fn len(&self) -> usize {
        self.sessions.read().await.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.len().await == 0
    }
}

#[derive(Clone)]
pub struct KongchiMcp {
    workspaces: McpWorkspaces,
    default_workspace: Option<Workspace>,
}

impl KongchiMcp {
    /// A server bound to one workspace (stdio/test mode).
    pub fn new(workspace: Workspace) -> Self {
        Self {
            workspaces: McpWorkspaces::new(),
            default_workspace: Some(workspace),
        }
    }

    /// A server that resolves the workspace from the request's OpenCode session.
    pub fn shared(workspaces: McpWorkspaces) -> Self {
        Self {
            workspaces,
            default_workspace: None,
        }
    }

    /// A shared server with a fallback workspace for requests without session
    /// metadata (local tools and tests).
    pub fn shared_with_default(workspaces: McpWorkspaces, workspace: Workspace) -> Self {
        Self {
            workspaces,
            default_workspace: Some(workspace),
        }
    }

    pub fn workspaces(&self) -> McpWorkspaces {
        self.workspaces.clone()
    }

    async fn workspace(&self, ctx: &RequestContext<RoleServer>) -> Result<Workspace, McpError> {
        let session_id = ctx
            .meta
            .get(SESSION_META_KEY)
            .and_then(|value| value.as_str());
        if let Some(session_id) = session_id {
            if let Some(workspace) = self.workspaces.get(session_id).await {
                return Ok(workspace);
            }
            return Err(McpError::invalid_params(
                format!("unknown OpenCode session {session_id}"),
                None,
            ));
        }
        if let Some(workspace) = &self.default_workspace {
            return Ok(workspace.clone());
        }
        Err(McpError::invalid_params(
            "missing OpenCode session metadata",
            None,
        ))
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
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let workspace = self.workspace(&ctx).await?;
        let result = workspace
            .read(&args.path, args.offset, args.limit)
            .map_err(tool_failure)?;
        ok_json(&result)
    }

    #[tool(description = "List a directory inside the task workspace")]
    async fn file_list(
        &self,
        Parameters(args): Parameters<ListArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let workspace = self.workspace(&ctx).await?;
        let result = workspace.list(&args.path).map_err(tool_failure)?;
        ok_json(&result)
    }

    #[tool(description = "Create or replace a UTF-8 file inside the task workspace")]
    async fn file_write(
        &self,
        Parameters(args): Parameters<WriteArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let workspace = self.workspace(&ctx).await?;
        let result = workspace
            .write(&args.path, &args.content)
            .map_err(tool_failure)?;
        ok_json(&result)
    }

    #[tool(description = "Delete a file inside the task workspace")]
    async fn file_delete(
        &self,
        Parameters(args): Parameters<DeleteArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let workspace = self.workspace(&ctx).await?;
        workspace.delete(&args.path).map_err(tool_failure)?;
        ok_json(&json!({ "deleted": args.path }))
    }

    #[tool(description = "Move or rename a path inside the task workspace")]
    async fn file_move(
        &self,
        Parameters(args): Parameters<MoveArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let workspace = self.workspace(&ctx).await?;
        workspace
            .move_path(&args.from, &args.to)
            .map_err(tool_failure)?;
        ok_json(&json!({ "from": args.from, "to": args.to }))
    }

    #[tool(description = "Set Unix permission bits on a file inside the task workspace")]
    async fn file_chmod(
        &self,
        Parameters(args): Parameters<ChmodArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let workspace = self.workspace(&ctx).await?;
        workspace
            .chmod(&args.path, args.mode)
            .map_err(tool_failure)?;
        ok_json(&json!({ "path": args.path, "mode": args.mode }))
    }

    #[tool(description = "Find paths matching a glob inside the task workspace")]
    async fn glob(
        &self,
        Parameters(args): Parameters<GlobArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let workspace = self.workspace(&ctx).await?;
        let result = workspace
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
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let workspace = self.workspace(&ctx).await?;
        let result = workspace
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
    use super::*;
    use uuid::Uuid;

    #[tokio::test]
    async fn registry_inserts_and_removes() {
        let dir = std::env::temp_dir().join(format!("kongchi-mcp-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let workspace = Workspace::open(&dir).unwrap();
        let registry = McpWorkspaces::new();
        assert!(registry.is_empty().await);
        registry.insert("ses_test", workspace).await;
        assert_eq!(registry.len().await, 1);
        assert!(registry.get("ses_test").await.is_some());
        assert!(registry.remove("ses_test").await);
        assert!(registry.is_empty().await);
        let _ = std::fs::remove_dir_all(dir);
    }
}
