//! Kongchi MCP server.
//!
//! The stdio transport binds one task workspace. The HTTP transport shares a
//! registry so the daemon can map an OpenCode session id (sent in MCP `_meta`)
//! to that session's task workspace.

pub mod messaging;

use std::collections::HashMap;
use std::sync::Arc;

use kongchi_sandbox::{CgroupLimits, SandboxSizes};
use kongchi_store::Store;
use kongchi_tools::Workspace;
use messaging::Messaging;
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
    sandbox_binary: std::path::PathBuf,
    shell_timeout_secs: u64,
    cgroup_limits: CgroupLimits,
    sandbox_sizes: SandboxSizes,
    messaging: Option<Arc<Messaging>>,
}

impl KongchiMcp {
    /// A server bound to one workspace (stdio/test mode).
    pub fn new(workspace: Workspace) -> Self {
        Self {
            workspaces: McpWorkspaces::new(),
            default_workspace: Some(workspace),
            sandbox_binary: default_sandbox_binary(),
            shell_timeout_secs: 300,
            cgroup_limits: CgroupLimits::default(),
            sandbox_sizes: SandboxSizes::default(),
            messaging: None,
        }
    }

    /// A server that resolves the workspace from the request's OpenCode session.
    pub fn shared(workspaces: McpWorkspaces) -> Self {
        Self {
            workspaces,
            default_workspace: None,
            sandbox_binary: default_sandbox_binary(),
            shell_timeout_secs: 300,
            cgroup_limits: CgroupLimits::default(),
            sandbox_sizes: SandboxSizes::default(),
            messaging: None,
        }
    }

    /// A shared server with a fallback workspace for requests without session
    /// metadata (local tools and tests).
    pub fn shared_with_default(workspaces: McpWorkspaces, workspace: Workspace) -> Self {
        Self {
            workspaces,
            default_workspace: Some(workspace),
            sandbox_binary: default_sandbox_binary(),
            shell_timeout_secs: 300,
            cgroup_limits: CgroupLimits::default(),
            sandbox_sizes: SandboxSizes::default(),
            messaging: None,
        }
    }

    /// Override the sandbox launcher and default shell timeout.
    pub fn with_sandbox(
        mut self,
        binary: impl Into<std::path::PathBuf>,
        timeout_secs: u64,
    ) -> Self {
        self.sandbox_binary = binary.into();
        self.shell_timeout_secs = timeout_secs.max(1);
        self
    }

    /// Override the default shell timeout while keeping launcher discovery.
    pub fn with_shell_timeout(mut self, timeout_secs: u64) -> Self {
        self.shell_timeout_secs = timeout_secs.max(1);
        self
    }

    /// Apply the daemon's cgroup limits to sandboxed commands.
    pub fn with_cgroup_limits(mut self, limits: CgroupLimits) -> Self {
        self.cgroup_limits = limits;
        self
    }

    /// Apply the daemon's tmpfs size limits to sandboxed commands.
    pub fn with_sandbox_sizes(mut self, sizes: SandboxSizes) -> Self {
        self.sandbox_sizes = sizes;
        self
    }

    /// Enable durable inter-agent messaging backed by the state store.
    pub fn with_messaging(mut self, store: Arc<Store>) -> Self {
        self.messaging = Some(Arc::new(Messaging::new(store)));
        self
    }

    fn session_id(&self, ctx: &RequestContext<RoleServer>) -> Result<String, McpError> {
        ctx.meta
            .get(SESSION_META_KEY)
            .and_then(|value| value.as_str())
            .map(str::to_owned)
            .ok_or_else(|| {
                McpError::invalid_params("this tool requires a registered OpenCode session", None)
            })
    }

    fn messaging_for(
        &self,
        ctx: &RequestContext<RoleServer>,
    ) -> Result<(Arc<Messaging>, String), McpError> {
        let messaging = self.messaging.clone().ok_or_else(|| {
            McpError::invalid_params("inter-agent messaging is not enabled", None)
        })?;
        let session_id = self.session_id(ctx)?;
        Ok((messaging, session_id))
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

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ShellArgs {
    /// Shell command to run with `/bin/sh -lc` inside the sandbox.
    pub command: String,
    /// Timeout in seconds (defaults to the configured limit, max 900).
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct EmptyArgs {}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct MessageSendArgs {
    /// Target task id in the same run.
    pub to_task: String,
    /// Message body.
    pub message: String,
    /// Optional kind: note, question, answer, handoff.
    pub kind: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct MessageInboxArgs {
    /// Only return messages that have not been acknowledged.
    #[serde(default)]
    pub unread_only: bool,
    /// Maximum messages to return (1-100).
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct MessageAckArgs {
    /// Message id returned by message_send or message_inbox.
    pub id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RequestRedteamArgs {
    /// What the red-team agent should focus on.
    pub focus: String,
    /// Why the request is being made.
    pub reason: Option<String>,
}

const MAX_SHELL_OUTPUT_BYTES: usize = 100_000;

fn default_sandbox_binary() -> std::path::PathBuf {
    if let Ok(path) = std::env::var("KONGCHI_SANDBOX_BIN") {
        if !path.is_empty() {
            return std::path::PathBuf::from(path);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("kongchi-sandbox");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    std::path::PathBuf::from("kongchi-sandbox")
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

    #[tool(
        description = "Run a shell command inside the task's Linux sandbox. The workspace is writable at /work; the network is loopback-only; writes outside /work, /tmp, and the isolated home are denied. Returns exit code, stdout, stderr, and sandbox attestation."
    )]
    async fn shell_run(
        &self,
        Parameters(args): Parameters<ShellArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let workspace = self.workspace(&ctx).await?;
        let timeout_secs = args
            .timeout_secs
            .unwrap_or(self.shell_timeout_secs)
            .clamp(1, 900);

        let mut command = tokio::process::Command::new(&self.sandbox_binary);
        command
            .arg("run")
            .arg("--root")
            .arg(workspace.root())
            .arg("--timeout")
            .arg(timeout_secs.to_string())
            .args(self.cgroup_limits.args())
            .envs(self.sandbox_sizes.env_pairs())
            .arg("--")
            .arg("/bin/sh")
            .arg("-lc")
            .arg(&args.command)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);

        let child = command.spawn().map_err(|error| {
            McpError::internal_error(
                format!(
                    "sandbox launcher {} could not be started: {error}",
                    self.sandbox_binary.display()
                ),
                None,
            )
        })?;

        let output = tokio::time::timeout(
            std::time::Duration::from_secs(timeout_secs + 15),
            child.wait_with_output(),
        )
        .await;

        let output = match output {
            Ok(Ok(output)) => output,
            Ok(Err(error)) => {
                return Err(McpError::internal_error(
                    format!("waiting for sandbox command: {error}"),
                    None,
                ));
            }
            Err(_) => {
                return Err(McpError::internal_error(
                    "sandbox command exceeded its timeout",
                    None,
                ));
            }
        };

        let (stdout, stdout_truncated) = truncate_bytes(&output.stdout, MAX_SHELL_OUTPUT_BYTES);
        let (stderr, stderr_truncated) = truncate_bytes(&output.stderr, MAX_SHELL_OUTPUT_BYTES);
        let exit_code = output.status.code().unwrap_or(1);
        ok_json(&json!({
            "exit_code": exit_code,
            "timed_out": exit_code == 124,
            "stdout": stdout,
            "stderr": stderr,
            "stdout_truncated": stdout_truncated,
            "stderr_truncated": stderr_truncated,
            "sandbox": {
                "backend": "linux-namespaces+landlock+seccomp",
                "network": "loopback-only",
                "writable": ["/work", "/tmp", "/home/agent", "/dev"],
                "timeout_secs": timeout_secs,
            }
        }))
    }

    #[tool(description = "Report the calling agent's Kongchi task, run, and role")]
    async fn agent_whoami(
        &self,
        Parameters(_): Parameters<EmptyArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let (messaging, session_id) = self.messaging_for(&ctx)?;
        let identity = messaging.whoami(&session_id).map_err(message_failure)?;
        ok_json(&identity)
    }

    #[tool(
        description = "Send a durable message to another task's agent in the same run. The recipient reads it with message_inbox and confirms with message_ack."
    )]
    async fn message_send(
        &self,
        Parameters(args): Parameters<MessageSendArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let (messaging, session_id) = self.messaging_for(&ctx)?;
        let message = messaging
            .send(
                &session_id,
                &args.to_task,
                &args.message,
                args.kind.as_deref(),
            )
            .map_err(message_failure)?;
        ok_json(&message)
    }

    #[tool(
        description = "List messages sent to the calling agent's task. Unread messages are also included in the next dispatch prompt."
    )]
    async fn message_inbox(
        &self,
        Parameters(args): Parameters<MessageInboxArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let (messaging, session_id) = self.messaging_for(&ctx)?;
        let messages = messaging
            .inbox(&session_id, args.unread_only, args.limit.unwrap_or(20))
            .map_err(message_failure)?;
        ok_json(&json!({
            "count": messages.len(),
            "messages": messages,
        }))
    }

    #[tool(description = "Acknowledge a message sent to the calling agent's task")]
    async fn message_ack(
        &self,
        Parameters(args): Parameters<MessageAckArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let (messaging, session_id) = self.messaging_for(&ctx)?;
        messaging
            .ack(&session_id, &args.id)
            .map_err(message_failure)?;
        ok_json(&json!({ "acknowledged": args.id }))
    }

    #[tool(
        description = "Ask the orchestrator to run a red-team task in this run. The red-team agent attacks the sandbox, writes /work/REDTEAM.md, and replies to your task with a summary."
    )]
    async fn request_redteam(
        &self,
        Parameters(args): Parameters<RequestRedteamArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let (messaging, session_id) = self.messaging_for(&ctx)?;
        let request = messaging
            .request_redteam(&session_id, &args.focus, args.reason.as_deref())
            .map_err(message_failure)?;
        ok_json(&request)
    }
}

#[tool_handler(
    name = "kongchi",
    version = "0.1.0",
    instructions = "Kongchi's task-scoped file tools. All paths are relative to the task workspace root."
)]
impl ServerHandler for KongchiMcp {}

fn truncate_bytes(value: &[u8], max: usize) -> (String, bool) {
    let truncated = value.len() > max;
    let end = value.len().min(max);
    let text = String::from_utf8_lossy(&value[..end]).into_owned();
    (text, truncated)
}

fn ok_json<T: serde::Serialize>(value: &T) -> Result<CallToolResult, McpError> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|error| McpError::internal_error(error.to_string(), None))?;
    Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
}

fn tool_failure(error: kongchi_tools::ToolError) -> McpError {
    McpError::invalid_params(error.to_string(), None)
}

fn message_failure(error: String) -> McpError {
    McpError::invalid_params(error, None)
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
