//! MCP tool contract for Kongchi.
//!
//! The HTTP server lands in a later milestone. This crate will own the tool
//! names, schemas, and authorization metadata so the daemon and tests share one
//! contract.

/// Stable MCP server name used by OpenCode (`<server>_<tool>`).
pub const SERVER_NAME: &str = "kongchi";

/// Logical tools exposed to agents. OpenCode prefixes these with `kongchi_`.
pub const TOOL_NAMES: &[&str] = &[
    "file_read",
    "file_list",
    "file_delete",
    "file_move",
    "file_chmod",
    "glob",
    "grep",
    "apply_patch",
    "write_file",
    "repo_map",
    "shell_run",
    "shell_start",
    "shell_status",
    "shell_output",
    "shell_cancel",
    "vcs_diff",
    "vcs_show",
    "vcs_log",
    "task_list",
    "task_get",
    "task_claim",
    "task_update",
    "task_block",
    "task_submit",
    "task_ask",
    "review_packet",
    "review_submit",
    "verify_run",
    "verify_status",
    "verdict_put",
    "integration_preview",
    "integration_merge",
    "integration_test",
    "artifact_put",
    "artifact_get",
    "artifact_list",
    "msg_send",
    "msg_reply",
    "msg_inbox",
    "msg_ack",
    "msg_wait",
    "agent_list",
    "agent_ask",
    "human_request",
    "budget_get",
    "plan_put",
    "task_create",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_names_are_unique() {
        let mut names = TOOL_NAMES.to_vec();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), TOOL_NAMES.len());
    }
}
