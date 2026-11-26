pub mod broker;
pub mod changeset;
pub mod config;
pub mod daemon;
pub mod doctor;
pub mod host;
pub mod info;
pub mod init;
pub mod land;
pub mod mcp;
pub mod packet;
pub mod probe;
pub mod run;
pub mod status;
pub mod task;

use kongchi_core::KongchiConfig;
use kongchi_sandbox::CgroupLimits;

/// Translate the sandbox configuration into launcher limits. Shared by the
/// daemon, MCP shell tool, and doctor so they cannot drift.
pub(crate) fn sandbox_limits(config: &KongchiConfig) -> CgroupLimits {
    let sandbox = &config.sandbox;
    CgroupLimits {
        enabled: sandbox.cgroup_enabled,
        manager: sandbox.cgroup_manager,
        memory_max_bytes: sandbox.cgroup_memory_max_bytes,
        pids_max: sandbox.cgroup_pids_max,
        cpu_quota_us: sandbox.cgroup_cpu_quota_us,
        cpu_period_us: sandbox.cgroup_cpu_period_us,
    }
}
