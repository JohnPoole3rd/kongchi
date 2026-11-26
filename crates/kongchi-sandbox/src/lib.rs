//! Host capability probing and the task sandbox launcher.

#[cfg(target_os = "linux")]
pub mod landlock;
pub mod run;
#[cfg(target_os = "linux")]
pub mod seccomp;

pub use run::run as run_command;

use std::fs;
use std::path::Path;

use serde::Serialize;

/// Minimum Landlock ABI required for filesystem rules plus signal and
/// abstract-Unix-socket scoping.
pub const MIN_LANDLOCK_ABI: i32 = 6;

#[derive(Debug, Clone, Serialize)]
pub struct Probe {
    pub target_os: &'static str,
    pub kernel: String,
    pub landlock_lsm: bool,
    pub landlock_abi: Option<i32>,
    pub user_namespaces: bool,
    pub user_namespaces_detail: String,
    pub cgroup_v2: bool,
    pub cgroup_detail: String,
    /// Whether per-jail memory/pids/cpu limits can actually be applied.
    pub cgroup_limits: bool,
    pub cgroup_limits_detail: String,
    /// The current launcher builds its system view from `/nix/store`.
    pub nix_store: bool,
    pub issues: Vec<String>,
    pub required_ok: bool,
}

/// Resource limits applied to one sandbox cgroup. Every field is optional in
/// practice: `0` disables that limit, and the launcher degrades to rlimits when
/// cgroup delegation is unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CgroupLimits {
    pub enabled: bool,
    /// Move the processes in the current cgroup into a `manager` child before
    /// enabling controllers. Only safe when Kongchi owns that cgroup (for
    /// example a dedicated systemd service).
    pub manager: bool,
    /// `0` leaves memory unlimited.
    pub memory_max_bytes: u64,
    /// `0` leaves the process count unlimited.
    pub pids_max: u64,
    /// CPU quota in microseconds. `0` (with `cpu_period_us`) disables CPU.
    pub cpu_quota_us: u64,
    /// CPU period in microseconds. `0` disables CPU.
    pub cpu_period_us: u64,
}

impl Default for CgroupLimits {
    fn default() -> Self {
        Self {
            enabled: true,
            manager: false,
            memory_max_bytes: 2 * 1024 * 1024 * 1024,
            pids_max: 256,
            cpu_quota_us: 200_000,
            cpu_period_us: 100_000,
        }
    }
}

impl CgroupLimits {
    /// Limits disabled; the launcher uses rlimits only.
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }

    /// Render the limits as `kongchi-sandbox run` arguments.
    pub fn args(&self) -> Vec<String> {
        if !self.enabled {
            return vec!["--no-cgroup".to_owned()];
        }
        let mut args = Vec::new();
        if self.manager {
            args.push("--cgroup-manager".to_owned());
        }
        if self.memory_max_bytes > 0 {
            args.push("--memory-max".to_owned());
            args.push(self.memory_max_bytes.to_string());
        }
        if self.pids_max > 0 {
            args.push("--pids-max".to_owned());
            args.push(self.pids_max.to_string());
        }
        if self.cpu_quota_us > 0 && self.cpu_period_us > 0 {
            args.push("--cpu-max".to_owned());
            args.push(format!("{} {}", self.cpu_quota_us, self.cpu_period_us));
        }
        args
    }
}

impl Probe {
    pub fn is_production_ready(&self) -> bool {
        self.required_ok && self.issues.is_empty()
    }
}

/// Probe the running host without mutating it, using the default limits for
/// the cgroup capability check.
pub fn probe() -> Probe {
    probe_with_cgroup_limits(&CgroupLimits::default())
}

/// Probe with the limits the daemon would actually use, so
/// `cgroup_manager = true` and disabled limits are reported accurately.
pub fn probe_with_cgroup_limits(limits: &CgroupLimits) -> Probe {
    let kernel =
        read_trim("/proc/sys/kernel/osrelease").unwrap_or_else(|| std::env::consts::OS.to_string());
    let landlock_lsm = read_trim("/sys/kernel/security/lsm")
        .map(|lsm| lsm.split(',').any(|entry| entry.trim() == "landlock"))
        .unwrap_or(false);
    let landlock_abi = landlock_abi();
    let (user_namespaces, user_namespaces_detail) = user_namespaces();
    let (cgroup_v2, cgroup_detail) = cgroup_v2();
    let (cgroup_limits, cgroup_limits_detail) = cgroup_limit_probe(limits);
    let nix_store = Path::new("/nix/store").is_dir();

    let mut issues = Vec::new();
    if !landlock_lsm {
        issues.push("Landlock is not enabled in the kernel LSM list".to_string());
    }
    match landlock_abi {
        Some(abi) if abi < MIN_LANDLOCK_ABI => issues.push(format!(
            "Landlock ABI {abi} is below the required ABI {MIN_LANDLOCK_ABI}"
        )),
        None => issues.push("Landlock ABI could not be queried".to_string()),
        _ => {}
    }
    if !user_namespaces {
        issues.push("unprivileged user namespaces are unavailable".to_string());
    }
    if !cgroup_v2 {
        issues.push("cgroup v2 is unavailable; resource limits degrade to rlimits".to_string());
    }
    if !nix_store {
        issues.push(
            "the launcher currently requires a NixOS-style /nix/store system view".to_string(),
        );
    }

    let required_ok = landlock_lsm
        && landlock_abi.is_some_and(|abi| abi >= MIN_LANDLOCK_ABI)
        && user_namespaces
        && nix_store;

    Probe {
        target_os: std::env::consts::OS,
        kernel,
        landlock_lsm,
        landlock_abi,
        user_namespaces,
        user_namespaces_detail,
        cgroup_v2,
        cgroup_detail,
        cgroup_limits,
        cgroup_limits_detail,
        nix_store,
        issues,
        required_ok,
    }
}

fn read_trim(path: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

#[cfg(target_os = "linux")]
fn landlock_abi() -> Option<i32> {
    landlock::abi()
}

#[cfg(not(target_os = "linux"))]
fn landlock_abi() -> Option<i32> {
    None
}

#[cfg(target_os = "linux")]
fn user_namespaces() -> (bool, String) {
    if let Some(value) = read_trim("/proc/sys/kernel/unprivileged_userns_clone") {
        return (value == "1", format!("unprivileged_userns_clone={value}"));
    }
    if let Some(value) = read_trim("/proc/sys/user/max_user_namespaces") {
        let enabled = value.parse::<u64>().map(|n| n > 0).unwrap_or(false);
        return (enabled, format!("max_user_namespaces={value}"));
    }
    (false, "no user-namespace sysctl found".to_string())
}

#[cfg(not(target_os = "linux"))]
fn user_namespaces() -> (bool, String) {
    (false, "not Linux".to_string())
}

fn cgroup_v2() -> (bool, String) {
    match read_trim("/sys/fs/cgroup/cgroup.controllers") {
        Some(controllers) => (true, format!("controllers: {controllers}")),
        None => (false, "no cgroup v2 controllers file".to_string()),
    }
}

#[cfg(target_os = "linux")]
fn cgroup_limit_probe(limits: &CgroupLimits) -> (bool, String) {
    run::probe_cgroup_limits(limits)
}

#[cfg(not(target_os = "linux"))]
fn cgroup_limit_probe(_limits: &CgroupLimits) -> (bool, String) {
    (false, "not Linux".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_limit_args_round_trip() {
        let limits = CgroupLimits {
            enabled: true,
            manager: false,
            memory_max_bytes: 1024,
            pids_max: 7,
            cpu_quota_us: 5,
            cpu_period_us: 6,
        };
        assert_eq!(
            limits.args(),
            vec![
                "--memory-max",
                "1024",
                "--pids-max",
                "7",
                "--cpu-max",
                "5 6"
            ]
        );
        let managed = CgroupLimits {
            manager: true,
            ..limits
        };
        assert!(managed.args().contains(&"--cgroup-manager".to_string()));
        assert_eq!(CgroupLimits::disabled().args(), vec!["--no-cgroup"]);
    }

    #[test]
    fn probe_does_not_panic() {
        let probe = probe();
        assert!(!probe.kernel.is_empty());
        assert_eq!(probe.target_os, std::env::consts::OS);
    }

    #[test]
    fn linux_expects_landlock_on_this_host() {
        #[cfg(target_os = "linux")]
        {
            let probe = probe();
            if probe.landlock_lsm {
                assert!(probe.landlock_abi.is_none() || probe.landlock_abi.unwrap() >= 1);
            }
        }
    }
}
