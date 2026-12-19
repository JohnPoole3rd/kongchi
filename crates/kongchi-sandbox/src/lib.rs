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

/// Process-count ceiling (`RLIMIT_NPROC`) for one sandbox command, with an
/// environment override. SEC-001 (2026-12-19 audit) observed `EAGAIN` under
/// a bounded 300-fork burst at the previous fixed 256: `cargo test` and
/// parallel cargo builds routinely spawn more processes than that. The
/// default is generous but still bounded; the launcher clamps any override
/// to [`SANDBOX_NPROC_MIN`]..=[`SANDBOX_NPROC_MAX`].
pub const SANDBOX_NPROC_DEFAULT: u64 = 1024;
/// Lower clamp for the [`SANDBOX_NPROC_ENV`] override.
pub const SANDBOX_NPROC_MIN: u64 = 32;
/// Upper clamp for the [`SANDBOX_NPROC_ENV`] override.
pub const SANDBOX_NPROC_MAX: u64 = 65_536;
/// Environment variable the daemon (or an operator) sets on the launcher to
/// override [`SANDBOX_NPROC_DEFAULT`].
pub const SANDBOX_NPROC_ENV: &'static str = "KONGCHI_SANDBOX_NPROC";

/// Resolve the `RLIMIT_NPROC` value from a raw environment string. `None`,
/// empty, or unparseable input falls back to [`SANDBOX_NPROC_DEFAULT`]; a
/// parsed value is clamped to [`SANDBOX_NPROC_MIN`]..=[`SANDBOX_NPROC_MAX`].
pub fn parse_sandbox_nproc(raw: Option<&str>) -> u64 {
    let value = raw
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(SANDBOX_NPROC_DEFAULT);
    value.clamp(SANDBOX_NPROC_MIN, SANDBOX_NPROC_MAX)
}

/// Read the `RLIMIT_NPROC` override from the launcher environment (the
/// launcher passes its own environment through `unshare` into `__enter`).
pub fn sandbox_nproc_from_env() -> u64 {
    parse_sandbox_nproc(std::env::var(SANDBOX_NPROC_ENV).ok().as_deref())
}

impl Default for CgroupLimits {
    fn default() -> Self {
        Self {
            enabled: true,
            manager: false,
            memory_max_bytes: 2 * 1024 * 1024 * 1024,
            // SEC-001: keep the cgroup pids ceiling at the same generous
            // bound as the rlimit fallback, so moving a sandbox into its
            // cgroup cannot re-introduce the process-count EAGAIN failure.
            pids_max: SANDBOX_NPROC_DEFAULT,
            cpu_quota_us: 200_000,
            cpu_period_us: 100_000,
        }
    }
}

/// Sizes for the writable tmpfs mounts inside the sandbox. These bound how much
/// RAM-backed scratch space one command can consume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SandboxSizes {
    pub rootfs_mb: u64,
    pub tmp_mb: u64,
    pub home_mb: u64,
    pub dev_mb: u64,
    pub shm_mb: u64,
}

impl Default for SandboxSizes {
    fn default() -> Self {
        Self {
            rootfs_mb: 2048,
            tmp_mb: 256,
            home_mb: 256,
            dev_mb: 64,
            shm_mb: 64,
        }
    }
}

/// Optional environment additions for one sandbox command. The launcher reads
/// the file on the host before entering the namespace and applies only that
/// allowlisted environment to the task process.
#[derive(Debug, Clone, Default)]
pub struct SandboxExtras {
    pub env_file: Option<std::path::PathBuf>,
}

/// Optional file the launcher writes a `timed_out` marker into when a command
/// exceeds its timeout. Callers (daemon/MCP shell tool) set this to a
/// per-command path and read it back, so a timeout is no longer inferred
/// solely from exit code 124 — which a task command can also produce
/// legitimately (`exit 124`, `timeout 124 ...`). The 124 exit code itself is
/// kept for backward compatibility.
pub const TIMEOUT_REPORT_ENV: &'static str = "KONGCHI_SANDBOX_TIMEOUT_FILE";

impl SandboxExtras {
    pub const ENV_FILE: &'static str = "KONGCHI_SANDBOX_ENV_FILE";

    pub fn env_pairs(&self) -> Vec<(&'static str, String)> {
        self.env_file
            .as_ref()
            .map(|path| vec![(Self::ENV_FILE, path.to_string_lossy().into_owned())])
            .unwrap_or_default()
    }
}

impl SandboxSizes {
    pub const ENV_ROOTFS: &'static str = "KONGCHI_SANDBOX_ROOTFS_MB";
    pub const ENV_TMP: &'static str = "KONGCHI_SANDBOX_TMP_MB";
    pub const ENV_HOME: &'static str = "KONGCHI_SANDBOX_HOME_MB";
    pub const ENV_DEV: &'static str = "KONGCHI_SANDBOX_DEV_MB";
    pub const ENV_SHM: &'static str = "KONGCHI_SANDBOX_SHM_MB";

    /// Read sizes from the launcher environment, clamping to sane bounds. The
    /// launcher is invoked with these variables by the daemon and MCP server.
    pub fn from_env() -> Self {
        fn read(name: &str, default: u64, minimum: u64) -> u64 {
            std::env::var(name)
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                .map(|value| value.clamp(minimum, 65_536))
                .unwrap_or(default)
        }
        let defaults = Self::default();
        Self {
            rootfs_mb: read(Self::ENV_ROOTFS, defaults.rootfs_mb, 64),
            tmp_mb: read(Self::ENV_TMP, defaults.tmp_mb, 8),
            home_mb: read(Self::ENV_HOME, defaults.home_mb, 8),
            dev_mb: read(Self::ENV_DEV, defaults.dev_mb, 8),
            shm_mb: read(Self::ENV_SHM, defaults.shm_mb, 8),
        }
    }

    /// Environment pairs for `Command::envs` at every launcher call site.
    pub fn env_pairs(&self) -> Vec<(&'static str, String)> {
        vec![
            (Self::ENV_ROOTFS, self.rootfs_mb.to_string()),
            (Self::ENV_TMP, self.tmp_mb.to_string()),
            (Self::ENV_HOME, self.home_mb.to_string()),
            (Self::ENV_DEV, self.dev_mb.to_string()),
            (Self::ENV_SHM, self.shm_mb.to_string()),
        ]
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
    fn sandbox_size_env_pairs_are_complete() {
        let sizes = SandboxSizes {
            rootfs_mb: 100,
            tmp_mb: 9,
            home_mb: 10,
            dev_mb: 11,
            shm_mb: 12,
        };
        let pairs = sizes.env_pairs();
        assert_eq!(pairs.len(), 5);
        assert!(pairs.contains(&(SandboxSizes::ENV_TMP, "9".to_string())));
        assert!(pairs.contains(&(SandboxSizes::ENV_DEV, "11".to_string())));
    }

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
    fn nproc_limit_defaults_and_clamps() {
        // SEC-001: the audited 256-process ceiling failed under a bounded
        // 300-fork burst, so the default must leave build parallelism
        // headroom; invalid input degrades to the default, not to a panic.
        assert_eq!(parse_sandbox_nproc(None), SANDBOX_NPROC_DEFAULT);
        assert_eq!(parse_sandbox_nproc(Some("")), SANDBOX_NPROC_DEFAULT);
        assert_eq!(parse_sandbox_nproc(Some("bogus")), SANDBOX_NPROC_DEFAULT);
        assert!(SANDBOX_NPROC_DEFAULT >= 1024);
        assert_eq!(parse_sandbox_nproc(Some("512")), 512);
        assert_eq!(parse_sandbox_nproc(Some(" 2048 ")), 2048);
        assert_eq!(parse_sandbox_nproc(Some("1")), SANDBOX_NPROC_MIN);
        assert_eq!(parse_sandbox_nproc(Some("999999999")), SANDBOX_NPROC_MAX);
        assert!(SANDBOX_NPROC_MIN < SANDBOX_NPROC_DEFAULT);
        assert!(SANDBOX_NPROC_MAX > SANDBOX_NPROC_DEFAULT);
    }

    #[test]
    fn default_cgroup_pids_ceiling_matches_the_rlimit_default() {
        // The cgroup pids controller and the rlimit fallback must agree, or
        // a cgroup move silently re-introduces the process-count failure.
        assert!(CgroupLimits::default().pids_max >= SANDBOX_NPROC_DEFAULT);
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
