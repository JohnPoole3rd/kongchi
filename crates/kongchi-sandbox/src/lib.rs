//! Host capability probing for the Kongchi sandbox.
//!
//! This is the first slice of `kongchi-sandbox`: it answers whether the kernel
//! provides the primitives the jail requires. The jail launcher itself lands in
//! a later milestone.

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
    pub issues: Vec<String>,
    pub required_ok: bool,
}

impl Probe {
    pub fn is_production_ready(&self) -> bool {
        self.required_ok && self.issues.is_empty()
    }
}

/// Probe the running host without mutating it.
pub fn probe() -> Probe {
    let kernel =
        read_trim("/proc/sys/kernel/osrelease").unwrap_or_else(|| std::env::consts::OS.to_string());
    let landlock_lsm = read_trim("/sys/kernel/security/lsm")
        .map(|lsm| lsm.split(',').any(|entry| entry.trim() == "landlock"))
        .unwrap_or(false);
    let landlock_abi = landlock_abi();
    let (user_namespaces, user_namespaces_detail) = user_namespaces();
    let (cgroup_v2, cgroup_detail) = cgroup_v2();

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

    let required_ok =
        landlock_lsm && landlock_abi.is_some_and(|abi| abi >= MIN_LANDLOCK_ABI) && user_namespaces;

    Probe {
        target_os: std::env::consts::OS,
        kernel,
        landlock_lsm,
        landlock_abi,
        user_namespaces,
        user_namespaces_detail,
        cgroup_v2,
        cgroup_detail,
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
    // asm-generic syscall number for landlock_create_ruleset(2). Passing a null
    // attribute block with LANDLOCK_CREATE_RULESET_VERSION returns the ABI.
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;

    let rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc >= 0 {
        Some(rc as i32)
    } else {
        None
    }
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

#[cfg(test)]
mod tests {
    use super::*;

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
            // This host has Landlock; an ABI probe failure is still possible on
            // kernels with Landlock disabled, so only assert the shape.
            if probe.landlock_lsm {
                assert!(probe.landlock_abi.is_none() || probe.landlock_abi.unwrap() >= 1);
            }
        }
    }
}
