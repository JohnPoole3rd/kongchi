//! Linux namespace/mount sandbox for one task command.
//!
//! The launcher uses `unshare -Ur` to create a rootless user/mount/PID/net
//! namespace, then this binary's internal `__enter` mode builds a disposable
//! root filesystem and execs the real command.
//!
//! Confinement layers: namespaces, a disposable read-only system view, rlimits,
//! `no_new_privs`, Landlock filesystem/scoping rules, and a seccomp deny list.
//! The launcher fails closed if Landlock or seccomp cannot be installed.
//!
//! The system view is built from `/nix/store`, so the current launcher requires
//! a NixOS-style host.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::io;
use std::path::Path;

#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;

pub fn run(
    root: &Path,
    command: &[String],
    timeout_secs: u64,
    limits: &crate::CgroupLimits,
    cache: Option<&Path>,
) -> io::Result<i32> {
    if command.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sandbox needs a command",
        ));
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (root, timeout_secs, limits, cache);
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the Kongchi sandbox requires Linux",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        linux::run(root, command, timeout_secs, limits, cache)
    }
}

/// Report whether memory/pids/cpu limits can actually be applied on this host.
/// This creates and removes one throwaway child cgroup, so run it from doctor
/// or an explicit probe, not on every sandbox command.
pub fn probe_cgroup_limits(limits: &crate::CgroupLimits) -> (bool, String) {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = limits;
        (false, "not Linux".to_string())
    }
    #[cfg(target_os = "linux")]
    {
        linux::probe_cgroup_limits(limits)
    }
}

/// Internal mode: already inside `unshare -Ur -m -p -n -i -u`.
pub fn enter(
    rootfs: &Path,
    worktree: &Path,
    command: &[String],
    cache: Option<&Path>,
) -> io::Result<i32> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (rootfs, worktree, command, cache);
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the Kongchi sandbox requires Linux",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        linux::enter(rootfs, worktree, command, cache)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::hash::{BuildHasher, Hasher};

    const MOUNT_ATTR_RDONLY: u64 = 0x1;
    const MOUNT_ATTR_NOSUID: u64 = 0x2;
    const MOUNT_ATTR_NODEV: u64 = 0x4;

    /// Landlock path rules for the task after `pivot_root`: paths the task may
    /// write, and paths it may only read and execute. The shared build cache
    /// mount (`/cache`) is writable so dependency and target directories
    /// survive the disposable rootfs and are reused by later builds.
    pub(super) const LANDLOCK_WRITABLE_PATHS: [&str; 7] = [
        "/work",
        "/tmp",
        "/home/agent",
        "/dev",
        "/dev/pts",
        "/dev/shm",
        "/cache",
    ];
    pub(super) const LANDLOCK_READONLY_PATHS: [&str; 2] = ["/", "/proc"];

    pub fn run(
        root: &Path,
        command: &[String],
        timeout_secs: u64,
        limits: &crate::CgroupLimits,
        cache: Option<&Path>,
    ) -> io::Result<i32> {
        use std::os::unix::process::CommandExt;

        let worktree = std::fs::canonicalize(root)?;
        if !worktree.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sandbox root is not a directory",
            ));
        }
        if !Path::new("/nix/store").is_dir() || !Path::new("/run/current-system").exists() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the sandbox launcher currently requires a NixOS-style /nix/store system view",
            ));
        }
        // The rootfs name includes a random component: a fixed, predictable
        // name in the shared temp dir would let a local attacker pre-create
        // or symlink it before the launcher does (v1 D-08 TOCTOU).
        let suffix = std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish();
        let rootfs =
            std::env::temp_dir().join(format!("kongchi-sandbox-{}-{suffix:x}", std::process::id()));
        if rootfs.exists() {
            std::fs::remove_dir_all(&rootfs)?;
        }
        std::fs::create_dir_all(&rootfs)?;

        sanitize_worktree(&worktree);
        let mut cgroup = match prepare_cgroup(limits) {
            CgroupSetup::Applied(path) => Some(path),
            CgroupSetup::Disabled => None,
            CgroupSetup::Unavailable(reason) => {
                warn_cgroup(&reason);
                None
            }
        };
        let self_exe = std::env::current_exe()?;
        let mut enter = std::process::Command::new("unshare");
        enter
            .args(["-Ur", "-C", "-T", "-m", "-p", "-n", "-i", "-u", "-f"])
            .arg(self_exe)
            .arg("__enter")
            .arg("--root")
            .arg(&rootfs)
            .arg("--worktree")
            .arg(&worktree);
        if let Some(cache) = cache {
            enter.arg("--cache").arg(cache);
        }
        let mut child = enter
            .arg("--")
            .args(command)
            .process_group(0)
            .spawn()
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("running unshare (is util-linux installed?): {error}"),
                )
            })?;

        if let Some(path) = &cgroup {
            if let Err(error) = std::fs::write(path.join("cgroup.procs"), child.id().to_string()) {
                // Limits are optional. If the move fails, keep running with
                // rlimits rather than failing the command.
                warn_cgroup(&format!(
                    "could not move the sandbox into its cgroup: {error}"
                ));
                cleanup_cgroup(path);
                cgroup = None;
            }
        }
        let pid = child.id() as i32;
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs.max(1));
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if std::time::Instant::now() >= deadline => {
                    // cgroup.kill reaches double-forked descendants that left
                    // the process group; the group kill is the fallback.
                    if let Some(path) = &cgroup {
                        kill_cgroup(path);
                    }
                    unsafe {
                        libc::kill(-pid, libc::SIGKILL);
                    }
                    let _ = child.wait();
                    sanitize_worktree(&worktree);
                    if let Some(path) = &cgroup {
                        cleanup_cgroup(path);
                    }
                    let _ = std::fs::remove_dir_all(&rootfs);
                    // Report the timeout out-of-band so callers can tell it
                    // apart from a task command that legitimately exits 124.
                    // The 124 exit code stays for backward compatibility.
                    if let Ok(report) = std::env::var(crate::TIMEOUT_REPORT_ENV) {
                        if !report.is_empty() {
                            let _ = std::fs::write(
                                &report,
                                format!("timed_out after {}s\n", timeout_secs.max(1)),
                            );
                        }
                    }
                    return Ok(124);
                }
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
                Err(error) => {
                    if let Some(path) = &cgroup {
                        kill_cgroup(path);
                    }
                    unsafe {
                        libc::kill(-pid, libc::SIGKILL);
                    }
                    let _ = child.wait();
                    sanitize_worktree(&worktree);
                    if let Some(path) = &cgroup {
                        cleanup_cgroup(path);
                    }
                    let _ = std::fs::remove_dir_all(&rootfs);
                    return Err(error);
                }
            }
        };

        sanitize_worktree(&worktree);
        if let Some(path) = &cgroup {
            cleanup_cgroup(path);
        }
        let _ = std::fs::remove_dir_all(&rootfs);
        if let Some(code) = status.code() {
            Ok(code)
        } else {
            Ok(1)
        }
    }

    enum CgroupSetup {
        Applied(std::path::PathBuf),
        Disabled,
        Unavailable(String),
    }

    /// Create a child cgroup and apply the configured limits. Every failure is
    /// reported as `Unavailable`, never as a command failure, so the sandbox
    /// still runs (on rlimits) for an ordinary unprivileged user.
    fn prepare_cgroup(limits: &crate::CgroupLimits) -> CgroupSetup {
        let Some(base) = current_cgroup_dir() else {
            return CgroupSetup::Unavailable("no cgroup v2 entry in /proc/self/cgroup".to_string());
        };
        prepare_cgroup_at(&base, &format!("kongchi-{}", std::process::id()), limits)
    }

    fn current_cgroup_dir() -> Option<std::path::PathBuf> {
        let text = std::fs::read_to_string("/proc/self/cgroup").ok()?;
        let relative = text.lines().find_map(|line| line.strip_prefix("0::"))?;
        Some(std::path::Path::new("/sys/fs/cgroup").join(relative.trim_start_matches('/')))
    }

    fn prepare_cgroup_at(base: &Path, name: &str, limits: &crate::CgroupLimits) -> CgroupSetup {
        if !limits.enabled {
            return CgroupSetup::Disabled;
        }
        let mut needed = Vec::new();
        if limits.memory_max_bytes > 0 {
            needed.push("memory");
        }
        if limits.pids_max > 0 {
            needed.push("pids");
        }
        if limits.cpu_quota_us > 0 && limits.cpu_period_us > 0 {
            needed.push("cpu");
        }
        if needed.is_empty() {
            return CgroupSetup::Disabled;
        }

        let available = read_words(base.join("cgroup.controllers"));
        if let Some(missing) = needed
            .iter()
            .find(|controller| !available.iter().any(|entry| entry == *controller))
        {
            return CgroupSetup::Unavailable(format!(
                "controller {missing} is not available in the parent cgroup"
            ));
        }
        let enabled = read_words(base.join("cgroup.subtree_control"));
        let missing: Vec<&str> = needed
            .iter()
            .copied()
            .filter(|controller| !enabled.iter().any(|entry| entry == controller))
            .collect();
        if !missing.is_empty() {
            let request: Vec<String> = missing.iter().map(|name| format!("+{name}")).collect();
            let mut written =
                std::fs::write(base.join("cgroup.subtree_control"), request.join(" "));
            if written.is_err() && limits.manager {
                // The current cgroup usually holds the daemon itself, and
                // cgroup v2 forbids enabling controllers while the cgroup has
                // member processes. Move them into `manager/` first. This is
                // opt-in because it touches every process in the cgroup.
                if let Err(error) = take_over_cgroup(base) {
                    return CgroupSetup::Unavailable(format!(
                        "cannot move cgroup members into manager/: {error}"
                    ));
                }
                written = std::fs::write(base.join("cgroup.subtree_control"), request.join(" "));
            }
            if let Err(error) = written {
                return CgroupSetup::Unavailable(format!(
                    "controllers {} are not delegated to this cgroup ({error})",
                    missing.join(", ")
                ));
            }
        }

        let dir = base.join(name);
        if let Err(error) = std::fs::create_dir(&dir) {
            return CgroupSetup::Unavailable(format!("cannot create {}: {error}", dir.display()));
        }
        let applied = (|| -> io::Result<()> {
            if limits.memory_max_bytes > 0 {
                std::fs::write(dir.join("memory.max"), limits.memory_max_bytes.to_string())?;
                let _ = std::fs::write(dir.join("memory.swap.max"), "0");
                let _ = std::fs::write(dir.join("memory.oom.group"), "1");
            }
            if limits.pids_max > 0 {
                std::fs::write(dir.join("pids.max"), limits.pids_max.to_string())?;
            }
            if limits.cpu_quota_us > 0 && limits.cpu_period_us > 0 {
                std::fs::write(
                    dir.join("cpu.max"),
                    format!("{} {}", limits.cpu_quota_us, limits.cpu_period_us),
                )?;
            }
            Ok(())
        })();
        if let Err(error) = applied {
            let _ = std::fs::remove_dir(&dir);
            return CgroupSetup::Unavailable(format!("cannot apply cgroup limits: {error}"));
        }
        CgroupSetup::Applied(dir)
    }

    fn read_words(path: impl AsRef<Path>) -> Vec<String> {
        std::fs::read_to_string(path)
            .map(|text| text.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default()
    }

    /// Move every process in `base` into `base/manager`. cgroup v2 requires a
    /// cgroup to be free of member processes before controllers can be enabled
    /// for its children, and a daemon normally sits in its own cgroup.
    fn take_over_cgroup(base: &Path) -> io::Result<()> {
        let manager = base.join("manager");
        if !manager.exists() {
            std::fs::create_dir(&manager)?;
        }
        let pids = std::fs::read_to_string(base.join("cgroup.procs"))?;
        for pid in pids.split_whitespace() {
            std::fs::write(manager.join("cgroup.procs"), pid)?;
        }
        Ok(())
    }

    fn kill_cgroup(dir: &Path) {
        let _ = std::fs::write(dir.join("cgroup.kill"), "1");
    }

    /// Kill anything still in the cgroup and remove it. Stragglers can take a
    /// moment to exit after `cgroup.kill`, so retry briefly.
    fn cleanup_cgroup(dir: &Path) {
        for _ in 0..20 {
            let _ = std::fs::write(dir.join("cgroup.kill"), "1");
            if std::fs::remove_dir(dir).is_ok() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        kill_cgroup(dir);
        let _ = std::fs::remove_dir(dir);
    }

    fn warn_cgroup(reason: &str) {
        if std::env::var_os("KONGCHI_CGROUP_VERBOSE").is_some() {
            eprintln!("kongchi-sandbox: cgroup limits unavailable: {reason}");
        }
    }

    pub fn probe_cgroup_limits(limits: &crate::CgroupLimits) -> (bool, String) {
        let Some(base) = current_cgroup_dir() else {
            return (false, "no cgroup v2 entry in /proc/self/cgroup".to_string());
        };
        let name = format!("kongchi-probe-{}", std::process::id());
        match prepare_cgroup_at(&base, &name, limits) {
            CgroupSetup::Applied(dir) => {
                cleanup_cgroup(&dir);
                (
                    true,
                    "memory/pids/cpu limits applied to a throwaway cgroup".to_string(),
                )
            }
            CgroupSetup::Disabled => (false, "cgroup limits disabled".to_string()),
            CgroupSetup::Unavailable(reason) => (false, reason),
        }
    }

    /// Best-effort host-side cleanup: strip file capabilities and setuid/
    /// setgid bits from worktree artifacts. Capability dropping inside the
    /// sandbox prevents new ones; this protects against pre-existing or
    /// imported files. The traversal is an explicit stack, so arbitrarily
    /// deep trees are sanitized without a depth cap.
    fn sanitize_worktree(root: &Path) {
        let mut stack = vec![root.to_path_buf()];
        while let Some(path) = stack.pop() {
            let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.file_type().is_symlink() {
                // Links carry no permission bits or xattrs to sanitize; skip
                // them so symlink loops cannot arise.
                continue;
            }
            if metadata.is_dir() {
                if let Ok(entries) = std::fs::read_dir(&path) {
                    for entry in entries.flatten() {
                        stack.push(entry.path());
                    }
                }
                continue;
            }
            if !metadata.is_file() {
                continue;
            }
            if let (Ok(cpath), Ok(name)) = (
                cstring(path.as_os_str().as_bytes()),
                cstring(b"security.capability"),
            ) {
                unsafe {
                    libc::lremovexattr(cpath.as_ptr(), name.as_ptr());
                }
            }
            use std::os::unix::fs::PermissionsExt;
            let mode = metadata.permissions().mode();
            if mode & 0o6000 != 0 {
                let mut permissions = metadata.permissions();
                permissions.set_mode(mode & !0o6000);
                let _ = std::fs::set_permissions(&path, permissions);
            }
        }
    }

    pub fn enter(
        rootfs: &Path,
        worktree: &Path,
        command: &[String],
        cache: Option<&Path>,
    ) -> io::Result<i32> {
        let extra_env = load_extra_env(worktree)?;
        mount_private().map_err(|error| with_step("make mounts private", error))?;
        build_root(worktree, rootfs, cache).map_err(|error| with_step("build rootfs", error))?;
        mount_fs(
            "proc",
            &rootfs.join("proc"),
            Some("proc"),
            libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
            None,
        )
        .map_err(|error| with_step("mount proc before pivot", error))?;
        mask_proc_sys(rootfs).map_err(|error| with_step("mask /proc/sys", error))?;
        mask_proc_files(rootfs).map_err(|error| with_step("mask /proc files", error))?;
        // Keep the host `/dev` directory open across pivot_root so Landlock can
        // authorize the ultimate device paths behind the /proc/self/fd shims.
        // O_CLOEXEC keeps the directory itself out of the task's descriptor
        // table; only the five device descriptors are inherited.
        let host_dev = cstring("/dev")?;
        let host_dev_fd = unsafe { libc::open(host_dev.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if host_dev_fd < 0 {
            return Err(with_step(
                "open host /dev for Landlock",
                io::Error::last_os_error(),
            ));
        }
        enter_root(rootfs).map_err(|error| with_step("pivot_root", error))?;
        remount_root_readonly().map_err(|error| with_step("remount root read-only", error))?;
        unsafe {
            child_setup(command, host_dev_fd, &extra_env)
                .map_err(|error| with_step("enter root", error))?;
        }
        Ok(0)
    }

    unsafe fn child_setup(
        command: &[String],
        host_dev_fd: i32,
        extra_env: &BTreeMap<String, String>,
    ) -> io::Result<()> {
        sethostname("kongchi").map_err(|error| with_step("sethostname", error))?;
        bring_loopback_up().map_err(|error| with_step("bring loopback up", error))?;

        let nofile = libc::rlimit {
            rlim_cur: 4096,
            rlim_max: 4096,
        };
        libc::setrlimit(libc::RLIMIT_NOFILE, &nofile);
        let core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &core);
        // SEC-001: parallel builds/tests (`cargo test`, multi-job cargo
        // builds) routinely exceed a few hundred processes; the audited
        // fixed 256 ceiling produced EAGAIN under a bounded 300-fork burst.
        // Generous but bounded, overridable via KONGCHI_SANDBOX_NPROC (see
        // `crate::SANDBOX_NPROC_ENV`).
        let nproc_value = crate::sandbox_nproc_from_env();
        let nproc = libc::rlimit {
            rlim_cur: nproc_value as libc::rlim_t,
            rlim_max: nproc_value as libc::rlim_t,
        };
        libc::setrlimit(libc::RLIMIT_NPROC, &nproc);
        let fsize = libc::rlimit {
            rlim_cur: 1024 * 1024 * 1024,
            rlim_max: 1024 * 1024 * 1024,
        };
        libc::setrlimit(libc::RLIMIT_FSIZE, &fsize);
        let address_space = libc::rlimit {
            rlim_cur: 4 * 1024 * 1024 * 1024,
            rlim_max: 4 * 1024 * 1024 * 1024,
        };
        libc::setrlimit(libc::RLIMIT_AS, &address_space);

        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        // If this process's direct parent dies (for example the `unshare -f`
        // wrapper being torn down together with the launcher tree), the
        // kernel sends SIGKILL to this process instead of leaving the task
        // command running. Per prctl(2) the setting is cleared for children
        // of a forked process: it survives the exec into the task command,
        // but it does NOT propagate to the command's own descendants. Those
        // are covered by the child subreaper and the orphan watchdog below,
        // plus the process-group kill for descendants that stay in the group
        // (the launcher spawns `unshare` with `process_group(0)`, and a
        // timeout kills the whole group).
        libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::SIGKILL as libc::c_ulong,
            0,
            0,
            0,
        );
        // Make this process a child subreaper so daemonized descendants
        // (setsid + double-fork) reparent into the sandbox tree instead of
        // init, keeping them visible to the orphan watchdog. Per prctl(2)
        // the subreaper setting is also cleared across fork, so only this
        // process — the one that execs the task command — carries it.
        libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);

        // Fail closed: without both confinement layers the command must not run.
        let landlock = crate::landlock::restrict(
            &LANDLOCK_WRITABLE_PATHS,
            &LANDLOCK_READONLY_PATHS,
            Some(host_dev_fd),
        );
        libc::close(host_dev_fd);
        landlock.map_err(|error| with_step("install Landlock rules", error))?;
        crate::seccomp::install().map_err(|error| with_step("install seccomp filter", error))?;
        drop_capabilities().map_err(|error| with_step("drop capabilities", error))?;

        // Orphan watchdog (v2 V2-32): PR_SET_PDEATHSIG covers only this
        // process, not the descendants it forks. Fork a watchdog — inheriting
        // every confinement layer above — that outlives the exec and kills
        // the whole sandbox tree when this process dies. This is the
        // PID-namespace equivalent of `cgroup.kill` for hosts without cgroup
        // delegation, including setsid'd daemonized descendants that escape
        // the launcher's process-group kill.
        spawn_orphan_watchdog().map_err(|error| with_step("spawn orphan watchdog", error))?;

        let work = cstring("/work")?;
        if libc::chdir(work.as_ptr()) != 0 {
            return Err(with_step("chdir /work", io::Error::last_os_error()));
        }
        exec(command, extra_env).map_err(|error| with_step("exec", error))
    }

    /// Fork the orphan watchdog (v2 V2-32). The watchdog inherits every
    /// confinement layer installed so far (rlimits, no_new_privs, Landlock,
    /// seccomp, dropped capabilities) and outlives the exec of the task
    /// command. `PR_SET_PDEATHSIG` is cleared across fork, so the watchdog
    /// re-arms it on itself: when its parent — the process that execs the
    /// task command — dies for any reason (timeout, cancel, crash, normal
    /// exit), the kernel delivers SIGUSR1, which is blocked here so
    /// `sigwaitinfo` consumes it. Everything in the sandbox PID namespace
    /// belongs to the task tree (the namespace is dedicated to this one
    /// command), so the watchdog SIGKILLs every other process in it and
    /// exits. Fail closed: a fork failure aborts the launch, matching the
    /// Landlock/seccomp posture.
    fn spawn_orphan_watchdog() -> io::Result<()> {
        match unsafe { libc::fork() } {
            -1 => Err(with_step("fork", io::Error::last_os_error())),
            0 => {
                // Watchdog child: block SIGUSR1 so the parent-death signal
                // waits for `sigwaitinfo`, then re-arm PDEATHSIG on itself
                // (the fork cleared the inherited setting).
                let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
                unsafe {
                    libc::sigemptyset(&mut set);
                    libc::sigaddset(&mut set, libc::SIGUSR1);
                    libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
                    libc::prctl(
                        libc::PR_SET_PDEATHSIG,
                        libc::SIGUSR1 as libc::c_ulong,
                        0,
                        0,
                        0,
                    );
                }
                let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
                // Wait for the sandbox process's death. Transient errors
                // (e.g. EINTR) simply resume the wait; the watchdog is a
                // leaf, so nothing else can retire it.
                loop {
                    if unsafe { libc::sigwaitinfo(&set, &mut info) } >= 0 {
                        break;
                    }
                }
                // The sandbox process is dead: every other process in this
                // PID namespace is an orphaned task descendant (possibly in
                // its own session after setsid). Kill them all, then exit.
                match std::fs::read_dir("/proc") {
                    Ok(entries) => {
                        let watchdog_pid = unsafe { libc::getpid() };
                        for entry in entries.flatten() {
                            if let Some(pid) = proc_entry_pid(&entry.file_name()) {
                                if pid != watchdog_pid {
                                    let _ = unsafe { libc::kill(pid, libc::SIGKILL) };
                                }
                            }
                        }
                    }
                    Err(_) => {
                        // /proc could not be enumerated for any reason: fall
                        // back to killing the sandbox process group (the
                        // watchdog is in it).
                        let _ = unsafe { libc::kill(0, libc::SIGKILL) };
                    }
                }
                unsafe { libc::_exit(0) };
            }
            _ => Ok(()),
        }
    }

    /// Parse a `/proc` entry name as a process id for the watchdog's kill
    /// sweep (v2 V2-32). Non-numeric entries (`mounts`, `self`, ...) are
    /// skipped, as is pid 0 (the scheduler, which never appears in /proc).
    fn proc_entry_pid(name: &std::ffi::OsStr) -> Option<i32> {
        name.to_string_lossy()
            .parse::<i32>()
            .ok()
            .filter(|pid| *pid > 0)
    }

    /// The sandbox uses root inside its user namespace for setup only. Drop
    /// every capability before executing task code so it cannot set file
    /// capabilities on the host-backed worktree (a v2 capability xattr would
    /// be interpreted in the initial user namespace if a host process later
    /// executed that file).
    fn drop_capabilities() -> io::Result<()> {
        const PR_CAPBSET_DROP: libc::c_int = 24;
        const PR_CAP_AMBIENT: libc::c_int = 47;
        const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;
        const CAP_LAST_CAP: u32 = 63;
        const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

        #[repr(C)]
        struct CapHeader {
            version: u32,
            pid: i32,
        }

        #[repr(C)]
        #[derive(Clone, Copy, Default)]
        struct CapData {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }

        for capability in 0..=CAP_LAST_CAP {
            unsafe {
                libc::prctl(PR_CAPBSET_DROP, capability as libc::c_ulong, 0, 0, 0);
            }
        }
        unsafe {
            libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
        }

        let header = CapHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let data = [CapData::default(); 2];
        let result =
            unsafe { libc::syscall(libc::SYS_capset, &header as *const CapHeader, data.as_ptr()) };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }

        let mut check_header = CapHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut check = [CapData::default(); 2];
        let result = unsafe {
            libc::syscall(
                libc::SYS_capget,
                &mut check_header as *mut CapHeader,
                check.as_mut_ptr(),
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        if check
            .iter()
            .any(|set| set.effective != 0 || set.permitted != 0 || set.inheritable != 0)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "capabilities remain after capset",
            ));
        }
        Ok(())
    }

    /// The launcher only accepts the environment names that Kongchi's Nix
    /// writer emits. This is deliberately a true allowlist rather than a
    /// denylist of known loader hooks.
    fn allow_extra_env_key(key: &str) -> bool {
        key == "PATH"
            || key == "PKG_CONFIG_PATH"
            || key == "CPATH"
            || key == "C_INCLUDE_PATH"
            || key == "CPLUS_INCLUDE_PATH"
            || key == "LIBRARY_PATH"
            || key == "LD_LIBRARY_PATH"
            || key == "PYTHONPATH"
            || key == "NODE_PATH"
            || key == "PERL5LIB"
            || key == "GEM_PATH"
            || key == "RUBYLIB"
            || key == "LOCALE_ARCHIVE"
            || key == "XDG_DATA_DIRS"
            || key == "MANPATH"
            // Shared build-cache variables: dependency/target caches and the
            // offline knobs that keep a warm check from touching the network.
            || key == "CARGO_TARGET_DIR"
            || key == "CARGO_HOME"
            || key == "CARGO_NET_OFFLINE"
            || key == "npm_config_cache"
            || key == "npm_config_offline"
            || key == "PIP_CACHE_DIR"
            || key == "PIP_NO_INDEX"
            || key == "UV_CACHE_DIR"
            || key == "UV_OFFLINE"
            || key == "GOMODCACHE"
            || key == "GOCACHE"
            || key == "GOPROXY"
            || key == "BUNDLE_PATH"
            || key == "BUNDLE_CACHE_PATH"
            || key == "BUNDLE_FROZEN"
            || key.starts_with("NIX_")
    }

    fn trusted_extra_env_path(value: &str) -> bool {
        value.starts_with("/nix/store/")
            || value.starts_with("/run/current-system/")
            || value.starts_with("/usr/")
            || value.starts_with("/bin/")
            || value.starts_with("/lib/")
            || value.starts_with("/lib64/")
    }

    /// Apply the same path policy as the Nix writer. This is a second layer so
    /// an old or hand-written env file cannot point verification tooling at a
    /// path the task can replace.
    /// Whether a single whitespace-separated token of a `NIX_*` value is
    /// acceptable. Flag-only tokens (`-O2`, `-static`, `-DNAME=value` with a
    /// non-path value) pass. Any path-like fragment must be a trusted absolute
    /// system path; relative or host-specific paths (e.g. a launcher home
    /// directory) would disclose the host account name and deployment layout,
    /// so they fail closed and drop the whole variable.
    fn nix_env_token_ok(token: &str) -> bool {
        // Check both the bare token and the value half of `FLAG=value`.
        let halves = [token, token.split('=').next_back().unwrap_or(token)];
        halves.iter().all(|half| {
            let half = half.trim_start_matches('-');
            if half.is_empty() {
                return true;
            }
            match half.find(['/', '.']) {
                Some(index) => {
                    let path = &half[index..];
                    path.starts_with('/') && trusted_extra_env_path(path)
                }
                // No path characters at all: a plain flag or word.
                None => true,
            }
        })
    }

    /// Whether an entire `NIX_*` value passes: every token must be acceptable.
    fn nix_env_value_ok(value: &str) -> bool {
        value.split_whitespace().all(nix_env_token_ok)
    }

    fn sanitize_extra_env(env: &mut BTreeMap<String, String>) {
        const PATH_KEYS: [&str; 14] = [
            "PATH",
            "PKG_CONFIG_PATH",
            "CPATH",
            "C_INCLUDE_PATH",
            "CPLUS_INCLUDE_PATH",
            "LIBRARY_PATH",
            "LD_LIBRARY_PATH",
            "PYTHONPATH",
            "NODE_PATH",
            "PERL5LIB",
            "GEM_PATH",
            "RUBYLIB",
            "XDG_DATA_DIRS",
            "MANPATH",
        ];
        for key in PATH_KEYS {
            let Some(value) = env.get(key).cloned() else {
                continue;
            };
            let mut parts = Vec::new();
            for part in value.split(':') {
                if trusted_extra_env_path(part) && !parts.iter().any(|seen| seen == part) {
                    parts.push(part.to_owned());
                }
            }
            if key == "PATH" {
                for part in
                    "/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin:/usr/bin:/bin"
                        .split(':')
                {
                    if !parts.iter().any(|seen| seen == part) {
                        parts.push(part.to_owned());
                    }
                }
            }
            if parts.is_empty() {
                env.remove(key);
            } else {
                env.insert(key.to_owned(), parts.join(":"));
            }
        }
        if let Some(value) = env.get("LOCALE_ARCHIVE") {
            if !trusted_extra_env_path(value) {
                env.remove("LOCALE_ARCHIVE");
            }
        }
        // Build-cache path variables must be absolute, component-clean paths
        // that do not point back into the task-writable worktree. This is a
        // second layer: the daemon writes these, but an old or hand-written
        // env file must not be able to redirect a build cache anywhere odd.
        const BUILD_CACHE_PATH_KEYS: [&str; 9] = [
            "CARGO_TARGET_DIR",
            "CARGO_HOME",
            "npm_config_cache",
            "PIP_CACHE_DIR",
            "UV_CACHE_DIR",
            "GOMODCACHE",
            "GOCACHE",
            "BUNDLE_PATH",
            "BUNDLE_CACHE_PATH",
        ];
        let drop_build_cache = env
            .iter()
            .filter(|(key, _)| BUILD_CACHE_PATH_KEYS.contains(&key.as_str()))
            .filter(|(_, value)| {
                !value.starts_with('/')
                    || value.contains("..")
                    || value.contains("./")
                    || value.starts_with("/work")
            })
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        for key in drop_build_cache {
            env.remove(&key);
        }
        // NIX_* values get the same treatment: a path-like token that is not
        // a trusted absolute system path drops the whole variable, so a
        // relative or host-specific value (e.g. `-rpath /home/<user>/...`)
        // cannot leak the host deployment layout into the task environment.
        let remove = env
            .iter()
            .filter(|(key, value)| key.starts_with("NIX_") && !nix_env_value_ok(value))
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        for key in remove {
            env.remove(&key);
        }
    }

    pub(super) fn load_extra_env(worktree: &Path) -> io::Result<BTreeMap<String, String>> {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        use std::path::PathBuf;

        const MAX_ENV_BYTES: u64 = 256 * 1024;
        let Some(path) = std::env::var_os(crate::SandboxExtras::ENV_FILE) else {
            return Ok(BTreeMap::new());
        };
        let path = PathBuf::from(path);
        if path.as_os_str().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sandbox environment file path is empty",
            ));
        }
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sandbox environment file path must be absolute",
            ));
        }

        // Resolve the worktree once. The env file must live outside it: a task
        // can write to its worktree, so accepting that location would let it
        // tamper with the environment source or point the host-side reader at
        // an arbitrary file through a symlink.
        let worktree = std::fs::canonicalize(worktree)?;
        if path.starts_with(&worktree) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sandbox environment file must be outside the worktree",
            ));
        }
        let metadata = std::fs::symlink_metadata(&path)?;
        if !metadata.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sandbox environment file must be a regular file",
            ));
        }
        if metadata.len() > MAX_ENV_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("sandbox environment file exceeds {MAX_ENV_BYTES} bytes"),
            ));
        }
        let canonical = std::fs::canonicalize(&path)?;
        if canonical.starts_with(&worktree) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sandbox environment file must be outside the worktree",
            ));
        }

        // O_NOFOLLOW closes the gap between the metadata check and the open.
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        let metadata = file.metadata()?;
        if !metadata.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sandbox environment file must be a regular file",
            ));
        }
        let mut text = String::new();
        file.by_ref()
            .take(MAX_ENV_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("reading sandbox environment file: {error}"),
                )
            })?;
        if text.len() as u64 > MAX_ENV_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("sandbox environment file exceeds {MAX_ENV_BYTES} bytes"),
            ));
        }
        let value: serde_json::Value = serde_json::from_str(&text).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid sandbox environment file: {error}"),
            )
        })?;
        let object = value.as_object().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "sandbox environment file must be a JSON object",
            )
        })?;
        let mut env = BTreeMap::new();
        for (key, value) in object {
            if key.is_empty()
                || !key.chars().enumerate().all(|(index, ch)| {
                    ch == '_' || ch.is_ascii_alphanumeric() && (index > 0 || !ch.is_ascii_digit())
                })
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid sandbox environment key {key:?}"),
                ));
            }
            if !allow_extra_env_key(key) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("sandbox environment key {key} is not allowed"),
                ));
            }
            let Some(value) = value.as_str() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("sandbox environment value for {key} must be a string"),
                ));
            };
            if value.contains('\0') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("sandbox environment value for {key} contains NUL"),
                ));
            }
            env.insert(key.clone(), value.to_owned());
        }
        sanitize_extra_env(&mut env);
        Ok(env)
    }

    fn exec(command: &[String], extra_env: &BTreeMap<String, String>) -> io::Result<()> {
        let program = cstring(command[0].as_bytes())?;
        let args = command
            .iter()
            .map(|arg| cstring(arg.as_bytes()))
            .collect::<Result<Vec<_>, _>>()?;
        let mut argv = args
            .iter()
            .map(|arg| arg.as_ptr())
            .collect::<Vec<*const libc::c_char>>();
        argv.push(std::ptr::null());

        let mut environment = extra_env.clone();
        environment.entry("PATH".into()).or_insert_with(|| {
            "/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin:/usr/bin:/bin".into()
        });
        environment
            .entry("HOME".into())
            .or_insert_with(|| "/home/agent".into());
        environment
            .entry("TMPDIR".into())
            .or_insert_with(|| "/tmp".into());
        environment
            .entry("LANG".into())
            .or_insert_with(|| "C.UTF-8".into());
        environment
            .entry("TERM".into())
            .or_insert_with(|| "xterm-256color".into());
        let env_strings = environment
            .iter()
            .map(|(key, value)| cstring(format!("{key}={value}").as_bytes()))
            .collect::<Result<Vec<_>, _>>()?;
        let mut envp = env_strings
            .iter()
            .map(|entry| entry.as_ptr())
            .collect::<Vec<*const libc::c_char>>();
        envp.push(std::ptr::null());
        unsafe {
            libc::execve(program.as_ptr(), argv.as_ptr(), envp.as_ptr());
        }
        Err(io::Error::last_os_error())
    }

    fn mount_private() -> io::Result<()> {
        let root = cstring("/")?;
        let result = unsafe {
            libc::mount(
                std::ptr::null(),
                root.as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn build_root(worktree: &Path, rootfs: &Path, cache: Option<&Path>) -> io::Result<()> {
        let sizes = crate::SandboxSizes::from_env();
        let rootfs_size = format!("size={}M", sizes.rootfs_mb);
        let tmp_size = format!("size={}M", sizes.tmp_mb);
        let home_size = format!("size={}M", sizes.home_mb);
        let dev_size = format!("size={}M", sizes.dev_mb);
        let shm_size = format!("size={}M", sizes.shm_mb);
        mount_fs(
            "tmpfs",
            rootfs,
            Some("tmpfs"),
            libc::MS_NOSUID | libc::MS_NODEV,
            Some(&rootfs_size),
        )?;
        for dir in [
            "work",
            "nix/store",
            "usr",
            "bin",
            "lib",
            "lib64",
            "etc",
            "dev",
            "proc",
            "tmp",
            "home/agent",
            "run/current-system",
        ] {
            std::fs::create_dir_all(rootfs.join(dir))?;
        }

        bind_ro(Path::new("/nix/store"), &rootfs.join("nix/store"))?;
        bind_ro(
            Path::new("/run/current-system"),
            &rootfs.join("run/current-system"),
        )?;
        let _ = set_mount_attrs(
            &rootfs.join("nix/store"),
            MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV,
        );
        let _ = set_mount_attrs(
            &rootfs.join("run/current-system"),
            MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV,
        );

        // Do not bind host paths that live on writable mounts. Mirror the
        // small tooling and account files instead: links into /nix/store stay
        // links, everything else is copied read-only.
        for path in ["/usr", "/bin", "/lib", "/lib64", "/etc/ssl"] {
            let source = Path::new(path);
            if source.exists() {
                mirror_readonly(source, &rootfs.join(path.trim_start_matches('/')))?;
            }
        }
        // Synthetic account and name-service files avoid leaking the host user
        // list and host addresses. The sandbox only needs root and nobody.
        write_file_ro(&rootfs.join("etc/passwd"), synthetic_passwd().as_bytes())?;
        write_file_ro(&rootfs.join("etc/group"), synthetic_group().as_bytes())?;
        write_file_ro(
            &rootfs.join("etc/nsswitch.conf"),
            b"passwd: files\ngroup: files\nhosts: files\n",
        )?;
        write_file_ro(
            &rootfs.join("etc/hosts"),
            b"127.0.0.1 localhost\n::1 localhost\n",
        )?;
        let localtime = Path::new("/etc/localtime");
        if localtime.exists() {
            copy_file_ro(localtime, &rootfs.join("etc/localtime"))?;
        }

        bind_rw(worktree, &rootfs.join("work"))?;
        let _ = set_mount_attrs(&rootfs.join("work"), MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV);
        // The shared build cache is mounted read-write at a fixed in-sandbox
        // path so dependency/target caches survive the disposable rootfs and
        // are reused by later builds of the same repo.
        if let Some(cache) = cache {
            std::fs::create_dir_all(cache)?;
            bind_rw(cache, &rootfs.join("cache"))?;
            let _ = set_mount_attrs(&rootfs.join("cache"), MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV);
        }
        protect_git_metadata(rootfs)?;
        mask_worktree_config(rootfs)?;
        mount_fs(
            "tmpfs",
            &rootfs.join("tmp"),
            Some("tmpfs"),
            libc::MS_NOSUID | libc::MS_NODEV,
            Some(&tmp_size),
        )?;
        mount_fs(
            "tmpfs",
            &rootfs.join("home/agent"),
            Some("tmpfs"),
            libc::MS_NOSUID | libc::MS_NODEV,
            Some(&home_size),
        )?;
        mount_fs(
            "tmpfs",
            &rootfs.join("dev"),
            Some("tmpfs"),
            libc::MS_NOSUID,
            Some(&dev_size),
        )?;
        std::fs::create_dir_all(rootfs.join("dev/pts"))?;
        std::fs::create_dir_all(rootfs.join("dev/shm"))?;
        mount_fs(
            "tmpfs",
            &rootfs.join("dev/shm"),
            Some("tmpfs"),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            Some(&shm_size),
        )?;
        mount_fs(
            "devpts",
            &rootfs.join("dev/pts"),
            Some("devpts"),
            libc::MS_NOSUID | libc::MS_NOEXEC,
            Some("newinstance,ptmxmode=0666,mode=0620"),
        )?;
        // Device-node creation is denied in an unprivileged user namespace,
        // and opening a bind-mounted device with O_CREAT (what shell
        // redirection does) is denied when the target is a mountpoint. Open
        // the host devices once and expose those live descriptors through
        // /proc/self/fd instead. The kernel then provides the real device
        // semantics without any privileged setup.
        install_device_shims(rootfs)?;
        std::os::unix::fs::symlink("pts/ptmx", rootfs.join("dev/ptmx"))?;
        Ok(())
    }

    /// Synthetic `/etc/passwd` content for the disposable rootfs.
    ///
    /// The entries avoid leaking the host user list: the sandbox only needs
    /// root (the task) and nobody (the convention for unowned artifacts).
    ///
    /// SEC-005 (id-mapping contract): the launcher enters via `unshare -Ur`,
    /// which writes a single user-namespace map — the host effective UID/GID
    /// map to container 0 — so UID/GID `0` is the only ID valid as a `chown`
    /// target inside the sandbox. The `nobody` (65534) entry is a naming
    /// convention, not a chown target; widening the map (and with it the set
    /// of valid chown targets) is a deliberate launcher change with
    /// host-side file-ownership implications.
    fn synthetic_passwd() -> &'static str {
        "root:x:0:0:Kongchi agent:/home/agent:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\n"
    }

    /// Synthetic `/etc/group` content; see [`synthetic_passwd`] for the
    /// mapped-ID contract.
    fn synthetic_group() -> &'static str {
        "root:x:0:\nnogroup:x:65534:\n"
    }

    /// Expose `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, and
    /// `/dev/urandom` as symlinks to inherited host-device descriptors.
    ///
    /// A real `mknod` needs capability in the initial user namespace, and a
    /// bind mount of the host device still rejects shell-style opens with
    /// `O_CREAT` because the target is a mountpoint. A `/proc/self/fd/N`
    /// symlink avoids that check and gives ordinary opens the actual kernel
    /// device. The descriptors deliberately have no `FD_CLOEXEC`; processes
    /// that close fd 3..7 lose the corresponding pseudo-device.
    fn install_device_shims(rootfs: &Path) -> io::Result<()> {
        const DEVICES: [(&str, libc::c_int); 5] = [
            ("null", 3),
            ("zero", 4),
            ("full", 5),
            ("random", 6),
            ("urandom", 7),
        ];
        for (name, target_fd) in DEVICES {
            let source = cstring(format!("/dev/{name}").as_bytes())?;
            let fd = unsafe { libc::open(source.as_ptr(), libc::O_RDWR) };
            if fd < 0 {
                let error = io::Error::last_os_error();
                return Err(io::Error::new(
                    error.kind(),
                    format!("opening host /dev/{name}: {error}"),
                ));
            }
            if fd != target_fd {
                if unsafe { libc::dup2(fd, target_fd) } < 0 {
                    let error = io::Error::last_os_error();
                    unsafe { libc::close(fd) };
                    return Err(error);
                }
                unsafe { libc::close(fd) };
            }
            std::os::unix::fs::symlink(
                format!("/proc/self/fd/{target_fd}"),
                rootfs.join("dev").join(name),
            )?;
        }
        Ok(())
    }

    /// `/proc/sys` exposes global (non-namespaced) host sysctls such as
    /// `kernel.core_pattern`. Hide it behind an empty directory; the sandbox
    /// has no reason to read host kernel tuning.
    fn mask_proc_sys(rootfs: &Path) -> io::Result<()> {
        let empty = rootfs.join(".proc-sys-empty");
        std::fs::create_dir_all(&empty)?;
        bind(&empty, &rootfs.join("proc").join("sys"))?;
        let _ = std::fs::remove_dir(&empty);
        Ok(())
    }

    /// The MCP file tools deny `.kongchi` and `.env`, but shell commands run
    /// inside the worktree. Mask the repository config directory so the tool
    /// policy and the filesystem agree; the controller reads the trusted repo
    /// config from the host repository, not from the task worktree.
    fn mask_worktree_config(rootfs: &Path) -> io::Result<()> {
        let target = rootfs.join("work").join(".kongchi");
        if !target.exists() {
            return Ok(());
        }
        let empty = rootfs.join(".work-kongchi-empty");
        std::fs::create_dir_all(&empty)?;
        bind(&empty, &target)?;
        let _ = set_mount_attrs(
            &target,
            MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV,
        );
        let _ = std::fs::remove_dir(&empty);
        Ok(())
    }

    /// Mask host-global proc files that leak kernel/module/disk information.
    ///
    /// `/proc/self` bind mounts apply to the PID that exists at setup time.
    /// Descendants get fresh `/proc/<pid>/mountinfo` inodes and can still read
    /// mount source paths. That is information disclosure only; it does not
    /// grant filesystem access. Fully hiding it would require replacing procfs
    /// with a filtered view, which would break normal `/proc/self` tools.
    fn mask_proc_files(rootfs: &Path) -> io::Result<()> {
        let empty = rootfs.join(".proc-empty");
        std::fs::write(&empty, [])?;
        for name in [
            "modules",
            "kallsyms",
            "cmdline",
            "partitions",
            "diskstats",
            "kcore",
            "mountinfo",
            "mounts",
            // Kernel-info files that would otherwise let a task fingerprint
            // host memory, CPU, PCI/IO layout, or slab/vmalloc internals.
            // `sysrq-trigger` and `kmsg` are also host-DoS / log-disclosure
            // levers if the /proc Landlock write rule is ever widened.
            "sysrq-trigger",
            "kmsg",
            "slabinfo",
            "vmallocinfo",
            "allocinfo",
            "iomem",
            "ioports",
            "zoneinfo",
            "buddyinfo",
            "meminfo",
            "interrupts",
            "self/mountinfo",
            "self/mounts",
            "thread-self/mountinfo",
            "thread-self/mounts",
        ] {
            let target = rootfs.join("proc").join(name);
            if target.exists() {
                bind(&empty, &target)?;
            }
        }
        let _ = std::fs::remove_file(&empty);
        Ok(())
    }

    fn enter_root(rootfs: &Path) -> io::Result<()> {
        let oldroot = rootfs.join(".oldroot");
        std::fs::create_dir_all(&oldroot)?;
        let new = cstring(rootfs.as_os_str().as_bytes())?;
        let old = cstring(oldroot.as_os_str().as_bytes())?;
        let result = unsafe { libc::syscall(libc::SYS_pivot_root, new.as_ptr(), old.as_ptr()) };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        let root = cstring("/")?;
        unsafe {
            libc::chdir(root.as_ptr());
            let old = cstring("/.oldroot")?;
            libc::umount2(old.as_ptr(), libc::MNT_DETACH);
            libc::rmdir(old.as_ptr());
        }
        Ok(())
    }

    /// The rootfs is fully populated by now. Make the root mount read-only so
    /// metadata operations on `/etc`, the `.git` guard, and the rest of the
    /// system view fail with `EROFS`. `/work`, `/tmp`, `/home/agent`, and
    /// `/dev` are separate writable mounts and are unaffected.
    fn remount_root_readonly() -> io::Result<()> {
        let root = cstring("/")?;
        let bind_remount = unsafe {
            libc::mount(
                std::ptr::null(),
                root.as_ptr(),
                std::ptr::null(),
                libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY,
                std::ptr::null(),
            )
        };
        if bind_remount == 0 {
            return Ok(());
        }
        let remount = unsafe {
            libc::mount(
                std::ptr::null(),
                root.as_ptr(),
                std::ptr::null(),
                libc::MS_REMOUNT | libc::MS_RDONLY,
                std::ptr::null(),
            )
        };
        if remount != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn sethostname(name: &str) -> io::Result<()> {
        let name = cstring(name)?;
        let result = unsafe { libc::sethostname(name.as_ptr(), name.as_bytes().len()) };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// A fresh network namespace starts with loopback down. Bring it up so
    /// localhost-only tests work while external networking stays unavailable.
    fn bring_loopback_up() -> io::Result<()> {
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        for (index, byte) in b"lo\0".iter().enumerate() {
            request.ifr_name[index] = *byte as libc::c_char;
        }
        let get = unsafe { libc::ioctl(fd, libc::SIOCGIFFLAGS, &mut request) };
        if get != 0 {
            let error = io::Error::last_os_error();
            unsafe {
                libc::close(fd);
            }
            return Err(error);
        }
        unsafe {
            request.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        }
        let set = unsafe { libc::ioctl(fd, libc::SIOCSIFFLAGS, &request) };
        let error = (set != 0).then(io::Error::last_os_error);
        unsafe {
            libc::close(fd);
        }
        match error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn bind_ro(source: &Path, target: &Path) -> io::Result<()> {
        if !source_is_read_only(source) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to bind {}: the source mount is writable",
                    source.display()
                ),
            ));
        }
        if source.is_dir() {
            std::fs::create_dir_all(target)?;
        } else if !target.exists() {
            std::fs::write(target, [])?;
        }
        bind(source, target)
    }

    /// The unprivileged remount-to-read-only path is unreliable, so only bind
    /// sources that the host already mounted read-only. Mount points are
    /// unescaped (the kernel writes `\040`, `\011`, `\012`, `\134` for space,
    /// tab, newline, backslash) and compared component-wise with `Path`, so a
    /// mount point like `/nix/store-x` can never match source `/nix/store`,
    /// and a source whose covering mount is missing from the parsed set is
    /// treated as writable (fail closed).
    fn source_is_read_only(source: &Path) -> bool {
        let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo") else {
            return false;
        };
        let canonical = std::fs::canonicalize(source).unwrap_or_else(|_| source.to_path_buf());
        let mut valid_lines = 0usize;
        let mut best: Option<(usize, bool)> = None;
        for line in mountinfo.lines() {
            let fields: Vec<&str> = line.split(' ').collect();
            if fields.len() < 6 {
                continue;
            }
            valid_lines += 1;
            let mount_point_field = unescape_mountinfo_field(fields[4]);
            let mount_point = Path::new(&mount_point_field);
            if !canonical.starts_with(mount_point) {
                continue;
            }
            let depth = mount_point.components().count();
            let read_only = fields[5].split(',').any(|option| option == "ro");
            let better = match &best {
                Some((best_depth, _)) => depth >= *best_depth,
                None => true,
            };
            if better {
                best = Some((depth, read_only));
            }
        }
        // No parsable mountinfo line: fail closed rather than assume ro.
        valid_lines > 0 && matches!(best, Some((_, true)))
    }

    /// Undo the kernel's octal escaping in `/proc/self/mountinfo` fields.
    /// Only the four characters the kernel escapes appear; unknown escapes are
    /// passed through literally.
    fn unescape_mountinfo_field(field: &str) -> String {
        let bytes = field.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'\\' && index + 3 < bytes.len() {
                let digits = &bytes[index + 1..index + 4];
                if digits.iter().all(|digit| (b'0'..=b'7').contains(digit)) {
                    let value =
                        (digits[0] - b'0') * 64 + (digits[1] - b'0') * 8 + (digits[2] - b'0');
                    out.push(value);
                    index += 4;
                    continue;
                }
            }
            out.push(bytes[index]);
            index += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn bind_rw(source: &Path, target: &Path) -> io::Result<()> {
        std::fs::create_dir_all(target)?;
        bind(source, target)
    }

    /// A worktree's `.git` is a pointer into the host repository. Sandboxed
    /// commands may write below `/work`, so replace the pointer with a
    /// disposable copy and hide a full `.git` directory. This prevents a task
    /// from corrupting host repository metadata through the worktree.
    fn protect_git_metadata(rootfs: &Path) -> io::Result<()> {
        let target = rootfs.join("work").join(".git");
        let Ok(metadata) = std::fs::symlink_metadata(&target) else {
            return Ok(());
        };
        use std::os::unix::fs::PermissionsExt;
        if metadata.file_type().is_file() {
            let content = std::fs::read(&target)?;
            let guard = rootfs.join(".git-pointer-guard");
            std::fs::write(&guard, content)?;
            let mut permissions = std::fs::metadata(&guard)?.permissions();
            // The guard is only a bind source. Keep the original pointer
            // content unreadable so it cannot disclose the host gitdir path.
            permissions.set_mode(0o000);
            std::fs::set_permissions(&guard, permissions)?;
            bind(&guard, &target)?;
            let _ = set_mount_attrs(&target, MOUNT_ATTR_RDONLY);
        } else if metadata.is_dir() {
            mount_fs(
                "tmpfs",
                &target,
                Some("tmpfs"),
                libc::MS_NOSUID | libc::MS_NODEV,
                Some("size=1M"),
            )?;
        } else if metadata.file_type().is_symlink() {
            // Some worktree managers materialize `.git` as a symlink; its
            // target string can be an absolute host gitdir path. Replace it
            // with the same read-only guard as the file case so the target is
            // never exposed and writes cannot follow the link out of the
            // sandbox view.
            std::fs::remove_file(&target)?;
            let guard = rootfs.join(".git-pointer-guard");
            std::fs::write(&guard, [])?;
            let mut permissions = std::fs::metadata(&guard)?.permissions();
            permissions.set_mode(0o000);
            std::fs::set_permissions(&guard, permissions)?;
            // Recreate the mount point for the bind.
            std::fs::write(&target, [])?;
            bind(&guard, &target)?;
            let _ = set_mount_attrs(&target, MOUNT_ATTR_RDONLY);
        }
        Ok(())
    }

    fn mirror_readonly(source: &Path, target: &Path) -> io::Result<()> {
        let metadata = std::fs::symlink_metadata(source)?;
        if metadata.file_type().is_symlink() {
            let link = std::fs::read_link(source)?;
            let link_text = link.to_string_lossy();
            if link_text.starts_with("/nix/store/") || link_text.starts_with("/run/current-system/")
            {
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let _ = std::fs::remove_file(target);
                std::os::unix::fs::symlink(&link, target)?;
                return Ok(());
            }
            let resolved = match std::fs::canonicalize(source) {
                Ok(path) => path,
                Err(_) => return Ok(()),
            };
            if resolved.is_file() {
                return copy_file_ro(&resolved, target);
            }
            return Ok(());
        }
        if metadata.is_dir() {
            std::fs::create_dir_all(target)?;
            for entry in std::fs::read_dir(source)? {
                let entry = entry?;
                mirror_readonly(&entry.path(), &target.join(entry.file_name()))?;
            }
            return Ok(());
        }
        if metadata.is_file() {
            return copy_file_ro(source, target);
        }
        Ok(())
    }

    fn write_file_ro(target: &Path, content: &[u8]) -> io::Result<()> {
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(target, content)?;
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(target)?.permissions();
        permissions.set_mode(0o444);
        std::fs::set_permissions(target, permissions)
    }

    fn copy_file_ro(source: &Path, target: &Path) -> io::Result<()> {
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(source, target)?;
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(target)?.permissions();
        permissions.set_mode(0o444);
        std::fs::set_permissions(target, permissions)
    }

    fn bind(source: &Path, target: &Path) -> io::Result<()> {
        let source_c = cstring(source.as_os_str().as_bytes())?;
        let target_c = cstring(target.as_os_str().as_bytes())?;
        let result = unsafe {
            libc::mount(
                source_c.as_ptr(),
                target_c.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[repr(C)]
    struct MountAttr {
        attr_set: u64,
        attr_clr: u64,
        propagation: u64,
        userns_fd: u64,
    }

    /// Best-effort mount attribute hardening. The bind mount is created by
    /// this user namespace, so mount_setattr normally succeeds; if the kernel
    /// or filesystem refuses, the path-level Landlock rules still apply.
    fn set_mount_attrs(path: &Path, attr_set: u64) -> io::Result<()> {
        let path = cstring(path.as_os_str().as_bytes())?;
        let attr = MountAttr {
            attr_set,
            attr_clr: 0,
            propagation: 0,
            userns_fd: 0,
        };
        let result = unsafe {
            libc::syscall(
                libc::SYS_mount_setattr,
                libc::AT_FDCWD,
                path.as_ptr(),
                0u32,
                &attr as *const MountAttr,
                std::mem::size_of::<MountAttr>(),
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn mount_fs(
        source: &str,
        target: &Path,
        fstype: Option<&str>,
        flags: libc::c_ulong,
        data: Option<&str>,
    ) -> io::Result<()> {
        let source = cstring(source)?;
        let target_c = cstring(target.as_os_str().as_bytes())?;
        let fstype = fstype.map(cstring).transpose()?;
        let data = data.map(cstring).transpose()?;
        let result = unsafe {
            libc::mount(
                source.as_ptr(),
                target_c.as_ptr(),
                fstype
                    .as_ref()
                    .map(|s| s.as_ptr())
                    .unwrap_or(std::ptr::null()),
                flags,
                data.as_ref()
                    .map(|s| s.as_ptr() as *const libc::c_void)
                    .unwrap_or(std::ptr::null()),
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn cstring(value: impl AsRef<[u8]>) -> io::Result<CString> {
        CString::new(value.as_ref())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in sandbox path"))
    }

    fn with_step(step: &str, error: io::Error) -> io::Error {
        io::Error::new(error.kind(), format!("{step}: {error}"))
    }

    #[cfg(test)]
    mod account_contract_tests {
        use super::*;

        /// The synthetic account files must carry exactly the IDs the
        /// launcher's single user-namespace map can produce (SEC-005):
        /// root (0, mapped from the host effective UID) and nobody (65534,
        /// naming convention for unowned artifacts). Homes stay inside the
        /// synthetic sandbox layout.
        #[test]
        fn synthetic_accounts_cover_exactly_the_mapped_id_range() {
            // passwd: name:pass:uid:gid:gecos:home:shell
            let passwd: Vec<Vec<&str>> = synthetic_passwd()
                .lines()
                .map(|line| line.split(':').collect())
                .collect();
            assert_eq!(passwd.len(), 2);
            for fields in &passwd {
                assert_eq!(fields.len(), 7, "passwd line: {fields:?}");
            }
            let uids: Vec<&str> = passwd.iter().map(|fields| fields[2]).collect();
            assert_eq!(uids, vec!["0", "65534"]);
            let homes: Vec<&str> = passwd.iter().map(|fields| fields[5]).collect();
            assert_eq!(homes, vec!["/home/agent", "/nonexistent"]);

            // group: name:pass:gid:members (member list empty here)
            let group: Vec<Vec<&str>> = synthetic_group()
                .lines()
                .map(|line| line.split(':').collect())
                .collect();
            assert_eq!(group.len(), 2);
            for fields in &group {
                assert_eq!(fields.len(), 4, "group line: {fields:?}");
            }
            let gids: Vec<&str> = group.iter().map(|fields| fields[2]).collect();
            assert_eq!(gids, vec!["0", "65534"]);
        }
    }

    #[cfg(test)]
    mod cgroup_tests {
        use super::*;
        use std::path::PathBuf;
        use std::time::{SystemTime, UNIX_EPOCH};

        fn fake_base(controllers: &str, subtree: &str) -> PathBuf {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let base = std::env::temp_dir().join(format!(
                "kongchi-cgroup-test-{}-{stamp}",
                std::process::id()
            ));
            std::fs::create_dir_all(&base).expect("base");
            std::fs::write(base.join("cgroup.controllers"), controllers).expect("controllers");
            std::fs::write(base.join("cgroup.subtree_control"), subtree).expect("subtree");
            base
        }

        fn limits() -> crate::CgroupLimits {
            crate::CgroupLimits {
                enabled: true,
                manager: false,
                memory_max_bytes: 1024,
                pids_max: 7,
                cpu_quota_us: 50_000,
                cpu_period_us: 100_000,
            }
        }

        #[test]
        fn applies_limits_and_enables_controllers() {
            let base = fake_base("cpu memory pids", "");
            let dir = match prepare_cgroup_at(&base, "kid", &limits()) {
                CgroupSetup::Applied(dir) => dir,
                CgroupSetup::Disabled => panic!("unexpectedly disabled"),
                CgroupSetup::Unavailable(reason) => panic!("unavailable: {reason}"),
            };
            assert_eq!(
                std::fs::read_to_string(dir.join("memory.max")).unwrap(),
                "1024"
            );
            assert_eq!(std::fs::read_to_string(dir.join("pids.max")).unwrap(), "7");
            assert_eq!(
                std::fs::read_to_string(dir.join("cpu.max")).unwrap(),
                "50000 100000"
            );
            assert_eq!(
                std::fs::read_to_string(dir.join("memory.oom.group")).unwrap(),
                "1"
            );
            let subtree = std::fs::read_to_string(base.join("cgroup.subtree_control")).unwrap();
            assert!(subtree.contains("+memory"));
            assert!(subtree.contains("+pids"));
            assert!(subtree.contains("+cpu"));
            cleanup_cgroup(&dir);
            // The fake cgroup has regular files, so rmdir cannot succeed the
            // way it does in cgroupfs; the kill write is the observable part.
            assert_eq!(
                std::fs::read_to_string(dir.join("cgroup.kill")).unwrap_or_default(),
                "1"
            );
            let _ = std::fs::remove_dir_all(&dir);
            assert!(!dir.exists());
            let _ = std::fs::remove_dir_all(base);
        }

        #[test]
        fn reports_missing_controllers_without_failing() {
            let base = fake_base("cpu memory", "cpu memory");
            match prepare_cgroup_at(&base, "kid", &limits()) {
                CgroupSetup::Unavailable(reason) => assert!(reason.contains("pids")),
                _ => panic!("expected unavailable"),
            }
            let _ = std::fs::remove_dir_all(base);
        }

        #[test]
        fn undelegated_subtree_is_unavailable() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let base = fake_base("cpu memory pids", "");
                let control = base.join("cgroup.subtree_control");
                std::fs::set_permissions(&control, std::fs::Permissions::from_mode(0o444))
                    .expect("chmod");
                if unsafe { libc::geteuid() } == 0 {
                    return;
                }
                match prepare_cgroup_at(&base, "kid", &limits()) {
                    CgroupSetup::Unavailable(reason) => {
                        assert!(reason.contains("not delegated"), "{reason}")
                    }
                    _ => panic!("expected unavailable"),
                }
                assert!(!base.join("kid").exists());
                let _ = std::fs::remove_dir_all(base);
            }
        }

        #[test]
        fn disabled_limits_create_nothing() {
            let base = fake_base("cpu memory pids", "cpu memory pids");
            let disabled = crate::CgroupLimits {
                enabled: false,
                ..limits()
            };
            assert!(matches!(
                prepare_cgroup_at(&base, "kid", &disabled),
                CgroupSetup::Disabled
            ));
            assert!(!base.join("kid").exists());
            let _ = std::fs::remove_dir_all(base);
        }

        #[test]
        fn manager_takeover_moves_processes_before_retrying() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if unsafe { libc::geteuid() } == 0 {
                    return;
                }
                let base = fake_base("cpu memory pids", "");
                std::fs::write(base.join("cgroup.procs"), "1234\n").expect("procs");
                let control = base.join("cgroup.subtree_control");
                std::fs::set_permissions(&control, std::fs::Permissions::from_mode(0o444))
                    .expect("chmod");
                let mut limited = limits();
                limited.manager = true;
                match prepare_cgroup_at(&base, "kid", &limited) {
                    CgroupSetup::Unavailable(reason) => {
                        assert!(reason.contains("not delegated"), "{reason}")
                    }
                    _ => panic!("expected unavailable"),
                }
                let moved =
                    std::fs::read_to_string(base.join("manager/cgroup.procs")).unwrap_or_default();
                assert_eq!(moved.trim(), "1234");
                let _ = std::fs::remove_dir_all(base);
            }
        }
    }

    #[cfg(test)]
    mod path_policy_tests {
        use super::*;

        #[test]
        fn nix_env_tokens_accept_trusted_and_plain_flags() {
            // Plain flags and word tokens pass.
            assert!(nix_env_token_ok("-O2"));
            assert!(nix_env_token_ok("-static"));
            assert!(nix_env_token_ok("-DNAME=value"));
            // Trusted absolute system paths pass.
            assert!(nix_env_token_ok("-L/nix/store/abc123/lib"));
            assert!(nix_env_token_ok("-isystem/usr/include"));
            assert!(nix_env_value_ok(
                "-rpath/nix/store/abc/lib -L/run/current-system/lib"
            ));
        }

        #[test]
        fn nix_env_tokens_reject_host_specific_paths() {
            // Relative paths would disclose the deployment layout.
            assert!(!nix_env_token_ok("-L./lib"));
            assert!(!nix_env_token_ok("-rpath/home/john/work/lib"));
            // A host home directory mixed with flags fails the whole value.
            assert!(!nix_env_value_ok(
                "-rpath /home/john/.local/share/kongchi/nix/devshell-worktrees/x/outputs/out/lib"
            ));
            // A single untrusted token drops the variable.
            assert!(!nix_env_value_ok("-O2 -L/work/lib"));
        }

        #[test]
        fn mountinfo_fields_unescape_octal_sequences() {
            assert_eq!(
                unescape_mountinfo_field("/run/user/1000\\040x"),
                "/run/user/1000 x"
            );
            assert_eq!(unescape_mountinfo_field("/mnt\\011tab"), "/mnt\ttab");
            assert_eq!(unescape_mountinfo_field("/mnt\\012line"), "/mnt\nline");
            assert_eq!(unescape_mountinfo_field("/mnt\\134slash"), "/mnt\\slash");
            // Unknown escapes pass through literally.
            assert_eq!(unescape_mountinfo_field("/mnt\\0z9"), "/mnt\\0z9");
            // Plain fields are unchanged.
            assert_eq!(unescape_mountinfo_field("/nix/store"), "/nix/store");
        }

        #[test]
        fn proc_entry_pid_parses_numeric_process_entries() {
            // Watchdog kill sweep (v2 V2-32): /proc entries are pids or
            // regular files; only numeric names are processes.
            assert_eq!(proc_entry_pid(std::ffi::OsStr::new("42")), Some(42));
            assert_eq!(proc_entry_pid(std::ffi::OsStr::new("1")), Some(1));
            assert_eq!(proc_entry_pid(std::ffi::OsStr::new("mounts")), None);
            assert_eq!(proc_entry_pid(std::ffi::OsStr::new("self")), None);
            assert_eq!(proc_entry_pid(std::ffi::OsStr::new("0")), None);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod env_tests {
    use super::linux::load_extra_env;
    use std::ffi::CString;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    static LOCK: Mutex<()> = Mutex::new(());

    fn unique(prefix: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "{prefix}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn worktree() -> PathBuf {
        let path = unique("kongchi-sandbox-worktree");
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn write_env(body: &str) -> PathBuf {
        let path = unique("kongchi-env-test").with_extension("json");
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(body.as_bytes()).unwrap();
        path
    }

    fn load(path: &Path, worktree: &Path) -> std::io::Result<super::BTreeMap<String, String>> {
        std::env::set_var(crate::SandboxExtras::ENV_FILE, path);
        let result = load_extra_env(worktree);
        std::env::remove_var(crate::SandboxExtras::ENV_FILE);
        result
    }

    #[test]
    fn reads_allowlisted_environment_pairs() {
        let _guard = LOCK.lock().unwrap();
        let worktree = worktree();
        let path = write_env(r#"{"PATH":"/nix/store/test/bin","PYTHONPATH":"/nix/store/py"}"#);
        let env = load(&path, &worktree).unwrap();
        assert_eq!(
            env.get("PATH").map(String::as_str),
            Some("/nix/store/test/bin:/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin:/usr/bin:/bin")
        );
        assert_eq!(
            env.get("PYTHONPATH").map(String::as_str),
            Some("/nix/store/py")
        );
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_dir_all(worktree);
    }

    #[test]
    fn drops_task_writable_search_paths() {
        let _guard = LOCK.lock().unwrap();
        let worktree = worktree();
        let path = write_env(
            r#"{"PATH":"/work/bin:/nix/store/tool/bin","LD_LIBRARY_PATH":"/work/lib:/nix/store/lib","PYTHONPATH":"/work/py","NIX_CC":"/work/cc","NIX_LDFLAGS":"-L./lib"}"#,
        );
        let env = load(&path, &worktree).unwrap();
        assert_eq!(
            env.get("PATH").map(String::as_str),
            Some("/nix/store/tool/bin:/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin:/usr/bin:/bin")
        );
        assert_eq!(
            env.get("LD_LIBRARY_PATH").map(String::as_str),
            Some("/nix/store/lib")
        );
        assert!(!env.contains_key("PYTHONPATH"));
        assert!(!env.contains_key("NIX_CC"));
        assert!(!env.contains_key("NIX_LDFLAGS"));
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_dir_all(worktree);
    }

    #[test]
    fn rejects_loader_hooks_and_keys_outside_the_allowlist() {
        let _guard = LOCK.lock().unwrap();
        let worktree = worktree();
        for body in [
            r#"{"LD_PRELOAD":"/nix/store/evil.so"}"#,
            r#"{"BASH_ENV":"/work/hook"}"#,
            r#"{"HOME":"/work/home"}"#,
            r#"{"SHELLOPTS":"xtrace"}"#,
            r#"{"PATH":"/nix/store/test/bin","BAD-KEY":"x"}"#,
            r#"{"KONGCHI_SANDBOX_ENV_FILE":"/tmp/other.json"}"#,
        ] {
            let path = write_env(body);
            assert!(load(&path, &worktree).is_err(), "accepted {body}");
            let _ = std::fs::remove_file(path);
        }
        let _ = std::fs::remove_dir_all(worktree);
    }

    #[test]
    fn rejects_unsafe_env_file_paths() {
        let _guard = LOCK.lock().unwrap();
        let worktree = worktree();

        let inside = worktree.join("env.json");
        std::fs::write(&inside, r#"{"PATH":"/nix/store/test/bin"}"#).unwrap();
        assert!(load(&inside, &worktree).is_err());
        let _ = std::fs::remove_file(&inside);

        let target = write_env(r#"{"PATH":"/nix/store/test/bin"}"#);
        let link = unique("kongchi-env-link").with_extension("json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(load(&link, &worktree).is_err());
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&target);

        assert!(load(Path::new("relative.json"), &worktree).is_err());
        assert!(load(Path::new(""), &worktree).is_err());

        let fifo = unique("kongchi-env-fifo");
        let fifo_c = CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        let created = unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) };
        assert_eq!(created, 0, "mkfifo: {}", std::io::Error::last_os_error());
        assert!(load(&fifo, &worktree).is_err());
        let _ = std::fs::remove_file(&fifo);

        let _ = std::fs::remove_dir_all(worktree);
    }

    #[test]
    fn rejects_files_whose_actual_size_exceeds_the_bound() {
        let _guard = LOCK.lock().unwrap();
        let worktree = worktree();
        let path = write_env(&" ".repeat(256 * 1024 + 1));
        assert!(load(&path, &worktree).is_err());
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_dir_all(worktree);
    }

    #[test]
    fn rejects_malformed_env_file_bodies() {
        let _guard = LOCK.lock().unwrap();
        let worktree = worktree();
        // Non-JSON text, non-object JSON, and broken syntax all fail closed
        // rather than falling back to an empty environment.
        for body in [
            "not json at all",
            r#"["PATH"]"#,
            r#""just a string""#,
            "42",
            r#"{"PATH": "#,
        ] {
            let path = write_env(body);
            assert!(load(&path, &worktree).is_err(), "accepted {body}");
            let _ = std::fs::remove_file(path);
        }
        let _ = std::fs::remove_dir_all(worktree);
    }

    #[test]
    fn rejects_non_string_env_values() {
        let _guard = LOCK.lock().unwrap();
        let worktree = worktree();
        // Values must be strings; numbers, arrays, and null are rejected even
        // when the key itself is on the allowlist.
        for body in [
            r#"{"PATH": 5}"#,
            r#"{"CARGO_TARGET_DIR": ["/cache/cargo"]}"#,
            r#"{"GOPROXY": null}"#,
            r#"{"npm_config_cache": {"path": "/cache/npm"}}"#,
        ] {
            let path = write_env(body);
            assert!(load(&path, &worktree).is_err(), "accepted {body}");
            let _ = std::fs::remove_file(path);
        }
        let _ = std::fs::remove_dir_all(worktree);
    }

    #[test]
    fn accepts_build_cache_environment() {
        let _guard = LOCK.lock().unwrap();
        let worktree = worktree();
        let path = write_env(
            r#"{"CARGO_TARGET_DIR":"/cache/cargo","CARGO_HOME":"/cache/cargo-home","CARGO_NET_OFFLINE":"true","npm_config_cache":"/cache/npm","GOPROXY":"off","BUNDLE_PATH":"/cache/bundle"}"#,
        );
        let env = load(&path, &worktree).unwrap();
        assert_eq!(
            env.get("CARGO_TARGET_DIR").map(String::as_str),
            Some("/cache/cargo")
        );
        assert_eq!(
            env.get("CARGO_NET_OFFLINE").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            env.get("npm_config_cache").map(String::as_str),
            Some("/cache/npm")
        );
        assert_eq!(env.get("GOPROXY").map(String::as_str), Some("off"));
        assert_eq!(
            env.get("BUNDLE_PATH").map(String::as_str),
            Some("/cache/bundle")
        );
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_dir_all(worktree);
    }

    #[test]
    fn accepts_uv_build_cache_environment() {
        let _guard = LOCK.lock().unwrap();
        let worktree = worktree();
        // The uv warm/check knobs pass the sandbox allowlist: UV_CACHE_DIR is
        // a validated absolute cache path, UV_OFFLINE is the offline knob.
        let path = write_env(r#"{"UV_CACHE_DIR":"/cache/uv","UV_OFFLINE":"1"}"#);
        let env = load(&path, &worktree).unwrap();
        assert_eq!(
            env.get("UV_CACHE_DIR").map(String::as_str),
            Some("/cache/uv")
        );
        assert_eq!(env.get("UV_OFFLINE").map(String::as_str), Some("1"));
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_dir_all(worktree);
    }

    #[test]
    fn drops_unsafe_build_cache_paths() {
        let _guard = LOCK.lock().unwrap();
        let worktree = worktree();
        // A relative or worktree-pointing cache path is dropped; the build
        // still runs (with default paths) rather than failing on the env file.
        let path = write_env(
            r#"{"CARGO_TARGET_DIR":"relative/target","CARGO_HOME":"/work/../etc","npm_config_cache":"/cache/npm"}"#,
        );
        let env = load(&path, &worktree).unwrap();
        assert!(!env.contains_key("CARGO_TARGET_DIR"));
        assert!(!env.contains_key("CARGO_HOME"));
        assert_eq!(
            env.get("npm_config_cache").map(String::as_str),
            Some("/cache/npm")
        );
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_dir_all(worktree);
    }
}
