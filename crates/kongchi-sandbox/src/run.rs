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

use std::ffi::CString;
use std::io;
use std::path::Path;

#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;

pub fn run(root: &Path, command: &[String], timeout_secs: u64) -> io::Result<i32> {
    if command.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sandbox needs a command",
        ));
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (root, timeout_secs);
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the Kongchi sandbox requires Linux",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        linux::run(root, command, timeout_secs)
    }
}

/// Internal mode: already inside `unshare -Ur -m -p -n -i -u`.
pub fn enter(rootfs: &Path, worktree: &Path, command: &[String]) -> io::Result<i32> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (rootfs, worktree, command);
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the Kongchi sandbox requires Linux",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        linux::enter(rootfs, worktree, command)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    pub fn run(root: &Path, command: &[String], timeout_secs: u64) -> io::Result<i32> {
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
        let rootfs = std::env::temp_dir().join(format!("kongchi-sandbox-{}", std::process::id()));
        if rootfs.exists() {
            std::fs::remove_dir_all(&rootfs)?;
        }
        std::fs::create_dir_all(&rootfs)?;

        let self_exe = std::env::current_exe()?;
        let mut child = std::process::Command::new("unshare")
            .args(["-Ur", "-C", "-m", "-p", "-n", "-i", "-u", "-f"])
            .arg(self_exe)
            .arg("__enter")
            .arg("--root")
            .arg(&rootfs)
            .arg("--worktree")
            .arg(&worktree)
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

        let pid = child.id() as i32;
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs.max(1));
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if std::time::Instant::now() >= deadline => {
                    // Kill the whole sandbox process group, including the
                    // namespace init and any descendants.
                    unsafe {
                        libc::kill(-pid, libc::SIGKILL);
                    }
                    let _ = child.wait();
                    let _ = std::fs::remove_dir_all(&rootfs);
                    return Ok(124);
                }
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
                Err(error) => {
                    unsafe {
                        libc::kill(-pid, libc::SIGKILL);
                    }
                    let _ = child.wait();
                    let _ = std::fs::remove_dir_all(&rootfs);
                    return Err(error);
                }
            }
        };

        let _ = std::fs::remove_dir_all(&rootfs);
        if let Some(code) = status.code() {
            Ok(code)
        } else {
            Ok(1)
        }
    }

    pub fn enter(rootfs: &Path, worktree: &Path, command: &[String]) -> io::Result<i32> {
        mount_private().map_err(|error| with_step("make mounts private", error))?;
        build_root(worktree, rootfs).map_err(|error| with_step("build rootfs", error))?;
        mount_fs(
            "proc",
            &rootfs.join("proc"),
            Some("proc"),
            libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
            None,
        )
        .map_err(|error| with_step("mount proc before pivot", error))?;
        mask_proc_sys(rootfs).map_err(|error| with_step("mask /proc/sys", error))?;
        enter_root(rootfs).map_err(|error| with_step("pivot_root", error))?;
        unsafe {
            child_setup(command).map_err(|error| with_step("enter root", error))?;
        }
        Ok(0)
    }

    unsafe fn child_setup(command: &[String]) -> io::Result<()> {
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
        let nproc = libc::rlimit {
            rlim_cur: 512,
            rlim_max: 512,
        };
        libc::setrlimit(libc::RLIMIT_NPROC, &nproc);
        let fsize = libc::rlimit {
            rlim_cur: 1024 * 1024 * 1024,
            rlim_max: 1024 * 1024 * 1024,
        };
        libc::setrlimit(libc::RLIMIT_FSIZE, &fsize);

        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        // Stay in the launcher's process group so a timeout can kill the whole
        // sandbox, including descendants.

        // Fail closed: without both confinement layers the command must not run.
        crate::landlock::restrict(
            &[
                "/work",
                "/tmp",
                "/home/agent",
                "/dev",
                "/dev/pts",
                "/dev/shm",
            ],
            &["/", "/proc"],
        )
        .map_err(|error| with_step("install Landlock rules", error))?;
        crate::seccomp::install().map_err(|error| with_step("install seccomp filter", error))?;
        drop_capabilities().map_err(|error| with_step("drop capabilities", error))?;

        let work = cstring("/work")?;
        if libc::chdir(work.as_ptr()) != 0 {
            return Err(with_step("chdir /work", io::Error::last_os_error()));
        }
        exec(command).map_err(|error| with_step("exec", error))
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

    fn exec(command: &[String]) -> io::Result<()> {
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

        let path = cstring(
            "PATH=/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin:/usr/bin:/bin",
        )?;
        let home = cstring("HOME=/home/agent")?;
        let tmp = cstring("TMPDIR=/tmp")?;
        let lang = cstring("LANG=C.UTF-8")?;
        let term = cstring("TERM=xterm-256color")?;
        let envp = [
            path.as_ptr(),
            home.as_ptr(),
            tmp.as_ptr(),
            lang.as_ptr(),
            term.as_ptr(),
            std::ptr::null(),
        ];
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

    fn build_root(worktree: &Path, rootfs: &Path) -> io::Result<()> {
        mount_fs(
            "tmpfs",
            rootfs,
            Some("tmpfs"),
            libc::MS_NOSUID | libc::MS_NODEV,
            Some("size=2G"),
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

        // Do not bind host paths that live on writable mounts. Mirror the
        // small tooling and account files instead: links into /nix/store stay
        // links, everything else is copied read-only.
        for path in ["/usr", "/bin", "/lib", "/lib64", "/etc/ssl"] {
            let source = Path::new(path);
            if source.exists() {
                mirror_readonly(source, &rootfs.join(path.trim_start_matches('/')))?;
            }
        }
        for path in [
            "/etc/passwd",
            "/etc/group",
            "/etc/nsswitch.conf",
            "/etc/localtime",
            "/etc/hosts",
        ] {
            let source = Path::new(path);
            if source.exists() {
                copy_file_ro(source, &rootfs.join(path.trim_start_matches('/')))?;
            }
        }

        bind_rw(worktree, &rootfs.join("work"))?;
        protect_git_metadata(rootfs)?;
        mount_fs(
            "tmpfs",
            &rootfs.join("tmp"),
            Some("tmpfs"),
            libc::MS_NOSUID | libc::MS_NODEV,
            Some("size=256M"),
        )?;
        mount_fs(
            "tmpfs",
            &rootfs.join("home/agent"),
            Some("tmpfs"),
            libc::MS_NOSUID | libc::MS_NODEV,
            Some("size=256M"),
        )?;
        mount_fs(
            "tmpfs",
            &rootfs.join("dev"),
            Some("tmpfs"),
            libc::MS_NOSUID,
            Some("size=64M"),
        )?;
        std::fs::create_dir_all(rootfs.join("dev/pts"))?;
        std::fs::create_dir_all(rootfs.join("dev/shm"))?;
        mount_fs(
            "tmpfs",
            &rootfs.join("dev/shm"),
            Some("tmpfs"),
            libc::MS_NOSUID | libc::MS_NODEV,
            Some("size=64M"),
        )?;
        mount_fs(
            "devpts",
            &rootfs.join("dev/pts"),
            Some("devpts"),
            libc::MS_NOSUID | libc::MS_NOEXEC,
            Some("newinstance,ptmxmode=0666,mode=0620"),
        )?;
        // Device-node bind mounts are denied by the kernel in this unprivileged
        // user namespace. Use writable regular files as the /dev/null and
        // /dev/zero stand-ins for this launcher iteration; getrandom(2) covers
        // most randomness needs. Device-node support is a later hardening item.
        for device in ["null", "zero", "full", "random", "urandom"] {
            let target = rootfs.join("dev").join(device);
            std::fs::write(&target, [])?;
            let mut permissions = std::fs::metadata(&target)?.permissions();
            use std::os::unix::fs::PermissionsExt;
            permissions.set_mode(0o666);
            std::fs::set_permissions(&target, permissions)?;
        }
        std::os::unix::fs::symlink("pts/ptmx", rootfs.join("dev/ptmx"))?;
        Ok(())
    }

    /// `/proc/sys` exposes global (non-namespaced) host sysctls such as
    /// `kernel.core_pattern`. Hide it behind an empty directory; the sandbox
    /// has no reason to read host kernel tuning.
    fn mask_proc_sys(rootfs: &Path) -> io::Result<()> {
        let empty = rootfs.join(".proc-sys-empty");
        std::fs::create_dir_all(&empty)?;
        bind(&empty, &rootfs.join("proc").join("sys"))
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
    /// sources that the host already mounted read-only.
    fn source_is_read_only(source: &Path) -> bool {
        let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo") else {
            return false;
        };
        let canonical = std::fs::canonicalize(source).unwrap_or_else(|_| source.to_path_buf());
        let mut best_length = 0usize;
        let mut best_read_only = false;
        for line in mountinfo.lines() {
            let fields: Vec<&str> = line.split(' ').collect();
            if fields.len() < 6 {
                continue;
            }
            let mount_point = fields[4];
            if canonical.starts_with(mount_point) && mount_point.len() >= best_length {
                best_length = mount_point.len();
                best_read_only = fields[5].split(',').any(|option| option == "ro");
            }
        }
        best_length > 0 && best_read_only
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
        if metadata.file_type().is_file() {
            let content = std::fs::read(&target)?;
            let guard = rootfs.join(".git-pointer-guard");
            std::fs::write(&guard, content)?;
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = std::fs::metadata(&guard)?.permissions();
            permissions.set_mode(0o444);
            std::fs::set_permissions(&guard, permissions)?;
            bind(&guard, &target)?;
        } else if metadata.is_dir() {
            mount_fs(
                "tmpfs",
                &target,
                Some("tmpfs"),
                libc::MS_NOSUID | libc::MS_NODEV,
                Some("size=1M"),
            )?;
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
}
