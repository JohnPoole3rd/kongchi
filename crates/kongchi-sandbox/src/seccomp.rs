//! Seccomp deny list for the task sandbox.
//!
//! This is a fail-closed filter: if the filter cannot be installed, the exec
//! path returns an error and the command does not run. Network and filesystem
//! confinement is provided by namespaces and Landlock; this filter removes
//! kernel surfaces that a sandboxed build or test has no reason to use.

use std::io;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7;

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const SECCOMP_MODE_FILTER: libc::c_ulong = 2;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;

#[cfg(target_os = "linux")]
fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

#[cfg(target_os = "linux")]
fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

/// Install the seccomp filter on the calling thread. The default is a denylist;
/// set `KONGCHI_SECCOMP_ALLOWLIST=1` for the experimental allowlist mode.
pub fn install() -> io::Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "seccomp requires Linux",
        ))
    }
    #[cfg(target_os = "linux")]
    {
        if allowlist_enabled() {
            install_allowlist()
        } else {
            install_denylist()
        }
    }
}

#[cfg(target_os = "linux")]
fn allowlist_enabled() -> bool {
    matches!(
        std::env::var("KONGCHI_SECCOMP_ALLOWLIST").as_deref(),
        Ok("1") | Ok("true") | Ok("yes")
    )
}

#[cfg(target_os = "linux")]
fn install_program(mut filters: Vec<libc::sock_filter>) -> io::Result<()> {
    let program = libc::sock_fprog {
        len: filters.len() as u16,
        filter: filters.as_mut_ptr(),
    };
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            &program as *const libc::sock_fprog,
            0,
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn header_filters() -> Vec<libc::sock_filter> {
    vec![
        // Verify the syscall architecture before looking at the syscall number.
        stmt(BPF_LD | BPF_W | BPF_ABS, 4),
        jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH, 1, 0),
        stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        stmt(BPF_LD | BPF_W | BPF_ABS, 0),
        // The x32 ABI shares AUDIT_ARCH_X86_64 and sets bit 30 in the syscall
        // number. Deny it entirely rather than letting x32 variants bypass the
        // 64-bit rules.
        jump(BPF_JMP | BPF_JSET | BPF_K, 0x4000_0000, 0, 1),
        stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | libc::ENOSYS as u32),
    ]
}

#[cfg(target_os = "linux")]
fn install_denylist() -> io::Result<()> {
    install_program(denylist_filters())
}

/// Build the deny-list seccomp program. Split out from installation so the
/// filter layout can be unit-tested without installing it.
#[cfg(target_os = "linux")]
fn denylist_filters() -> Vec<libc::sock_filter> {
    let blocked: &[libc::c_long] = &[
        libc::SYS_mount,
        libc::SYS_umount2,
        // Legacy umount(2) (x86_64 syscall 160). The rest of the deny list
        // uses portable `libc::SYS_*` constants; this raw literal is the
        // one exception, gated to the sandbox's target architectures
        // (x86_64 and aarch64 — the same set `AUDIT_ARCH` above covers).
        // aarch64 has no separate umount syscall, so it needs no entry. If
        // another architecture is ever enabled, add its umount-family
        // numbers here alongside an `AUDIT_ARCH` definition. Without the
        // legacy entry a task can re-acquire capabilities via capset and
        // dismantle its own sandbox mounts through the legacy syscall.
        // (The literal is used because recent libc releases no longer
        // export a SYS_umount const — x86_64 moved to umount2; the legacy
        // number stays valid.)
        #[cfg(target_arch = "x86_64")]
        160,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_setns,
        libc::SYS_unshare,
        libc::SYS_open_tree,
        libc::SYS_move_mount,
        libc::SYS_fsopen,
        libc::SYS_fsconfig,
        libc::SYS_fsmount,
        libc::SYS_fspick,
        libc::SYS_mount_setattr,
        libc::SYS_quotactl,
        libc::SYS_quotactl_fd,
        libc::SYS_kcmp,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_process_madvise,
        libc::SYS_pidfd_getfd,
        libc::SYS_sethostname,
        libc::SYS_setdomainname,
        libc::SYS_iopl,
        libc::SYS_ioperm,
        libc::SYS_modify_ldt,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_acct,
        libc::SYS_settimeofday,
        libc::SYS_clock_settime,
        libc::SYS_adjtimex,
        libc::SYS_syslog,
        libc::SYS_open_by_handle_at,
        libc::SYS_name_to_handle_at,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
    ];

    let mut filters = header_filters();
    // clone3 takes a pointer to a flags struct, which this filter cannot
    // inspect safely. Answer ENOSYS so libc runtimes fall back to the older
    // clone syscall, whose flags this filter can inspect. Returning EPERM
    // instead would break thread creation: glibc >= 2.34 (pthread_create via
    // clone3) only retries with clone on ENOSYS and fails hard on EPERM.
    filters.push(jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        libc::SYS_clone3 as u32,
        0,
        1,
    ));
    filters.push(stmt(
        BPF_RET | BPF_K,
        SECCOMP_RET_ERRNO | libc::ENOSYS as u32,
    ));
    // Classic seccomp can inspect clone's flags. Permit ordinary thread
    // creation but reject namespace-creating clones, which cannot be mapped
    // by the parent and would otherwise leave a partially privileged child.
    let namespace_flags = (libc::CLONE_NEWUSER
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWNET
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWCGROUP) as u32;
    filters.push(jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        libc::SYS_clone as u32,
        0,
        3,
    ));
    filters.push(stmt(BPF_LD | BPF_W | BPF_ABS, 16));
    filters.push(jump(BPF_JMP | BPF_JSET | BPF_K, namespace_flags, 0, 1));
    filters.push(stmt(
        BPF_RET | BPF_K,
        SECCOMP_RET_ERRNO | libc::EPERM as u32,
    ));
    // clone3 takes a pointer to a flags struct, which this filter cannot
    // inspect safely. ENOSYS (rather than a blanket EPERM) tells runtimes
    // such as libuv/glibc that the syscall is unavailable, so they fall back
    // to the inspectable clone syscall instead of failing thread creation
    // outright (v1 D-01).
    filters.push(jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        libc::SYS_clone3 as u32,
        0,
        1,
    ));
    filters.push(stmt(
        BPF_RET | BPF_K,
        SECCOMP_RET_ERRNO | libc::ENOSYS as u32,
    ));
    filters.reserve(blocked.len() * 2 + 1);
    for &number in blocked {
        filters.push(jump(BPF_JMP | BPF_JEQ | BPF_K, number as u32, 0, 1));
        filters.push(stmt(
            BPF_RET | BPF_K,
            SECCOMP_RET_ERRNO | libc::EPERM as u32,
        ));
    }
    filters.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    filters
}

/// Experimental allowlist. Unknown syscalls fail with ENOSYS so libc and
/// runtimes can fall back to older syscalls. Enable with
/// `KONGCHI_SECCOMP_ALLOWLIST=1`.
#[cfg(target_os = "linux")]
fn install_allowlist() -> io::Result<()> {
    let mut filters = header_filters();
    filters.reserve(ALLOWED.len() * 2 + 1);
    for &number in ALLOWED {
        filters.push(jump(BPF_JMP | BPF_JEQ | BPF_K, number as u32, 0, 1));
        filters.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    }
    filters.push(stmt(
        BPF_RET | BPF_K,
        SECCOMP_RET_ERRNO | libc::ENOSYS as u32,
    ));
    install_program(filters)
}

#[cfg(target_os = "linux")]
const ALLOWED: &[libc::c_long] = &[
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_open,
    libc::SYS_openat,
    libc::SYS_openat2,
    libc::SYS_close,
    libc::SYS_close_range,
    libc::SYS_stat,
    libc::SYS_fstat,
    libc::SYS_lstat,
    libc::SYS_newfstatat,
    libc::SYS_statx,
    libc::SYS_statfs,
    libc::SYS_fstatfs,
    libc::SYS_lseek,
    libc::SYS_readahead,
    libc::SYS_fadvise64,
    libc::SYS_sync_file_range,
    libc::SYS_pread64,
    libc::SYS_pwrite64,
    libc::SYS_readv,
    libc::SYS_writev,
    libc::SYS_preadv,
    libc::SYS_pwritev,
    libc::SYS_preadv2,
    libc::SYS_pwritev2,
    libc::SYS_access,
    libc::SYS_faccessat,
    libc::SYS_faccessat2,
    libc::SYS_pipe,
    libc::SYS_pipe2,
    libc::SYS_dup,
    libc::SYS_dup2,
    libc::SYS_dup3,
    libc::SYS_fcntl,
    libc::SYS_flock,
    libc::SYS_fsync,
    libc::SYS_fdatasync,
    libc::SYS_sync,
    libc::SYS_syncfs,
    libc::SYS_truncate,
    libc::SYS_ftruncate,
    libc::SYS_fallocate,
    libc::SYS_getdents,
    libc::SYS_getdents64,
    libc::SYS_mkdir,
    libc::SYS_mkdirat,
    libc::SYS_rmdir,
    libc::SYS_unlink,
    libc::SYS_unlinkat,
    libc::SYS_rename,
    libc::SYS_renameat,
    libc::SYS_renameat2,
    libc::SYS_link,
    libc::SYS_linkat,
    libc::SYS_symlink,
    libc::SYS_symlinkat,
    libc::SYS_readlink,
    libc::SYS_readlinkat,
    libc::SYS_chmod,
    libc::SYS_fchmod,
    libc::SYS_fchmodat,
    libc::SYS_chown,
    libc::SYS_fchown,
    libc::SYS_lchown,
    libc::SYS_fchownat,
    libc::SYS_getxattr,
    libc::SYS_lgetxattr,
    libc::SYS_fgetxattr,
    libc::SYS_setxattr,
    libc::SYS_lsetxattr,
    libc::SYS_fsetxattr,
    libc::SYS_listxattr,
    libc::SYS_llistxattr,
    libc::SYS_flistxattr,
    libc::SYS_removexattr,
    libc::SYS_lremovexattr,
    libc::SYS_fremovexattr,
    libc::SYS_utime,
    libc::SYS_utimes,
    libc::SYS_utimensat,
    libc::SYS_futimesat,
    libc::SYS_mknod,
    libc::SYS_mknodat,
    libc::SYS_mmap,
    libc::SYS_mprotect,
    libc::SYS_munmap,
    libc::SYS_mremap,
    libc::SYS_madvise,
    libc::SYS_mlock,
    libc::SYS_munlock,
    libc::SYS_mlockall,
    libc::SYS_munlockall,
    libc::SYS_mincore,
    libc::SYS_brk,
    libc::SYS_arch_prctl,
    libc::SYS_set_tid_address,
    libc::SYS_set_robust_list,
    libc::SYS_rseq,
    libc::SYS_membarrier,
    libc::SYS_getpid,
    libc::SYS_getppid,
    libc::SYS_gettid,
    libc::SYS_getuid,
    libc::SYS_geteuid,
    libc::SYS_getgid,
    libc::SYS_getegid,
    libc::SYS_getgroups,
    libc::SYS_setuid,
    libc::SYS_setgid,
    libc::SYS_setresuid,
    libc::SYS_setresgid,
    libc::SYS_getresuid,
    libc::SYS_getresgid,
    libc::SYS_setpgid,
    libc::SYS_getpgid,
    libc::SYS_getpgrp,
    libc::SYS_getsid,
    libc::SYS_setsid,
    libc::SYS_uname,
    libc::SYS_getrlimit,
    libc::SYS_setrlimit,
    libc::SYS_prlimit64,
    libc::SYS_getrusage,
    libc::SYS_umask,
    libc::SYS_chdir,
    libc::SYS_fchdir,
    libc::SYS_getcwd,
    libc::SYS_prctl,
    libc::SYS_seccomp,
    libc::SYS_capget,
    libc::SYS_capset,
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_sigaltstack,
    libc::SYS_kill,
    libc::SYS_tkill,
    libc::SYS_tgkill,
    libc::SYS_rt_sigqueueinfo,
    libc::SYS_rt_tgsigqueueinfo,
    libc::SYS_rt_sigtimedwait,
    libc::SYS_rt_sigsuspend,
    libc::SYS_pause,
    libc::SYS_alarm,
    libc::SYS_setitimer,
    libc::SYS_getitimer,
    libc::SYS_nanosleep,
    libc::SYS_clock_nanosleep,
    libc::SYS_clock_gettime,
    libc::SYS_clock_getres,
    libc::SYS_gettimeofday,
    libc::SYS_time,
    libc::SYS_timer_create,
    libc::SYS_timer_settime,
    libc::SYS_timer_gettime,
    libc::SYS_timer_getoverrun,
    libc::SYS_timer_delete,
    libc::SYS_futex,
    libc::SYS_sched_yield,
    libc::SYS_sched_getaffinity,
    libc::SYS_sched_setaffinity,
    libc::SYS_sched_getparam,
    libc::SYS_sched_getscheduler,
    libc::SYS_sched_setscheduler,
    libc::SYS_sched_get_priority_max,
    libc::SYS_sched_get_priority_min,
    libc::SYS_getpriority,
    libc::SYS_setpriority,
    libc::SYS_wait4,
    libc::SYS_waitid,
    libc::SYS_clone,
    libc::SYS_clone3,
    libc::SYS_fork,
    libc::SYS_vfork,
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_exit,
    libc::SYS_exit_group,
    libc::SYS_socket,
    libc::SYS_socketpair,
    libc::SYS_bind,
    libc::SYS_connect,
    libc::SYS_listen,
    libc::SYS_accept,
    libc::SYS_accept4,
    libc::SYS_sendto,
    libc::SYS_recvfrom,
    libc::SYS_sendmsg,
    libc::SYS_recvmsg,
    libc::SYS_shutdown,
    libc::SYS_getsockname,
    libc::SYS_getpeername,
    libc::SYS_setsockopt,
    libc::SYS_getsockopt,
    libc::SYS_sendmmsg,
    libc::SYS_recvmmsg,
    libc::SYS_epoll_create1,
    libc::SYS_epoll_ctl,
    libc::SYS_epoll_wait,
    libc::SYS_epoll_pwait,
    libc::SYS_epoll_pwait2,
    libc::SYS_poll,
    libc::SYS_ppoll,
    libc::SYS_select,
    libc::SYS_pselect6,
    libc::SYS_eventfd2,
    libc::SYS_timerfd_create,
    libc::SYS_timerfd_settime,
    libc::SYS_timerfd_gettime,
    libc::SYS_signalfd4,
    libc::SYS_inotify_init1,
    libc::SYS_inotify_add_watch,
    libc::SYS_inotify_rm_watch,
    libc::SYS_memfd_create,
    libc::SYS_getrandom,
    libc::SYS_sysinfo,
    libc::SYS_times,
    libc::SYS_getcpu,
    libc::SYS_personality,
    libc::SYS_sendfile,
    libc::SYS_splice,
    libc::SYS_tee,
    libc::SYS_vmsplice,
    libc::SYS_copy_file_range,
    libc::SYS_pidfd_open,
    libc::SYS_pidfd_send_signal,
    libc::SYS_ioctl,
];

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// clone3 must answer ENOSYS, not EPERM: glibc >= 2.34 creates threads
    /// with clone3 and only falls back to clone on ENOSYS, so an EPERM
    /// answer would break every threaded program (rustc, cargo, test
    /// binaries) inside the sandbox.
    #[test]
    fn denylist_answers_clone3_with_enosys_for_libc_fallback() {
        let filters = denylist_filters();
        let pos = filters
            .iter()
            .position(|filter| {
                filter.code == (BPF_JMP | BPF_JEQ | BPF_K)
                    && filter.k == libc::SYS_clone3 as u32
            })
            .expect("denylist must match clone3");
        // Fall through to the ENOSYS answer on a match; skip it otherwise so
        // the remaining rules still see every other syscall.
        assert_eq!(filters[pos].jt, 0);
        assert_eq!(filters[pos].jf, 1);
        let answer = &filters[pos + 1];
        assert_eq!(answer.code, BPF_RET | BPF_K);
        assert_eq!(answer.k, SECCOMP_RET_ERRNO | libc::ENOSYS as u32);
    }
}
