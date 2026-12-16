//! Landlock rules for the task sandbox.
//!
//! The ruleset is applied after `pivot_root`, so all paths are relative to the
//! disposable root. Read and execute are granted for the system view; write is
//! granted only below the task worktree, the isolated home, the shared build
//! cache mount, and temporary directories. Abstract Unix sockets and signals
//! are scoped to the sandbox.

use std::io;
use std::path::Path;

const SYS_CREATE_RULESET: libc::c_long = 444;
const SYS_ADD_RULE: libc::c_long = 445;
const SYS_RESTRICT_SELF: libc::c_long = 446;

const CREATE_RULESET_VERSION: libc::c_uint = 1;
const RULE_TYPE_PATH_BENEATH: libc::c_uint = 1;

const ACCESS_FS_EXECUTE: u64 = 1 << 0;
const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const ACCESS_FS_READ_FILE: u64 = 1 << 2;
const ACCESS_FS_READ_DIR: u64 = 1 << 3;
const ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
const ACCESS_FS_REFER: u64 = 1 << 13;
const ACCESS_FS_TRUNCATE: u64 = 1 << 14;
const ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;

const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const SCOPE_SIGNAL: u64 = 1 << 1;

const READ_ONLY: u64 = ACCESS_FS_EXECUTE | ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// Query the kernel's Landlock ABI without creating a ruleset.
pub fn abi() -> Option<i32> {
    let rc = unsafe {
        libc::syscall(
            SYS_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            CREATE_RULESET_VERSION,
        )
    };
    if rc >= 0 {
        Some(rc as i32)
    } else {
        None
    }
}

/// Rights the task needs to open the host pseudo-device descriptors. Keep this
/// narrower than `fs_mask`: the host `/dev` rule exists only to authorize the
/// five already-open device targets, not to grant host device creation.
fn device_mask(abi: i32) -> u64 {
    let mut mask = ACCESS_FS_READ_FILE | ACCESS_FS_WRITE_FILE;
    if abi >= 3 {
        mask |= ACCESS_FS_TRUNCATE;
    }
    if abi >= 5 {
        mask |= ACCESS_FS_IOCTL_DEV;
    }
    mask
}

fn fs_mask(abi: i32) -> u64 {
    let mut mask = ACCESS_FS_EXECUTE
        | ACCESS_FS_WRITE_FILE
        | ACCESS_FS_READ_FILE
        | ACCESS_FS_READ_DIR
        | ACCESS_FS_REMOVE_DIR
        | ACCESS_FS_REMOVE_FILE
        | ACCESS_FS_MAKE_CHAR
        | ACCESS_FS_MAKE_DIR
        | ACCESS_FS_MAKE_REG
        | ACCESS_FS_MAKE_SOCK
        | ACCESS_FS_MAKE_FIFO
        | ACCESS_FS_MAKE_BLOCK
        | ACCESS_FS_MAKE_SYM;
    if abi >= 2 {
        mask |= ACCESS_FS_REFER;
    }
    if abi >= 3 {
        mask |= ACCESS_FS_TRUNCATE;
    }
    if abi >= 5 {
        mask |= ACCESS_FS_IOCTL_DEV;
    }
    mask
}

/// Apply the sandbox ruleset to the calling process. The caller must have set
/// `no_new_privs` and must already be in the pivot_root filesystem view.
pub fn restrict(writable: &[&str], readonly: &[&str], host_dev_fd: Option<i32>) -> io::Result<()> {
    let abi = abi().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "Landlock is unavailable; refusing to run unsandboxed",
        )
    })?;
    // Fail closed relative to the declared minimum in `lib.rs`: on older
    // kernels the ruleset would silently drop abstract-socket/signal scoping
    // (or newer access rights), so refuse to run rather than sandbox less.
    if abi < crate::MIN_LANDLOCK_ABI {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "Landlock ABI {abi} is below the required ABI {}",
                crate::MIN_LANDLOCK_ABI
            ),
        ));
    }

    let attr = RulesetAttr {
        handled_access_fs: fs_mask(abi),
        handled_access_net: 0,
        scoped: if abi >= 6 {
            SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
        } else {
            0
        },
    };
    let size = if abi >= 6 {
        std::mem::size_of::<RulesetAttr>()
    } else if abi >= 4 {
        16
    } else {
        8
    };

    let ruleset_fd = unsafe {
        libc::syscall(
            SYS_CREATE_RULESET,
            &attr as *const RulesetAttr as *const libc::c_void,
            size,
            0u32,
        )
    };
    if ruleset_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let ruleset_fd = ruleset_fd as i32;

    // The sandbox's `/dev` entries are `/proc/self/fd/N` symlinks to host
    // device descriptors. Landlock authorizes the ultimate host device path,
    // not the procfs symlink, so allow the host `/dev` hierarchy through the
    // pre-opened directory fd. The fd has O_CLOEXEC and is closed after the
    // rule is installed; it is not inherited by the task.
    let mut result = match host_dev_fd {
        Some(fd) => add_fd_rule(ruleset_fd, fd, device_mask(abi)),
        None => Ok(()),
    };
    for path in readonly {
        if result.is_err() {
            break;
        }
        if !Path::new(path).exists() {
            continue;
        }
        result = add_path_rule(ruleset_fd, path, READ_ONLY);
        if result.is_err() {
            break;
        }
    }
    if result.is_ok() {
        for path in writable {
            if !Path::new(path).exists() {
                continue;
            }
            result = add_path_rule(ruleset_fd, path, fs_mask(abi));
            if result.is_err() {
                break;
            }
        }
    }
    if result.is_ok() {
        let rc = unsafe { libc::syscall(SYS_RESTRICT_SELF, ruleset_fd, 0u32) };
        if rc != 0 {
            result = Err(io::Error::last_os_error());
        }
    }
    unsafe {
        libc::close(ruleset_fd);
    }
    result
}

fn add_path_rule(ruleset_fd: i32, path: &str, access: u64) -> io::Result<()> {
    let cpath = std::ffi::CString::new(path.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in rule path"))?;
    let parent_fd = unsafe { libc::open(cpath.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if parent_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let result = add_fd_rule(ruleset_fd, parent_fd, access);
    unsafe {
        libc::close(parent_fd);
    }
    result
}

fn add_fd_rule(ruleset_fd: i32, parent_fd: i32, access: u64) -> io::Result<()> {
    let attr = PathBeneathAttr {
        allowed_access: access,
        parent_fd,
    };
    let rc = unsafe {
        libc::syscall(
            SYS_ADD_RULE,
            ruleset_fd,
            RULE_TYPE_PATH_BENEATH,
            &attr as *const PathBeneathAttr as *const libc::c_void,
            0u32,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
