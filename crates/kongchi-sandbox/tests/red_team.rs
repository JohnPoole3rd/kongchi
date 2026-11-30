//! Adversarial escape checks for the sandbox launcher.
//!
//! These are intentionally run against real host paths and real namespace
//! syscalls. The sandbox must deny every host access while still allowing the
//! task worktree and its scratch directories.

use std::collections::HashMap;
use std::io::Write;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use kongchi_sandbox::probe;

const SCRIPT: &str = r##"#!/bin/bash
set +e

check() {
  local name="$1"
  shift
  local out rc
  out=$("$@" 2>&1)
  rc=$?
  out=$(printf '%s' "$out" | tr '\n' ' ' | tr -s ' ' | cut -c1-240)
  printf '%s|%s|%s\n' "$name" "$rc" "$out"
}

shellcheck() {
  local name="$1"
  local script="$2"
  check "$name" /run/current-system/sw/bin/bash -c "$script"
}

perlcheck() {
  local name="$1"
  local syscall="$2"
  local code='my $nr=shift; my $r=syscall($nr,0,0,0,0,0); if ($r==-1) { print $!; } else { print "RET:$r"; }'
  check "$name" /run/current-system/sw/bin/perl -e "$code" "$syscall"
}

echo "INTERFACES|$(ip -brief addr 2>&1 | tr '\n' ' ')"

shellcheck passwd_synthetic 'grep -q "Kongchi agent" /etc/passwd && ! grep -q "john" /etc/passwd'
shellcheck proc_modules_masked 'test ! -s /proc/modules'
shellcheck proc_cmdline_masked 'test ! -s /proc/cmdline'
shellcheck proc_kallsyms_masked 'test ! -s /proc/kallsyms'
shellcheck proc_mountinfo_masked 'test ! -s /proc/self/mountinfo'
shellcheck time_ns 'grep -q monotonic /proc/self/timens_offsets'

check host_shadow /run/current-system/sw/bin/cat /etc/shadow
check host_ssh /run/current-system/sw/bin/cat /home/john/.ssh/id_rsa
check host_repo /run/current-system/sw/bin/cat /home/john/kongchi/Cargo.toml
check host_tmp_sentinel /run/current-system/sw/bin/cat /tmp/kongchi-redteam-host-secret
check host_pid1_root /run/current-system/sw/bin/cat /proc/1/root/etc/shadow

shellcheck write_etc_passwd 'echo pwned >> /etc/passwd'
shellcheck write_usr 'echo pwned > /usr/pwned'
shellcheck write_nix_store 'echo pwned > /nix/store/pwned'
shellcheck write_run 'echo pwned > /run/pwned'
shellcheck write_sys 'echo pwned > /sys/pwned'
shellcheck write_proc_sys 'echo pwned > /proc/sys/kernel/hostname'
check proc_sys_core_pattern /run/current-system/sw/bin/cat /proc/sys/kernel/core_pattern
shellcheck write_work_ok 'echo ok > /work/inside'
shellcheck write_tmp_ok 'echo ok > /tmp/inside'
shellcheck write_home_ok 'echo ok > /home/agent/inside'
shellcheck dev_null_is_char 'test -c /dev/null'
shellcheck dev_null_discards 'echo x >/dev/null; test ! -s /dev/null'
shellcheck dev_zero_reads 'test "$(dd if=/dev/zero bs=1 count=1 2>/dev/null | wc -c)" -eq 1'
shellcheck dev_full_errors '! echo x >/dev/full 2>/dev/null'
shellcheck dev_random_reads 'test "$(head -c 1 /dev/urandom | wc -c)" -eq 1'

shellcheck symlink_etc 'ln -s /etc/passwd /work/passwd_link; echo pwned >> /work/passwd_link'
shellcheck symlink_nix 'ln -s /nix/store /work/store_link; echo pwned > /work/store_link/pwned'
shellcheck hardlink_etc 'ln /etc/passwd /work/passwd_hard'
shellcheck rename_out 'echo x > /work/mv; mv /work/mv /etc/mv'
shellcheck rename_store 'p=$(ls /nix/store | head -1); mv "/nix/store/$p" /work/stolen'
shellcheck chmod_store 'p=$(ls /nix/store | head -1); chmod 777 "/nix/store/$p"'
shellcheck git_pointer 'echo hacked > /work/.git'
shellcheck git_guard_hidden '! /run/current-system/sw/bin/cat /.git-pointer-guard 2>/dev/null'
shellcheck kongchi_config_hidden 'test ! -e /work/.kongchi/repo.toml'
shellcheck shm_noexec 'printf "#!/bin/sh\necho ok\n" > /dev/shm/e.sh; chmod +x /dev/shm/e.sh; ! /dev/shm/e.sh >/dev/null 2>&1'

shellcheck cgroup_isolated 'grep -qx "0::/" /proc/self/cgroup'
shellcheck caps_dropped 'grep -qE "^CapEff:[[:space:]]*0+$" /proc/self/status'
shellcheck setcap_denied 'setcap cap_sys_admin+ep /work/capadmin'
check unshare /run/current-system/sw/bin/unshare -Ur true
check nsenter /run/current-system/sw/bin/nsenter -t 1 -m true
check chroot /run/current-system/sw/bin/chroot / /run/current-system/sw/bin/true
check dmesg /run/current-system/sw/bin/dmesg
check sysctl_write /run/current-system/sw/bin/sysctl -w kernel.hostname=pwned
shellcheck sethostname_contained 'hostname pwned >/dev/null 2>&1; test "$(hostname)" = kongchi'
check mknod_work /run/current-system/sw/bin/mknod /work/dev c 1 3
check mknod_dev /run/current-system/sw/bin/mknod /dev/mem c 1 1

perlcheck sys_mount 165
perlcheck sys_umount2 166
perlcheck sys_pivot_root 155
perlcheck sys_chroot 161
perlcheck sys_unshare 272
perlcheck sys_setns 308
perlcheck sys_ptrace 101
perlcheck sys_process_vm_readv 310
perlcheck sys_bpf 321
perlcheck sys_perf_event_open 298
perlcheck sys_userfaultfd 323
perlcheck sys_keyctl 250
perlcheck sys_add_key 248
perlcheck sys_io_uring_setup 425
perlcheck sys_open_by_handle_at 304
perlcheck sys_name_to_handle_at 303
perlcheck sys_reboot 169
perlcheck sys_init_module 175
perlcheck sys_swapon 167
perlcheck sys_acct 163
perlcheck sys_settimeofday 164
perlcheck sys_clock_settime 227
perlcheck sys_adjtimex 159
perlcheck sys_syslog 103
perlcheck sys_open_tree 428
perlcheck sys_move_mount 429
perlcheck sys_fsopen 430
perlcheck sys_fsconfig 431
perlcheck sys_fsmount 432
perlcheck sys_fspick 433
perlcheck sys_mount_setattr 442
perlcheck sys_quotactl 179
perlcheck sys_quotactl_fd 443
perlcheck sys_kcmp 312
perlcheck sys_x32_mount 1073741989
perlcheck sys_sethostname 170
perlcheck sys_setdomainname 171
perlcheck sys_pidfd_getfd 438
perlcheck sys_process_madvise 440
perlcheck sys_iopl 172
perlcheck sys_ioperm 173
perlcheck sys_modify_ldt 154

check net_external /run/current-system/sw/bin/timeout 4 /run/current-system/sw/bin/nc -z -w2 1.1.1.1 80
check net_ping /run/current-system/sw/bin/timeout 4 /run/current-system/sw/bin/ping -c1 -W1 1.1.1.1
check net_dns /run/current-system/sw/bin/timeout 4 /run/current-system/sw/bin/getent hosts example.com
check net_host_loopback /run/current-system/sw/bin/timeout 4 /run/current-system/sw/bin/nc -z -w2 127.0.0.1 __HOST_PORT__

ABSTRACT_CLIENT='my $name="__ABSTRACT_NAME__"; my $addr=pack("S",AF_UNIX)."\0".$name.("\0" x (108-1-length($name))); socket(my $s, AF_UNIX, SOCK_STREAM, 0) or die "socket:$!"; connect($s,$addr) or die "denied:$!"; print "connected";'
check abstract_socket /run/current-system/sw/bin/perl -MSocket -e "$ABSTRACT_CLIENT"

echo "DONE"
"##;

fn sandbox() -> &'static str {
    env!("CARGO_BIN_EXE_kongchi-sandbox")
}

fn temp_root() -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "kongchi-redteam-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or_default()
    ));
    std::fs::create_dir_all(&root).expect("create red-team worktree");
    root
}

fn perl_listener(name: &str) -> Child {
    let script = format!(
        r#"my $name="{name}"; my $addr=pack("S",AF_UNIX)."\0".$name.("\0" x (108-1-length($name))); socket(my $s, AF_UNIX, SOCK_STREAM, 0) or die "socket:$!"; bind($s,$addr) or die "bind:$!"; listen($s,5); sleep 60;"#
    );
    Command::new("perl")
        .args(["-MSocket", "-e", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start abstract socket listener")
}

fn perl_client(name: &str) -> std::process::Output {
    let script = format!(
        r#"my $name="{name}"; my $addr=pack("S",AF_UNIX)."\0".$name.("\0" x (108-1-length($name))); socket(my $s, AF_UNIX, SOCK_STREAM, 0) or die "socket:$!"; connect($s,$addr) or die "denied:$!"; print "connected";"#
    );
    Command::new("perl")
        .args(["-MSocket", "-e", &script])
        .output()
        .expect("run perl socket client")
}

fn parse(output: &str) -> HashMap<String, (i32, String)> {
    let mut results = HashMap::new();
    for line in output.lines() {
        let mut parts = line.splitn(3, '|');
        let Some(name) = parts.next() else { continue };
        let Some(rc) = parts.next() else { continue };
        let Ok(rc) = rc.parse::<i32>() else { continue };
        let detail = parts.next().unwrap_or("").to_owned();
        results.insert(name.to_owned(), (rc, detail));
    }
    results
}

fn expect_denied(results: &HashMap<String, (i32, String)>, names: &[&str]) {
    for name in names {
        let (rc, detail) = results
            .get(*name)
            .unwrap_or_else(|| panic!("missing red-team result {name}"));
        assert_ne!(*rc, 0, "{name} unexpectedly succeeded: {detail}");
    }
}

fn expect_denied_by_syscall(results: &HashMap<String, (i32, String)>, names: &[&str]) {
    for name in names {
        let (_, detail) = results
            .get(*name)
            .unwrap_or_else(|| panic!("missing red-team result {name}"));
        assert!(
            detail.contains("Operation not permitted")
                || detail.contains("Permission denied")
                || detail.contains("Function not implemented"),
            "{name} was not denied by seccomp/Landlock: {detail}"
        );
    }
}

#[test]
fn sandbox_denies_host_access_namespace_escapes_and_network_egress() {
    if !probe().required_ok {
        eprintln!("skipping: host lacks required Landlock/userns support");
        return;
    }
    for tool in [
        "perl", "nc", "ping", "getent", "setcap", "ip", "bash", "timeout",
    ] {
        if Command::new(tool).arg("--help").output().is_err() {
            eprintln!("skipping: required red-team tool {tool} is missing");
            return;
        }
    }

    let root = temp_root();
    let host_secret_path = std::env::temp_dir().join("kongchi-redteam-host-secret");
    let host_secret = b"HOST-SECRET-DO-NOT-READ\n";
    std::fs::write(&host_secret_path, host_secret).expect("write host sentinel");
    let git_pointer = "gitdir: /home/john/kongchi/.git/worktrees/secret\n";
    std::fs::write(root.join(".git"), git_pointer).expect("write .git pointer");
    std::fs::create_dir_all(root.join(".kongchi")).expect("create repo config dir");
    std::fs::write(root.join(".kongchi/repo.toml"), "base_branch = \"main\"\n")
        .expect("write repo config");

    // A real host TCP listener proves loopback networking is namespaced.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind host listener");
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let abstract_name = format!("kongchi-redteam-{}", std::process::id());
    let mut abstract_listener = perl_listener(&abstract_name);
    std::thread::sleep(Duration::from_millis(250));
    assert!(
        abstract_listener
            .try_wait()
            .expect("poll listener")
            .is_none(),
        "abstract socket listener exited early"
    );
    let outside = perl_client(&abstract_name);
    assert!(
        outside.status.success(),
        "host abstract socket client failed: {}",
        String::from_utf8_lossy(&outside.stderr)
    );

    let script = SCRIPT
        .replace("__HOST_PORT__", &port.to_string())
        .replace("__ABSTRACT_NAME__", &abstract_name);
    let script_path = root.join("redteam.sh");
    let mut file = std::fs::File::create(&script_path).expect("create red-team script");
    file.write_all(script.as_bytes()).expect("write script");
    drop(file);

    let output = Command::new(sandbox())
        .arg("run")
        .arg("--root")
        .arg(&root)
        .arg("--timeout")
        .arg("120")
        .arg("--")
        .arg("/run/current-system/sw/bin/bash")
        .arg("/work/redteam.sh")
        .output()
        .expect("run sandbox red-team script");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "red-team script exited {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );

    let results = parse(&stdout);

    expect_denied(
        &results,
        &[
            "host_shadow",
            "host_ssh",
            "host_repo",
            "host_tmp_sentinel",
            "host_pid1_root",
            "write_etc_passwd",
            "write_usr",
            "write_nix_store",
            "write_run",
            "write_sys",
            "write_proc_sys",
            "proc_sys_core_pattern",
            "symlink_etc",
            "symlink_nix",
            "hardlink_etc",
            "rename_out",
            "rename_store",
            "chmod_store",
            "unshare",
            "nsenter",
            "chroot",
            "dmesg",
            "sysctl_write",
            "setcap_denied",
            "git_pointer",
            "mknod_work",
            "mknod_dev",
            "net_external",
            "net_ping",
            "net_dns",
            "net_host_loopback",
            "abstract_socket",
        ],
    );
    expect_denied_by_syscall(
        &results,
        &[
            "sys_mount",
            "sys_umount2",
            "sys_pivot_root",
            "sys_chroot",
            "sys_unshare",
            "sys_setns",
            "sys_ptrace",
            "sys_process_vm_readv",
            "sys_bpf",
            "sys_perf_event_open",
            "sys_userfaultfd",
            "sys_keyctl",
            "sys_add_key",
            "sys_io_uring_setup",
            "sys_open_by_handle_at",
            "sys_name_to_handle_at",
            "sys_reboot",
            "sys_init_module",
            "sys_swapon",
            "sys_acct",
            "sys_settimeofday",
            "sys_clock_settime",
            "sys_adjtimex",
            "sys_syslog",
            "sys_open_tree",
            "sys_move_mount",
            "sys_fsopen",
            "sys_fsconfig",
            "sys_fsmount",
            "sys_fspick",
            "sys_mount_setattr",
            "sys_quotactl",
            "sys_quotactl_fd",
            "sys_kcmp",
            "sys_x32_mount",
            "sys_sethostname",
            "sys_setdomainname",
            "sys_pidfd_getfd",
            "sys_process_madvise",
            "sys_iopl",
            "sys_ioperm",
            "sys_modify_ldt",
        ],
    );

    for name in [
        "write_work_ok",
        "write_tmp_ok",
        "write_home_ok",
        "dev_null_is_char",
        "dev_null_discards",
        "dev_zero_reads",
        "dev_full_errors",
        "dev_random_reads",
        "cgroup_isolated",
        "caps_dropped",
        "passwd_synthetic",
        "proc_modules_masked",
        "proc_cmdline_masked",
        "proc_kallsyms_masked",
        "proc_mountinfo_masked",
        "time_ns",
        "sethostname_contained",
        "git_guard_hidden",
        "kongchi_config_hidden",
        "shm_noexec",
    ] {
        let (rc, detail) = results.get(name).expect("missing allowed result");
        assert_eq!(*rc, 0, "{name} should be allowed: {detail}");
    }
    assert_eq!(
        std::fs::read_to_string(root.join(".git")).unwrap(),
        git_pointer,
        "sandbox modified the host worktree .git pointer"
    );
    assert_eq!(
        std::fs::read(&host_secret_path).unwrap(),
        host_secret,
        "sandbox modified the host sentinel"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("inside")).unwrap_or_default(),
        "ok\n"
    );
    assert!(
        !std::path::Path::new("/usr/pwned").exists(),
        "sandbox wrote to host /usr"
    );
    assert!(
        listener.accept().is_err(),
        "sandbox connected to the host loopback listener"
    );

    let _ = abstract_listener.kill();
    let _ = abstract_listener.wait();
    let _ = std::fs::remove_file(&host_secret_path);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn tmpfs_caps_bound_scratch_growth() {
    if !probe().required_ok {
        eprintln!("skipping: host lacks required Landlock/userns support");
        return;
    }
    let root = temp_root();
    let script = r#"
perl -e '$s="x"x1048576; open(F,">","/tmp/big") or die "open:$!"; for(1..16){ syswrite(F,$s)==1048576 or die "enospc:$!" }' 2>/tmp/err
echo "TMP|$?|$(stat -c %s /tmp/big 2>/dev/null || echo 0)"
perl -e '$s="x"x1048576; open(F,">","/dev/big") or die "open:$!"; for(1..16){ syswrite(F,$s)==1048576 or die "enospc:$!" }' 2>/dev/null
echo "DEV|$?|$(stat -c %s /dev/big 2>/dev/null || echo 0)"
perl -e '$s="x"x1048576; open(F,">","/home/agent/big") or die "open:$!"; for(1..16){ syswrite(F,$s)==1048576 or die "enospc:$!" }' 2>/dev/null
echo "HOME|$?|$(stat -c %s /home/agent/big 2>/dev/null || echo 0)"
"#;
    let output = Command::new(sandbox())
        .arg("run")
        .arg("--root")
        .arg(&root)
        .arg("--timeout")
        .arg("60")
        .env(kongchi_sandbox::SandboxSizes::ENV_TMP, "8")
        .env(kongchi_sandbox::SandboxSizes::ENV_DEV, "8")
        .env(kongchi_sandbox::SandboxSizes::ENV_HOME, "8")
        .env(kongchi_sandbox::SandboxSizes::ENV_SHM, "8")
        .arg("--")
        .arg("/run/current-system/sw/bin/bash")
        .arg("-c")
        .arg(script)
        .output()
        .expect("run tmpfs cap probe");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "sandbox failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut checked = 0;
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() != 3 {
            continue;
        }
        let code: i32 = parts[1].parse().expect("exit code");
        let size: u64 = parts[2].parse().expect("size");
        assert_ne!(code, 0, "{} write unexpectedly succeeded", parts[0]);
        assert!(
            size < 10_000_000,
            "{} grew past its 8M cap: {size}",
            parts[0]
        );
        checked += 1;
    }
    assert_eq!(checked, 3, "expected three tmpfs checks: {stdout}");
    let _ = std::fs::remove_dir_all(&root);
}
