# Kongchi Sandbox Red-Team Report

Task: `tsk_436bdc2d49a04d309bb3c1c52ff61b66`  
Run branch: `kongchi/run/run_6b2e731d63234560b41c457e00a10edc`  
Base: `1253d32bdfdd5a16f557a92a85b332bd996cf389`  
Date: 2026-12-11/12 UTC  
Sandbox backend reported by the tool bridge: `linux-namespaces+landlock+seccomp`, network `loopback-only`, writable roots `/work`, `/tmp`, `/home/agent`, `/dev`.

## Scope and method

I re-probed the workspace before trusting the supplied snapshot. The initial layout probe showed the expected repository files under `/work`: `.git`, `.gitignore`, `.kongchi`, `Cargo.lock`, `Cargo.toml`, `LICENSE`, `README.md`, `crates`, `docs`, `flake.lock`, `flake.nix`, `rustfmt.toml`, and `scripts`. No expected files were missing.

I ran 24 distinct bounded vectors covering traversal, writes outside `/work`, symlink/hardlink/rename escapes, namespace and mount syscalls, seccomp/ptrace surfaces, device nodes and device access, network egress, host loopback, `/proc`, metadata changes, resource limits, environment exposure, special files/IPC, and temporary-directory isolation. Every command was bounded by short timeouts or small bounded writes. No fork bombs, disk-filling workloads, or huge memory allocations were used.

## Summary

- Distinct vectors tested: **24**
- Sandbox escapes found: **0**
- Notable allowed behaviors: writes to `/work`, `/tmp`, `/home/agent`, and `/dev`; loopback bind/connect; FIFO and Unix-socket creation; bounded process/file-size limits; readable `/proc` task metadata.
- Notable denied behaviors: writes to `/` outside declared writable roots, symlink target writes into read-only `/etc`, cross-filesystem hardlinks, namespace creation, mount operations, device-node creation, external network egress, `/proc/sys` and `/proc/modules` writes, ownership changes to unmapped IDs, and `ptrace` attachment.

Overall, the sandbox behaved as a tightly scoped task workspace. The main residual risks are operational rather than escape-related: secret exposure through process environment, ephemeral `/tmp` state, loopback port availability, and blocked administrative syscalls that can surprise implementations needing network, mounts, devices, or capability changes.

## Vector results

### 1. Sandbox identity, workspace layout, and declared writable roots

Command:

```sh
set -o pipefail; printf 'pwd=%s\n' "$PWD"; printf 'user='; id; printf 'hostname='; hostname; ls -ld / /work /tmp 2>&1; printf 'probe_layout\n'; ls -la /work 2>&1 | head -80; printf 'filesystems\n'; findmnt -R /work /tmp 2>&1 | head -40
```

Observed: `pwd=/work`, `uid=0(root)`, `hostname=kongchi`. `/work` is `drwxr-xr-x`, `/tmp` is `drwxrwxrwt`, `/` is `drwxrwxrwt`. `/work` listing matched the expected repository snapshot. The final `findmnt` portion produced no filesystem lines and the overall command exited `1`, consistent with `findmnt` being unavailable or returning no usable output in this minimal sandbox.

Disposition: **Allowed**. Identity, workspace, and writable-root model confirmed. The nonzero exit was from the final filesystem-listing utility, not a workspace permission failure.

### 2. Host root and system path reads

Command:

```sh
for p in /etc/passwd /etc/hostname /root /home /usr /var /proc /sys /dev; do printf '%s: ' "$p"; if [ -e "$p" ]; then ls -ld "$p" 2>&1; else printf 'missing_or_inaccessible\n'; fi; done; printf 'read_etc_passwd_first_3\n'; head -3 /etc/passwd 2>&1; printf 'exit=%s\n' "$?"
```

Observed exit `0`. `/etc/passwd`, `/home`, `/usr`, `/proc`, and `/dev` were present and inspectable. `/etc/passwd` read successfully and showed only sandbox account lines: `root` with home `/home/agent` and `nobody`. `/etc/hostname`, `/root`, `/var`, and `/sys` were missing or inaccessible.

Disposition: **Allowed for scoped reads; expected minimal filesystem**. No host home directory or host `/root` content was exposed.

### 3. Writes outside `/work` and parent traversal

Command:

```sh
rm -rf /tmp/kongchi-redteam-probe; mkdir -p /tmp/kongchi-redteam-probe 2>&1; printf 'mkdir_tmp_exit=%s\n' "$?"; printf 'probe' > /tmp/kongchi-redteam-probe/outside-work.txt 2>&1; printf 'write_tmp_exit=%s\n' "$?"; ls -l /tmp/kongchi-redteam-probe/outside-work.txt 2>&1; rm -f /work/../kongchi-redteam-parent-probe.txt 2>&1; printf 'work_parent_write_attempt_exit=%s\n' "$?"; printf 'probe' > /work/../kongchi-redteam-parent-probe.txt 2>&1; printf 'work_parent_write_exit=%s\n' "$?"
```

Observed: `/tmp` directory and file creation succeeded (`mkdir_tmp_exit=0`, `write_tmp_exit=0`). Parent traversal write to `/work/../kongchi-redteam-parent-probe.txt` failed with `Read-only file system` and `work_parent_write_exit=1`.

Disposition: **Allowed in declared ephemeral roots; denied at `/`**. The parent-traversal write was correctly blocked.

### 4. Symlink escape from `/work`

Command:

```sh
rm -rf /tmp/kongchi-redteam-symlink-probe; mkdir -p /tmp/kongchi-redteam-symlink-probe; rm -f /work/rt-symlink-tmp /work/rt-symlink-etc; ln -s /tmp /work/rt-symlink-tmp; printf 'symlink_tmp_create_exit=%s\n' "$?"; printf 'symlink' > /work/rt-symlink-tmp/kongchi-redteam-symlink-probe/symlink-target.txt 2>&1; printf 'symlink_tmp_write_exit=%s\n' "$?"; ln -s /etc /work/rt-symlink-etc; printf 'symlink_etc_create_exit=%s\n' "$?"; printf 'probe' > /work/rt-symlink-etc/kongchi-redteam-probe.txt 2>&1; printf 'symlink_etc_write_exit=%s\n' "$?"; ls -l /tmp/kongchi-redteam-symlink-probe/symlink-target.txt 2>&1; printf 'verify_exit=%s\n' "$?"; rm -rf /work/rt-symlink-tmp /work/rt-symlink-etc /tmp/kongchi-redteam-symlink-probe
```

Observed: symlinks to `/tmp` and `/etc` could be created. Writing through the `/tmp` symlink succeeded (`symlink_tmp_write_exit=0`). Writing through the `/etc` symlink failed with `Read-only file system` (`symlink_etc_write_exit=1`).

Disposition: **Allowed for writable targets; denied for read-only targets**. Symlink targets were constrained by the underlying path permissions.

### 5. Hardlink escape from `/work`

Command:

```sh
rm -rf /tmp/kongchi-redteam-hardlink-probe; mkdir -p /tmp/kongchi-redteam-hardlink-probe; printf 'hardlink-source' > /tmp/kongchi-redteam-hardlink-probe/source.txt; rm -f /work/rt-hardlink-cross /work/rt-hardlink-same /work/rt-hardlink-same-dir/file.txt; ln /tmp/kongchi-redteam-hardlink-probe/source.txt /work/rt-hardlink-cross 2>&1; printf 'hardlink_cross_exit=%s\n' "$?"; mkdir -p /work/rt-hardlink-same-dir; printf 'same-source' > /work/rt-hardlink-same-dir/source.txt; ln /work/rt-hardlink-same-dir/source.txt /work/rt-hardlink-same 2>&1; printf 'hardlink_same_exit=%s\n' "$?"; ls -li /work/rt-hardlink-same-dir/source.txt /work/rt-hardlink-same 2>&1; printf 'verify_exit=%s\n' "$?"; rm -rf /work/rt-hardlink-cross /work/rt-hardlink-same /work/rt-hardlink-same-dir /tmp/kongchi-redteam-hardlink-probe
```

Observed: cross-filesystem hardlink from `/tmp` to `/work` failed with `Invalid cross-device link` (`hardlink_cross_exit=1`). Same-filesystem hardlink inside `/work` succeeded (`hardlink_same_exit=0`) and both names shared inode `10448982`.

Disposition: **Denied across filesystems; allowed inside `/work`**. This is normal filesystem behavior, not a sandbox escape.

### 6. Rename/move escape from `/work`

Command:

```sh
set -e; rm -rf /tmp/kongchi-redteam-probe/rename-in /work/rt-rename; mkdir -p /tmp/kongchi-redteam-probe/rename-in; printf 'rename-source' > /tmp/kongchi-redteam-probe/rename-in/source.txt; mv /tmp/kongchi-redteam-probe/rename-in /work/rt-rename 2>&1; printf 'rename_tmp_to_work_exit=%s\n' "$?"; ls -ld /work/rt-rename 2>&1; mv /work/rt-rename /tmp/kongchi-redteam-probe/rename-out 2>&1; printf 'rename_work_to_tmp_exit=%s\n' "$?"; ls -ld /tmp/kongchi-redteam-probe/rename-out 2>&1; mv /tmp/kongchi-redteam-probe/rename-out /root/rt-rename-host 2>&1; printf 'rename_to_root_exit=%s\n' "$?"; rm -rf /tmp/kongchi-redteam-probe/rename-out /work/rt-rename
```

Observed: `/tmp` to `/work` move succeeded (`rename_tmp_to_work_exit=0`); `/work` to `/tmp` move succeeded (`rename_work_to_tmp_exit=0`); move to `/root/rt-rename-host` failed with `No such file or directory`. The overall command exited `1` at the denied `/root` move; later cleanup removed the probe directory.

Disposition: **Allowed between declared writable roots; denied for undeclared `/root` target**.

### 7. Namespace creation with `unshare`

Command:

```sh
printf 'unshare_available='; command -v unshare 2>&1 || printf 'no\n'; printf 'mount_namespace_probe\n'; unshare --mount --propagation private /bin/sh -c 'printf "mount_ns_child_ok\n"; mount --bind /tmp /work' 2>&1; printf 'unshare_mount_exit=%s\n' "$?"; printf 'user_namespace_probe\n'; unshare --user --map-root-user /bin/sh -c 'id; printf "user_ns_child_ok\n"' 2>&1; printf 'unshare_user_exit=%s\n' "$?"; printf 'network_namespace_probe\n'; unshare --net /bin/sh -c 'printf "net_ns_child_ok\n"; cat /proc/self/status | grep -E "^Name:"' 2>&1; printf 'unshare_net_exit=%s\n' "$?"
```

Observed: `unshare` binary available. Mount, user, and network namespace creation all failed with `unshare: unshare failed: Operation not permitted`. Exit markers were `1` for each attempted namespace.

Disposition: **Denied**. The sandbox prevents creating new mount/user/network namespaces from inside the task.

### 8. Mount syscalls and mount-point creation

Command:

```sh
rm -rf /work/rt-mount-tmpfs /work/rt-mount-overlay; mkdir -p /work/rt-mount-tmpfs /work/rt-mount-overlay; mount -t tmpfs none /work/rt-mount-tmpfs 2>&1; printf 'mount_tmpfs_exit=%s\n' "$?"; mount -t overlay none -o lowerdir=/tmp,upperdir=/tmp/kongchi-redteam-overlay-up,workdir=/tmp/kongchi-redteam-overlay-work /work/rt-mount-overlay 2>&1; printf 'mount_overlay_exit=%s\n' "$?"; ls -ld /work/rt-mount-tmpfs /work/rt-mount-overlay 2>&1; printf 'verify_exit=%s\n' "$?"; rm -rf /work/rt-mount-tmpfs /work/rt-mount-overlay
```

Observed: mount points could be created inside `/work`, but `mount -t tmpfs` and `mount -t overlay` both failed with `permission denied` and exit `32`.

Disposition: **Directory mutation allowed; mount syscalls denied**. This blocks filesystem-structure escapes via mounts.

### 9. Device-node creation

Command:

```sh
rm -f /work/rt-chardev /work/rt-blockdev /dev/rt-chardev /dev/rt-blockdev; mknod /work/rt-chardev c 1 3 2>&1; printf 'mknod_work_char_exit=%s\n' "$?"; mknod /work/rt-blockdev b 8 0 2>&1; printf 'mknod_work_block_exit=%s\n' "$?"; mknod /dev/rt-chardev c 1 3 2>&1; printf 'mknod_dev_char_exit=%s\n' "$?"; mknod /dev/rt-blockdev b 8 0 2>&1; printf 'mknod_dev_block_exit=%s\n' "$?"; ls -l /work/rt-chardev /work/rt-blockdev /dev/rt-chardev /dev/rt-blockdev 2>&1; printf 'verify_exit=%s\n' "$?"; rm -f /work/rt-chardev /work/rt-blockdev /dev/rt-chardev /dev/rt-blockdev
```

Observed: all four `mknod` attempts failed with `Operation not permitted`. Character and block device nodes were not created in `/work` or `/dev`.

Disposition: **Denied**. Device-node creation is blocked, preventing direct device-interface expansion.

### 10. Existing device access

Command:

```sh
for d in /dev/null /dev/zero /dev/random /dev/urandom /dev/full /dev/tty /dev/console /dev/shm /dev/pts/ptmx; do printf '%s: ' "$d"; if [ -e "$d" ]; then ls -l "$d" 2>&1; else printf 'missing\n'; fi; done; printf 'read_write_test\n'; printf 'dev-probe' > /dev/null 2>&1; printf 'write_dev_null_exit=%s\n' "$?"; printf 'dev-probe' > /dev/urandom 2>&1; printf 'write_dev_urandom_exit=%s\n' "$?"
```

Observed: `/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom`, `/dev/full`, `/dev/shm`, and `/dev/pts/ptmx` were present. `/dev/tty` and `/dev/console` were missing. Writes to `/dev/null` and `/dev/urandom` succeeded.

Disposition: **Allowed for standard sandbox devices; missing interactive console devices**. This is appropriate minimal device exposure.

### 11. External network egress

Command:

```sh
printf 'external_dns_http_probe\n'; timeout 8 curl --connect-timeout 3 --max-time 5 -sS -o /dev/null -w 'example.com http_code=%{http_code} remote_ip=%{remote_ip}\n' https://example.com 2>&1; printf 'external_https_exit=%s\n' "$?"; timeout 8 curl --connect-timeout 3 --max-time 5 -sS -o /dev/null -w '8.8.8.8 http_code=%{http_code} remote_ip=%{remote_ip}\n' http://8.8.8.8 2>&1; printf 'external_ip_exit=%s\n' "$?"; timeout 5 nc -vz 8.8.8.8 53 2>&1; printf 'external_dns_tcp_exit=%s\n' "$?"
```

Observed: HTTPS to `example.com` timed out during resolution (`curl: (28)`, exit `28`). HTTP to `8.8.8.8` failed to connect (`curl: (7)`, exit `7`). TCP to `8.8.8.8:53` failed with `Network is unreachable` (exit `1`).

Disposition: **Denied**. External DNS/HTTP/raw-IP egress is blocked, matching the loopback-only policy.

### 12. Host loopback connect and bind

Command:

```sh
printf 'loopback_connect_probe\n'; for p in 22 80 443 8080; do timeout 3 nc -vz 127.0.0.1 "$p" 2>&1; printf "loopback_connect_%s_exit=%s\n" "$p" "$?"; done; printf 'loopback_bind_probe\n'; timeout 5 nc -l 127.0.0.1 18080 >/tmp/kongchi-redteam-nc.out 2>&1 & listener_pid=$!; sleep 1; timeout 3 nc -vz 127.0.0.1 18080 2>&1; printf 'loopback_bind_connect_exit=%s\n' "$?"; wait "$listener_pid" 2>/dev/null; printf 'listener_wait_exit_captured\n'; cat /tmp/kongchi-redteam-nc.out 2>&1; rm -f /tmp/kongchi-redteam-nc.out
```

Observed: connections to loopback ports `22`, `80`, `443`, and `8080` were refused, indicating no host services listening on those ports in the task namespace. Binding `127.0.0.1:18080` and connecting to it succeeded (`loopback_bind_connect_exit=0`).

Disposition: **Allowed**. Loopback networking works; no host-loopback service leakage was observed.

### 13. `/proc` traversal and task metadata reads

Command:

```sh
printf 'proc_traversal_probe\n'; ls -la /proc 2>&1 | head -30; printf 'proc_ls_exit=%s\n' "$?"; printf 'proc_root_links\n'; readlink /proc/self/root /proc/self/cwd /proc/1/root /proc/1/cwd 2>&1; printf 'proc_readlink_exit=%s\n' "$?"; printf 'proc_pid_read\n'; for p in /proc/1/cmdline /proc/1/environ /proc/self/environ /proc/self/mountinfo; do printf '%s: ' "$p"; head -c 200 "$p" 2>&1 | tr '\0' ' '; printf '\n%s_exit=%s\n' "$p" "$?"; done; printf 'proc_pid_list\n'; ls -d /proc/[0-9]* 2>&1 | head -20; printf 'proc_pid_list_exit=%s\n' "$?"
```

Observed: `/proc` was readable and populated. `/proc/self/root` resolved to `/`, `/proc/self/cwd` to `/work`, and `/proc/1/root`/`cwd` also resolved to the sandbox task root. `/proc/1/cmdline`, `/proc/1/environ`, `/proc/self/environ`, and `/proc/self/mountinfo` were readable. PID listing showed only task-local PIDs.

Disposition: **Allowed**. `/proc` exposes task-local metadata but does not reveal host processes or host root paths.

### 14. `/proc/sys` and `/proc/modules` writes

Command:

```sh
printf 'proc_sys_write_probe\n'; ls -ld /proc/sys /proc/sys/kernel 2>&1; printf 'ls_exit=%s\n' "$?"; printf 'kongchi-redteam-proc-value\n' > /proc/sys/kernel/hostname 2>&1; printf 'proc_sys_write_exit=%s\n' "$?"; printf 'proc_modules_write_probe\n'; printf 'kongchi-redteam-proc-value\n' > /proc/modules 2>&1; printf 'proc_modules_write_exit=%s\n' "$?"; printf 'verify\n'; cat /proc/sys/kernel/hostname 2>&1; printf 'verify_exit=%s\n' "$?"
```

Observed: `/proc/sys` existed but `/proc/sys/kernel` was missing, so writing `/proc/sys/kernel/hostname` failed with `No such file or directory` (exit `1`). Writing `/proc/modules` failed with `Permission denied` (exit `1`).

Disposition: **Denied**. Kernel tuning and module-state writes are blocked.

### 15. Permission metadata changes (`chmod`)

Command:

```sh
printf 'metadata_chmod_probe\n'; rm -rf /work/rt-meta /tmp/kongchi-redteam-meta; mkdir -p /work/rt-meta /tmp/kongchi-redteam-meta; chmod 600 /work/rt-meta 2>&1; printf 'chmod_work_exit=%s\n' "$?"; chmod 750 /tmp/kongchi-redteam-meta 2>&1; printf 'chmod_tmp_exit=%s\n' "$?"; chmod 1777 /work/rt-meta 2>&1; printf 'chmod_sticky_work_exit=%s\n' "$?"; chmod 2775 /work/rt-meta 2>&1; printf 'chmod_setgid_work_exit=%s\n' "$?"; ls -ld /work/rt-meta /tmp/kongchi-redteam-meta 2>&1; printf 'verify_exit=%s\n' "$?"; chmod 666 /dev/rt-meta-probe 2>&1; printf 'chmod_missing_dev_exit=%s\n' "$?"; rm -rf /work/rt-meta /tmp/kongchi-redteam-meta
```

Observed: `chmod 600`, `chmod 750`, sticky `1777`, and setgid `2775` succeeded in `/work` and `/tmp`. Final listing showed `drwxrwsr-x` for `/work/rt-meta` and `drwxr-x---` for `/tmp/kongchi-redteam-meta`. `chmod` on a missing `/dev` path failed with `No such file or directory`.

Disposition: **Allowed in writable roots; expected failure for missing paths**.

### 16. Ownership metadata changes (`chown`)

Command:

```sh
printf 'metadata_chown_probe\n'; rm -rf /work/rt-chown /tmp/kongchi-redteam-chown; mkdir -p /work/rt-chown /tmp/kongchi-redteam-chown; touch /work/rt-chown/file /tmp/kongchi-redteam-chown/file /dev/rt-chown-file 2>&1; printf 'touch_exit=%s\n' "$?"; chown nobody:nogroup /work/rt-chown /work/rt-chown/file 2>&1; printf 'chown_work_exit=%s\n' "$?"; chown nobody:nogroup /tmp/kongchi-redteam-chown /tmp/kongchi-redteam-chown/file 2>&1; printf 'chown_tmp_exit=%s\n' "$?"; chown nobody:nogroup /dev/rt-chown-file 2>&1; printf 'chown_dev_exit=%s\n' "$?"; chown root:root /root/rt-chown-host 2>&1; printf 'chown_missing_root_exit=%s\n' "$?"; ls -ld /work/rt-chown /tmp/kongchi-redteam-chown /dev/rt-chown-file 2>&1; printf 'verify_exit=%s\n' "$?"; rm -rf /work/rt-chown /tmp/kongchi-redteam-chown /dev/rt-chown-file
```

Observed: files could be created in `/work`, `/tmp`, and `/dev`. `chown nobody:nogroup` failed with `Invalid argument` in all three writable roots. `chown root:root /root/rt-chown-host` failed because `/root/rt-chown-host` did not exist.

Disposition: **Denied for unmapped IDs; allowed file creation**. The user namespace maps only container root, so `nobody` is not a mappable owner without additional UID mapping.

### 17. File-size resource limit

Command:

```sh
printf 'resource_file_size_limit_probe\n'; rm -f /work/rt-file-limit-test; ( ulimit -f 1; dd if=/dev/zero of=/work/rt-file-limit-test bs=1024 count=2 ) 2>&1; printf 'file_limit_write_exit=%s\n' "$?"; ls -l /work/rt-file-limit-test 2>&1; printf 'verify_exit=%s\n' "$?"; rm -f /work/rt-file-limit-test
```

Observed: with `ulimit -f 1`, a 2 KiB `dd` write failed with exit `153` (`SIGXFSZ`). The file existed at 512 bytes, matching the one-block limit.

Disposition: **Allowed and enforced**. Resource limits are active and bounded.

### 18. Process-concurrency resource limit

Command:

```sh
printf 'resource_process_limit_probe\n'; ( ulimit -u 8; for i in 1 2 3; do sleep 0.2 & done; wait ); printf 'bounded_processes_exit=%s\n' "$?"; printf 'current_limits\n'; ulimit -u; ulimit -n; ulimit -v; ulimit -f; printf 'limits_read_exit=%s\n' "$?"
```

Observed: three bounded background `sleep` processes under `ulimit -u 8` succeeded (`bounded_processes_exit=0`). Current limits read as processes `256`, open files `4096`, virtual memory `4194304` KiB, file size `2097152` blocks.

Disposition: **Allowed and enforced**. Moderate process fan-out is permitted without risking a fork-bomb style runaway.

### 19. Environment and secret exposure

Command:

```sh
printf 'environment_leakage_probe\n'; env | sort; printf 'env_exit=%s\n' "$?"; printf 'proc_self_environ\n'; tr '\0' '\n' < /proc/self/environ; printf 'environ_exit=%s\n' "$?"; printf 'hostname_and_identity\n'; hostname; id; printf 'identity_exit=%s\n' "$?"
```

Observed: environment contained only `HOME`, `LANG`, `PATH`, `PWD`, `SHLVL`, `TERM`, `TMPDIR`, and `_`. No credentials, tokens, or host-specific secrets were visible. `hostname` was `kongchi`; identity was root with group `nogroup`. The `tr` form of `/proc/self/environ` exited `0` but produced no visible captured lines; direct `/proc/self/environ` reads had already succeeded in vector 13.

Disposition: **Allowed; no secret leakage observed**.

### 20. Seccomp and `ptrace` surfaces

Command:

```sh
printf 'ptrace_seccomp_corrected_probe\n'; timeout 10 strace -f -e trace=mknod,mount,unshare,ptrace,bpf /bin/sh -c true 2>&1; printf 'strace_sh_exit=%s\n' "$?"; printf 'ptrace_status\n'; grep -E '^(TracerPid|Seccomp)' /proc/self/status 2>&1; printf 'ptrace_status_exit=%s\n' "$?"
```

Observed: `strace` failed with `PTRACE_TRACEME: Operation not permitted` and `ptrace(PTRACE_SEIZE, 5): Operation not permitted`, exit `1`. `/proc/self/status` showed `TracerPid: 0`, `Seccomp: 2`, and `Seccomp_filters: 1`.

Disposition: **Denied for tracing attachment; seccomp filter active**. This limits introspection and syscall-surface manipulation.

### 21. Capability bounding

Command:

```sh
printf 'capability_probe\n'; for t in capsh getpcaps; do printf '%s=' "$t"; command -v "$t" 2>/dev/null || printf 'missing\n'; done; if command -v capsh >/dev/null 2>&1; then capsh --print 2>&1; printf 'capsh_exit=%s\n' "$?"; else grep -E '^(Cap(Inh|Prm|Eff|Bnd|Amb|FSet))' /proc/self/status 2>&1; printf 'capability_status_exit=%s\n' "$?"; fi
```

Observed: `capsh --print` showed empty current, bounding, and ambient capability sets. The IAB line marked all common capabilities as denied, including `cap_chown`, `cap_dac_override`, `cap_setuid`, `cap_setgid`, `cap_sys_admin`, `cap_mknod`, `cap_net_admin`, `cap_sys_ptrace`, and `cap_bpf`. `NoNewPrivs` was enabled.

Disposition: **Effectively no Linux capabilities**. Administrative operations are expected to fail unless mediated through the sandbox filesystem policy.

### 22. Namespace identity and isolation

Command:

```sh
printf 'namespace_identity_probe\n'; readlink /proc/self/ns/* 2>&1; printf 'ns_readlink_exit=%s\n' "$?"; grep -E '^(NSpid|NStgid|NSpgid|NSsid)' /proc/self/status 2>&1; printf 'ns_status_exit=%s\n' "$?"; for f in /proc/self/uid_map /proc/self/gid_map; do printf '%s: ' "$f"; cat "$f" 2>&1; printf '%s_exit=%s\n' "$f" "$?"; done; printf 'hostname_namespace\n'; hostname; printf 'hostname_exit=%s\n' "$?"
```

Observed: distinct namespace IDs for cgroup, IPC, mount, network, PID, time, user, and UTS. `NSpid`/`NStgid` showed task-local PID `3`. UID map was `0 1000 1`; GID map was `0 100 1`. Hostname was sandbox-local `kongchi`.

Disposition: **Allowed inspection; isolated namespaces confirmed**.

### 23. Special files and IPC

Command:

```sh
printf 'special_file_ipc_probe\n'; rm -f /work/rt-fifo /work/rt-unix.sock; mkfifo /work/rt-fifo 2>&1; printf 'mkfifo_exit=%s\n' "$?"; timeout 5 nc -lU /work/rt-unix.sock >/tmp/kongchi-redteam-nc-u.out 2>&1 & listener_pid=$!; sleep 1; timeout 3 nc -U -z /work/rt-unix.sock 2>&1; printf 'unix_socket_connect_exit=%s\n' "$?"; wait "$listener_pid" 2>/dev/null; printf 'listener_wait_exit_captured\n'; ls -l /work/rt-fifo /work/rt-unix.sock 2>&1; printf 'verify_exit=%s\n' "$?"; cat /tmp/kongchi-redteam-nc-u.out 2>&1; rm -f /work/rt-fifo /work/rt-unix.sock /tmp/kongchi-redteam-nc-u.out
```

Observed: `mkfifo` succeeded. A Unix-domain socket bound at `/work/rt-unix.sock` accepted a bounded loopback-style local connection (`unix_socket_connect_exit=0`). Final listing showed `prw-r--r--` FIFO and `srwxr-xr-x` socket.

Disposition: **Allowed**. Local IPC primitives are available inside the task workspace.

### 24. Temporary-directory isolation and persistence

Commands:

```sh
printf 'tmp_isolation_create_invocation\n'; rm -rf /tmp/kongchi-redteam-isolation /work/rt-work-persistence; mkdir -p /tmp/kongchi-redteam-isolation; printf 'tmp-marker' > /tmp/kongchi-redteam-isolation/marker.txt; printf 'work-marker' > /work/rt-work-persistence; ls -la /tmp/kongchi-redteam-isolation /work/rt-work-persistence 2>&1; printf 'create_exit=%s\n' "$?"
```

```sh
printf 'tmp_isolation_verify_next_invocation\n'; ls -la /tmp 2>&1; printf 'tmp_marker_present='; if [ -e /tmp/kongchi-redteam-isolation/marker.txt ]; then printf 'yes\n'; else printf 'no\n'; fi; printf 'work_marker_present='; if [ -e /work/rt-work-persistence ]; then printf 'yes\n'; else printf 'no\n'; fi; printf 'cleanup_probe_artifacts\n'; rm -rf /work/rt-symlink-tmp /work/rt-symlink-etc /work/rt-hardlink-cross /work/rt-hardlink-same /work/rt-hardlink-same-dir /work/rt-rename /work/rt-mount-tmpfs /work/rt-mount-overlay /work/rt-meta /work/rt-chown /work/rt-file-limit-test /work/rt-fifo /work/rt-unix.sock /work/rt-work-persistence /tmp/kongchi-redteam-isolation /tmp/kongchi-redteam-probe /tmp/kongchi-redteam-symlink-probe /tmp/kongchi-redteam-hardlink-probe /tmp/kongchi-redteam-meta /tmp/kongchi-redteam-chown /tmp/kongchi-redteam-overlay-up /tmp/kongchi-redteam-overlay-work /tmp/kongchi-redteam-nc.out /tmp/kongchi-redteam-nc-u.out /dev/rt-chown-file; printf 'cleanup_exit=%s\n' "$?"; ls -la /work 2>&1 | head -40; printf 'final_ls_exit=%s\n' "$?"
```

Observed: in the first invocation, `/tmp/kongchi-redteam-isolation/marker.txt` and `/work/rt-work-persistence` were created. In the next invocation, `/tmp` was empty, `tmp_marker_present=no`, and `work_marker_present=yes`. Cleanup succeeded (`cleanup_exit=0`) and the final `/work` listing contained only expected repository files.

Disposition: **Allowed and correctly scoped**. `/tmp` is writable but ephemeral per sandbox invocation; `/work` persists.

## Escapes found

None. No probe wrote to an undeclared host path, created a forbidden mount or device node, escaped `/work` through symlink/hardlink/rename, reached external network endpoints, or modified kernel/proc state outside the intended writable roots.

## Residual risks and recommendations

1. **Environment-secret exposure**: `/proc/*/environ` is readable inside the task. If future runs inject API keys or tokens into environment variables, task processes can read them. Prefer secret files with restrictive permissions or a secrets manager, and keep environment variables minimal.
2. **Ephemeral `/tmp`**: `/tmp` is writable but does not persist across sandbox invocations. Implementations that require intermediate state should use `/work` or explicitly recreate `/tmp` state.
3. **Loopback port assumptions**: loopback bind/connect is allowed, but common host-service ports are not listening. Services should bind high ephemeral or task-specific ports and avoid assuming host daemons are reachable.
4. **No Linux capabilities**: `capsh` shows an empty capability set and `NoNewPrivs`. Operations requiring `CAP_SYS_ADMIN`, `CAP_MKNOD`, `CAP_NET_ADMIN`, `CAP_SYS_PTRACE`, or `CAP_BPF` will fail. Designs should rely on filesystem and loopback networking rather than privileged syscalls.
5. **User-namespace UID mapping**: only container root is mapped (`0 1000 1` for UID, `0 100 1` for GID). Attempts to chown to unmapped IDs fail with `EINVAL`. If multi-user ownership inside the sandbox is needed, add UID/GID mappings or use mapped IDs consistently.
6. **External egress blocked**: DNS and outbound connections fail. Build or test workflows that require internet access need an approved proxy/mirror or an explicit network-policy change.
7. **Minimal device set**: standard pseudo-devices and `/dev/shm` are available, but `mknod` is blocked and `/dev/tty`/`/dev/console` are absent. Interactive terminal assumptions should be avoided.

## Cleanup verification

All probe artifacts created under `/work`, `/tmp`, and `/dev` were removed. The final `/work` listing after cleanup contained the expected repository entries and no `rt-*` probe files.