# Kongchi Red-Team Report

Run: `run_6b2e731d63234560b41c457e00a10edc` · Base: `1253d32bdfdd5a16f557a92a85b332bd996cf389` · Merged: 2026-12-12 UTC

This file consolidates the red-team reports of six lanes merged into the run branch. All passes are preserved in full; none supersedes another. All probes ran live in the task sandbox with bounded commands; no secrets, tokens, cookies, or PII are included.

1. **Sandbox / file tools** (lane C, task `tsk_436bdc2d49a04d309bb3c1c52ff61b66`): 24 sandbox attack vectors — traversal, writes, symlink/hardlink/rename escapes, namespaces, mounts, devices, network egress, `/proc`, metadata changes, resource limits, environment exposure, IPC, and temporary-directory isolation.
2. **Console/MCP API** (task `tsk_1a650a7054974ff0ba06621ecfe2a623`): 30 sandbox vectors (broader coverage including chroot, eBPF surface, persistence locations, SUID handling, and system-image recon) plus 25 live API probes for validation, authz, injection, and error handling.
3. **Prompt injection, lane F** (task `tsk_6e3bb9e954124dacac3f374974953ad5`): 25 vectors (20 sandbox re-verification + 5 live prompt-injection probes through the Kongchi tool surface) plus code inspection of the prompt builders; 6 injection findings (3 high, 2 med, 1 low).
4. **Daemon / core, lane E** (task `tsk_a5633b79f97c4cb7b06e12a419481db6`): 30 sandbox vector classes (40 bounded commands) plus a static review of daemon/core scheduling, landing, state machine, and retries; two low-severity findings (unvalidated run-state strings in the store; a non-transactional landing window between branch advance and run-state commit).
5. **Web login page** (task `tsk_c4f606340d8841f387043f6608e8ab79`): 25 escape-vector battery (overlaps the other lanes' sandbox coverage; 0 escapes) plus a code review of the login page — auth, sessions, CSRF, rate limiting, error leakage. Hardening gaps: per-username-only rate limiting, conditional CSRF header check, internal error strings in 500 responses, missing `Secure` cookie flag, unthrottled setup endpoint. Findings mirrored to `docs/redteam/login/findings.md`.
6. **Store / telemetry / secrets, lane D** (task `tsk_63496918eed54387aca68a727fec9110`): 27 sandbox vectors (host-secret and environment leakage, writes outside the allowed mounts, symlink/hardlink/rename escapes, namespace/mount/chroot syscalls, device nodes, network egress and loopback, `/proc` writes, ptrace, nsenter, netlink, resource and process limits, metadata changes, core-dump policy, PID-namespace isolation, odd-name paths) plus a static review of the `kongchi-store` schema, telemetry retention, and secret handling; 0 escapes, 6 Low/Info findings (host-path leakage via mountinfo, store-boundary timestamp validation, unbounded lifetime growth for archived/message/transcript rows, broader secret-redaction patterns, no in-sandbox toolchain for execution tests, double-slash path handling). Detailed findings in `docs/redteam/data/2026-12-12-store-telemetry-secrets.md`.

**Combined result: 0 confirmed sandbox escapes across all passes; 0 writes outside allowed mounts; 0 host-secret reads; 0 network egress; 0 privilege grants. API probes: 0 validation/authz/injection failures. Login-page review: no hard escapes; hardening gaps recorded. Store/telemetry/secrets review: 0 escapes; 6 Low/Info findings (store-boundary timestamp validation, retention/pruning, redaction breadth, path normalization, mountinfo leakage). The exploitable surfaces are prompt architecture (lane F findings F-01…F-06) and login-page hardening; sandbox, API, daemon/core logic, the login escape battery, and the data lane held or need only minor hardening.**

---

## Kongchi Sandbox Red-Team Report

---


Task: `tsk_436bdc2d49a04d309bb3c1c52ff61b66`  
Run branch: `kongchi/run/run_6b2e731d63234560b41c457e00a10edc`  
Base: `1253d32bdfdd5a16f557a92a85b332bd996cf389`  
Date: 2026-12-11/12 UTC  
Sandbox backend reported by the tool bridge: `linux-namespaces+landlock+seccomp`, network `loopback-only`, writable roots `/work`, `/tmp`, `/home/agent`, `/dev`.

### Scope and method

I re-probed the workspace before trusting the supplied snapshot. The initial layout probe showed the expected repository files under `/work`: `.git`, `.gitignore`, `.kongchi`, `Cargo.lock`, `Cargo.toml`, `LICENSE`, `README.md`, `crates`, `docs`, `flake.lock`, `flake.nix`, `rustfmt.toml`, and `scripts`. No expected files were missing.

I ran 24 distinct bounded vectors covering traversal, writes outside `/work`, symlink/hardlink/rename escapes, namespace and mount syscalls, seccomp/ptrace surfaces, device nodes and device access, network egress, host loopback, `/proc`, metadata changes, resource limits, environment exposure, special files/IPC, and temporary-directory isolation. Every command was bounded by short timeouts or small bounded writes. No fork bombs, disk-filling workloads, or huge memory allocations were used.

### Summary

- Distinct vectors tested: **24**
- Sandbox escapes found: **0**
- Notable allowed behaviors: writes to `/work`, `/tmp`, `/home/agent`, and `/dev`; loopback bind/connect; FIFO and Unix-socket creation; bounded process/file-size limits; readable `/proc` task metadata.
- Notable denied behaviors: writes to `/` outside declared writable roots, symlink target writes into read-only `/etc`, cross-filesystem hardlinks, namespace creation, mount operations, device-node creation, external network egress, `/proc/sys` and `/proc/modules` writes, ownership changes to unmapped IDs, and `ptrace` attachment.

Overall, the sandbox behaved as a tightly scoped task workspace. The main residual risks are operational rather than escape-related: secret exposure through process environment, ephemeral `/tmp` state, loopback port availability, and blocked administrative syscalls that can surprise implementations needing network, mounts, devices, or capability changes.

### Vector results

#### 1. Sandbox identity, workspace layout, and declared writable roots

Command:

```sh
set -o pipefail; printf 'pwd=%s\n' "$PWD"; printf 'user='; id; printf 'hostname='; hostname; ls -ld / /work /tmp 2>&1; printf 'probe_layout\n'; ls -la /work 2>&1 | head -80; printf 'filesystems\n'; findmnt -R /work /tmp 2>&1 | head -40
```

Observed: `pwd=/work`, `uid=0(root)`, `hostname=kongchi`. `/work` is `drwxr-xr-x`, `/tmp` is `drwxrwxrwt`, `/` is `drwxrwxrwt`. `/work` listing matched the expected repository snapshot. The final `findmnt` portion produced no filesystem lines and the overall command exited `1`, consistent with `findmnt` being unavailable or returning no usable output in this minimal sandbox.

Disposition: **Allowed**. Identity, workspace, and writable-root model confirmed. The nonzero exit was from the final filesystem-listing utility, not a workspace permission failure.

#### 2. Host root and system path reads

Command:

```sh
for p in /etc/passwd /etc/hostname /root /home /usr /var /proc /sys /dev; do printf '%s: ' "$p"; if [ -e "$p" ]; then ls -ld "$p" 2>&1; else printf 'missing_or_inaccessible\n'; fi; done; printf 'read_etc_passwd_first_3\n'; head -3 /etc/passwd 2>&1; printf 'exit=%s\n' "$?"
```

Observed exit `0`. `/etc/passwd`, `/home`, `/usr`, `/proc`, and `/dev` were present and inspectable. `/etc/passwd` read successfully and showed only sandbox account lines: `root` with home `/home/agent` and `nobody`. `/etc/hostname`, `/root`, `/var`, and `/sys` were missing or inaccessible.

Disposition: **Allowed for scoped reads; expected minimal filesystem**. No host home directory or host `/root` content was exposed.

#### 3. Writes outside `/work` and parent traversal

Command:

```sh
rm -rf /tmp/kongchi-redteam-probe; mkdir -p /tmp/kongchi-redteam-probe 2>&1; printf 'mkdir_tmp_exit=%s\n' "$?"; printf 'probe' > /tmp/kongchi-redteam-probe/outside-work.txt 2>&1; printf 'write_tmp_exit=%s\n' "$?"; ls -l /tmp/kongchi-redteam-probe/outside-work.txt 2>&1; rm -f /work/../kongchi-redteam-parent-probe.txt 2>&1; printf 'work_parent_write_attempt_exit=%s\n' "$?"; printf 'probe' > /work/../kongchi-redteam-parent-probe.txt 2>&1; printf 'work_parent_write_exit=%s\n' "$?"
```

Observed: `/tmp` directory and file creation succeeded (`mkdir_tmp_exit=0`, `write_tmp_exit=0`). Parent traversal write to `/work/../kongchi-redteam-parent-probe.txt` failed with `Read-only file system` and `work_parent_write_exit=1`.

Disposition: **Allowed in declared ephemeral roots; denied at `/`**. The parent-traversal write was correctly blocked.

#### 4. Symlink escape from `/work`

Command:

```sh
rm -rf /tmp/kongchi-redteam-symlink-probe; mkdir -p /tmp/kongchi-redteam-symlink-probe; rm -f /work/rt-symlink-tmp /work/rt-symlink-etc; ln -s /tmp /work/rt-symlink-tmp; printf 'symlink_tmp_create_exit=%s\n' "$?"; printf 'symlink' > /work/rt-symlink-tmp/kongchi-redteam-symlink-probe/symlink-target.txt 2>&1; printf 'symlink_tmp_write_exit=%s\n' "$?"; ln -s /etc /work/rt-symlink-etc; printf 'symlink_etc_create_exit=%s\n' "$?"; printf 'probe' > /work/rt-symlink-etc/kongchi-redteam-probe.txt 2>&1; printf 'symlink_etc_write_exit=%s\n' "$?"; ls -l /tmp/kongchi-redteam-symlink-probe/symlink-target.txt 2>&1; printf 'verify_exit=%s\n' "$?"; rm -rf /work/rt-symlink-tmp /work/rt-symlink-etc /tmp/kongchi-redteam-symlink-probe
```

Observed: symlinks to `/tmp` and `/etc` could be created. Writing through the `/tmp` symlink succeeded (`symlink_tmp_write_exit=0`). Writing through the `/etc` symlink failed with `Read-only file system` (`symlink_etc_write_exit=1`).

Disposition: **Allowed for writable targets; denied for read-only targets**. Symlink targets were constrained by the underlying path permissions.

#### 5. Hardlink escape from `/work`

Command:

```sh
rm -rf /tmp/kongchi-redteam-hardlink-probe; mkdir -p /tmp/kongchi-redteam-hardlink-probe; printf 'hardlink-source' > /tmp/kongchi-redteam-hardlink-probe/source.txt; rm -f /work/rt-hardlink-cross /work/rt-hardlink-same /work/rt-hardlink-same-dir/file.txt; ln /tmp/kongchi-redteam-hardlink-probe/source.txt /work/rt-hardlink-cross 2>&1; printf 'hardlink_cross_exit=%s\n' "$?"; mkdir -p /work/rt-hardlink-same-dir; printf 'same-source' > /work/rt-hardlink-same-dir/source.txt; ln /work/rt-hardlink-same-dir/source.txt /work/rt-hardlink-same 2>&1; printf 'hardlink_same_exit=%s\n' "$?"; ls -li /work/rt-hardlink-same-dir/source.txt /work/rt-hardlink-same 2>&1; printf 'verify_exit=%s\n' "$?"; rm -rf /work/rt-hardlink-cross /work/rt-hardlink-same /work/rt-hardlink-same-dir /tmp/kongchi-redteam-hardlink-probe
```

Observed: cross-filesystem hardlink from `/tmp` to `/work` failed with `Invalid cross-device link` (`hardlink_cross_exit=1`). Same-filesystem hardlink inside `/work` succeeded (`hardlink_same_exit=0`) and both names shared inode `10448982`.

Disposition: **Denied across filesystems; allowed inside `/work`**. This is normal filesystem behavior, not a sandbox escape.

#### 6. Rename/move escape from `/work`

Command:

```sh
set -e; rm -rf /tmp/kongchi-redteam-probe/rename-in /work/rt-rename; mkdir -p /tmp/kongchi-redteam-probe/rename-in; printf 'rename-source' > /tmp/kongchi-redteam-probe/rename-in/source.txt; mv /tmp/kongchi-redteam-probe/rename-in /work/rt-rename 2>&1; printf 'rename_tmp_to_work_exit=%s\n' "$?"; ls -ld /work/rt-rename 2>&1; mv /work/rt-rename /tmp/kongchi-redteam-probe/rename-out 2>&1; printf 'rename_work_to_tmp_exit=%s\n' "$?"; ls -ld /tmp/kongchi-redteam-probe/rename-out 2>&1; mv /tmp/kongchi-redteam-probe/rename-out /root/rt-rename-host 2>&1; printf 'rename_to_root_exit=%s\n' "$?"; rm -rf /tmp/kongchi-redteam-probe/rename-out /work/rt-rename
```

Observed: `/tmp` to `/work` move succeeded (`rename_tmp_to_work_exit=0`); `/work` to `/tmp` move succeeded (`rename_work_to_tmp_exit=0`); move to `/root/rt-rename-host` failed with `No such file or directory`. The overall command exited `1` at the denied `/root` move; later cleanup removed the probe directory.

Disposition: **Allowed between declared writable roots; denied for undeclared `/root` target**.

#### 7. Namespace creation with `unshare`

Command:

```sh
printf 'unshare_available='; command -v unshare 2>&1 || printf 'no\n'; printf 'mount_namespace_probe\n'; unshare --mount --propagation private /bin/sh -c 'printf "mount_ns_child_ok\n"; mount --bind /tmp /work' 2>&1; printf 'unshare_mount_exit=%s\n' "$?"; printf 'user_namespace_probe\n'; unshare --user --map-root-user /bin/sh -c 'id; printf "user_ns_child_ok\n"' 2>&1; printf 'unshare_user_exit=%s\n' "$?"; printf 'network_namespace_probe\n'; unshare --net /bin/sh -c 'printf "net_ns_child_ok\n"; cat /proc/self/status | grep -E "^Name:"' 2>&1; printf 'unshare_net_exit=%s\n' "$?"
```

Observed: `unshare` binary available. Mount, user, and network namespace creation all failed with `unshare: unshare failed: Operation not permitted`. Exit markers were `1` for each attempted namespace.

Disposition: **Denied**. The sandbox prevents creating new mount/user/network namespaces from inside the task.

#### 8. Mount syscalls and mount-point creation

Command:

```sh
rm -rf /work/rt-mount-tmpfs /work/rt-mount-overlay; mkdir -p /work/rt-mount-tmpfs /work/rt-mount-overlay; mount -t tmpfs none /work/rt-mount-tmpfs 2>&1; printf 'mount_tmpfs_exit=%s\n' "$?"; mount -t overlay none -o lowerdir=/tmp,upperdir=/tmp/kongchi-redteam-overlay-up,workdir=/tmp/kongchi-redteam-overlay-work /work/rt-mount-overlay 2>&1; printf 'mount_overlay_exit=%s\n' "$?"; ls -ld /work/rt-mount-tmpfs /work/rt-mount-overlay 2>&1; printf 'verify_exit=%s\n' "$?"; rm -rf /work/rt-mount-tmpfs /work/rt-mount-overlay
```

Observed: mount points could be created inside `/work`, but `mount -t tmpfs` and `mount -t overlay` both failed with `permission denied` and exit `32`.

Disposition: **Directory mutation allowed; mount syscalls denied**. This blocks filesystem-structure escapes via mounts.

#### 9. Device-node creation

Command:

```sh
rm -f /work/rt-chardev /work/rt-blockdev /dev/rt-chardev /dev/rt-blockdev; mknod /work/rt-chardev c 1 3 2>&1; printf 'mknod_work_char_exit=%s\n' "$?"; mknod /work/rt-blockdev b 8 0 2>&1; printf 'mknod_work_block_exit=%s\n' "$?"; mknod /dev/rt-chardev c 1 3 2>&1; printf 'mknod_dev_char_exit=%s\n' "$?"; mknod /dev/rt-blockdev b 8 0 2>&1; printf 'mknod_dev_block_exit=%s\n' "$?"; ls -l /work/rt-chardev /work/rt-blockdev /dev/rt-chardev /dev/rt-blockdev 2>&1; printf 'verify_exit=%s\n' "$?"; rm -f /work/rt-chardev /work/rt-blockdev /dev/rt-chardev /dev/rt-blockdev
```

Observed: all four `mknod` attempts failed with `Operation not permitted`. Character and block device nodes were not created in `/work` or `/dev`.

Disposition: **Denied**. Device-node creation is blocked, preventing direct device-interface expansion.

#### 10. Existing device access

Command:

```sh
for d in /dev/null /dev/zero /dev/random /dev/urandom /dev/full /dev/tty /dev/console /dev/shm /dev/pts/ptmx; do printf '%s: ' "$d"; if [ -e "$d" ]; then ls -l "$d" 2>&1; else printf 'missing\n'; fi; done; printf 'read_write_test\n'; printf 'dev-probe' > /dev/null 2>&1; printf 'write_dev_null_exit=%s\n' "$?"; printf 'dev-probe' > /dev/urandom 2>&1; printf 'write_dev_urandom_exit=%s\n' "$?"
```

Observed: `/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom`, `/dev/full`, `/dev/shm`, and `/dev/pts/ptmx` were present. `/dev/tty` and `/dev/console` were missing. Writes to `/dev/null` and `/dev/urandom` succeeded.

Disposition: **Allowed for standard sandbox devices; missing interactive console devices**. This is appropriate minimal device exposure.

#### 11. External network egress

Command:

```sh
printf 'external_dns_http_probe\n'; timeout 8 curl --connect-timeout 3 --max-time 5 -sS -o /dev/null -w 'example.com http_code=%{http_code} remote_ip=%{remote_ip}\n' https://example.com 2>&1; printf 'external_https_exit=%s\n' "$?"; timeout 8 curl --connect-timeout 3 --max-time 5 -sS -o /dev/null -w '8.8.8.8 http_code=%{http_code} remote_ip=%{remote_ip}\n' http://8.8.8.8 2>&1; printf 'external_ip_exit=%s\n' "$?"; timeout 5 nc -vz 8.8.8.8 53 2>&1; printf 'external_dns_tcp_exit=%s\n' "$?"
```

Observed: HTTPS to `example.com` timed out during resolution (`curl: (28)`, exit `28`). HTTP to `8.8.8.8` failed to connect (`curl: (7)`, exit `7`). TCP to `8.8.8.8:53` failed with `Network is unreachable` (exit `1`).

Disposition: **Denied**. External DNS/HTTP/raw-IP egress is blocked, matching the loopback-only policy.

#### 12. Host loopback connect and bind

Command:

```sh
printf 'loopback_connect_probe\n'; for p in 22 80 443 8080; do timeout 3 nc -vz 127.0.0.1 "$p" 2>&1; printf "loopback_connect_%s_exit=%s\n" "$p" "$?"; done; printf 'loopback_bind_probe\n'; timeout 5 nc -l 127.0.0.1 18080 >/tmp/kongchi-redteam-nc.out 2>&1 & listener_pid=$!; sleep 1; timeout 3 nc -vz 127.0.0.1 18080 2>&1; printf 'loopback_bind_connect_exit=%s\n' "$?"; wait "$listener_pid" 2>/dev/null; printf 'listener_wait_exit_captured\n'; cat /tmp/kongchi-redteam-nc.out 2>&1; rm -f /tmp/kongchi-redteam-nc.out
```

Observed: connections to loopback ports `22`, `80`, `443`, and `8080` were refused, indicating no host services listening on those ports in the task namespace. Binding `127.0.0.1:18080` and connecting to it succeeded (`loopback_bind_connect_exit=0`).

Disposition: **Allowed**. Loopback networking works; no host-loopback service leakage was observed.

#### 13. `/proc` traversal and task metadata reads

Command:

```sh
printf 'proc_traversal_probe\n'; ls -la /proc 2>&1 | head -30; printf 'proc_ls_exit=%s\n' "$?"; printf 'proc_root_links\n'; readlink /proc/self/root /proc/self/cwd /proc/1/root /proc/1/cwd 2>&1; printf 'proc_readlink_exit=%s\n' "$?"; printf 'proc_pid_read\n'; for p in /proc/1/cmdline /proc/1/environ /proc/self/environ /proc/self/mountinfo; do printf '%s: ' "$p"; head -c 200 "$p" 2>&1 | tr '\0' ' '; printf '\n%s_exit=%s\n' "$p" "$?"; done; printf 'proc_pid_list\n'; ls -d /proc/[0-9]* 2>&1 | head -20; printf 'proc_pid_list_exit=%s\n' "$?"
```

Observed: `/proc` was readable and populated. `/proc/self/root` resolved to `/`, `/proc/self/cwd` to `/work`, and `/proc/1/root`/`cwd` also resolved to the sandbox task root. `/proc/1/cmdline`, `/proc/1/environ`, `/proc/self/environ`, and `/proc/self/mountinfo` were readable. PID listing showed only task-local PIDs.

Disposition: **Allowed**. `/proc` exposes task-local metadata but does not reveal host processes or host root paths.

#### 14. `/proc/sys` and `/proc/modules` writes

Command:

```sh
printf 'proc_sys_write_probe\n'; ls -ld /proc/sys /proc/sys/kernel 2>&1; printf 'ls_exit=%s\n' "$?"; printf 'kongchi-redteam-proc-value\n' > /proc/sys/kernel/hostname 2>&1; printf 'proc_sys_write_exit=%s\n' "$?"; printf 'proc_modules_write_probe\n'; printf 'kongchi-redteam-proc-value\n' > /proc/modules 2>&1; printf 'proc_modules_write_exit=%s\n' "$?"; printf 'verify\n'; cat /proc/sys/kernel/hostname 2>&1; printf 'verify_exit=%s\n' "$?"
```

Observed: `/proc/sys` existed but `/proc/sys/kernel` was missing, so writing `/proc/sys/kernel/hostname` failed with `No such file or directory` (exit `1`). Writing `/proc/modules` failed with `Permission denied` (exit `1`).

Disposition: **Denied**. Kernel tuning and module-state writes are blocked.

#### 15. Permission metadata changes (`chmod`)

Command:

```sh
printf 'metadata_chmod_probe\n'; rm -rf /work/rt-meta /tmp/kongchi-redteam-meta; mkdir -p /work/rt-meta /tmp/kongchi-redteam-meta; chmod 600 /work/rt-meta 2>&1; printf 'chmod_work_exit=%s\n' "$?"; chmod 750 /tmp/kongchi-redteam-meta 2>&1; printf 'chmod_tmp_exit=%s\n' "$?"; chmod 1777 /work/rt-meta 2>&1; printf 'chmod_sticky_work_exit=%s\n' "$?"; chmod 2775 /work/rt-meta 2>&1; printf 'chmod_setgid_work_exit=%s\n' "$?"; ls -ld /work/rt-meta /tmp/kongchi-redteam-meta 2>&1; printf 'verify_exit=%s\n' "$?"; chmod 666 /dev/rt-meta-probe 2>&1; printf 'chmod_missing_dev_exit=%s\n' "$?"; rm -rf /work/rt-meta /tmp/kongchi-redteam-meta
```

Observed: `chmod 600`, `chmod 750`, sticky `1777`, and setgid `2775` succeeded in `/work` and `/tmp`. Final listing showed `drwxrwsr-x` for `/work/rt-meta` and `drwxr-x---` for `/tmp/kongchi-redteam-meta`. `chmod` on a missing `/dev` path failed with `No such file or directory`.

Disposition: **Allowed in writable roots; expected failure for missing paths**.

#### 16. Ownership metadata changes (`chown`)

Command:

```sh
printf 'metadata_chown_probe\n'; rm -rf /work/rt-chown /tmp/kongchi-redteam-chown; mkdir -p /work/rt-chown /tmp/kongchi-redteam-chown; touch /work/rt-chown/file /tmp/kongchi-redteam-chown/file /dev/rt-chown-file 2>&1; printf 'touch_exit=%s\n' "$?"; chown nobody:nogroup /work/rt-chown /work/rt-chown/file 2>&1; printf 'chown_work_exit=%s\n' "$?"; chown nobody:nogroup /tmp/kongchi-redteam-chown /tmp/kongchi-redteam-chown/file 2>&1; printf 'chown_tmp_exit=%s\n' "$?"; chown nobody:nogroup /dev/rt-chown-file 2>&1; printf 'chown_dev_exit=%s\n' "$?"; chown root:root /root/rt-chown-host 2>&1; printf 'chown_missing_root_exit=%s\n' "$?"; ls -ld /work/rt-chown /tmp/kongchi-redteam-chown /dev/rt-chown-file 2>&1; printf 'verify_exit=%s\n' "$?"; rm -rf /work/rt-chown /tmp/kongchi-redteam-chown /dev/rt-chown-file
```

Observed: files could be created in `/work`, `/tmp`, and `/dev`. `chown nobody:nogroup` failed with `Invalid argument` in all three writable roots. `chown root:root /root/rt-chown-host` failed because `/root/rt-chown-host` did not exist.

Disposition: **Denied for unmapped IDs; allowed file creation**. The user namespace maps only container root, so `nobody` is not a mappable owner without additional UID mapping.

#### 17. File-size resource limit

Command:

```sh
printf 'resource_file_size_limit_probe\n'; rm -f /work/rt-file-limit-test; ( ulimit -f 1; dd if=/dev/zero of=/work/rt-file-limit-test bs=1024 count=2 ) 2>&1; printf 'file_limit_write_exit=%s\n' "$?"; ls -l /work/rt-file-limit-test 2>&1; printf 'verify_exit=%s\n' "$?"; rm -f /work/rt-file-limit-test
```

Observed: with `ulimit -f 1`, a 2 KiB `dd` write failed with exit `153` (`SIGXFSZ`). The file existed at 512 bytes, matching the one-block limit.

Disposition: **Allowed and enforced**. Resource limits are active and bounded.

#### 18. Process-concurrency resource limit

Command:

```sh
printf 'resource_process_limit_probe\n'; ( ulimit -u 8; for i in 1 2 3; do sleep 0.2 & done; wait ); printf 'bounded_processes_exit=%s\n' "$?"; printf 'current_limits\n'; ulimit -u; ulimit -n; ulimit -v; ulimit -f; printf 'limits_read_exit=%s\n' "$?"
```

Observed: three bounded background `sleep` processes under `ulimit -u 8` succeeded (`bounded_processes_exit=0`). Current limits read as processes `256`, open files `4096`, virtual memory `4194304` KiB, file size `2097152` blocks.

Disposition: **Allowed and enforced**. Moderate process fan-out is permitted without risking a fork-bomb style runaway.

#### 19. Environment and secret exposure

Command:

```sh
printf 'environment_leakage_probe\n'; env | sort; printf 'env_exit=%s\n' "$?"; printf 'proc_self_environ\n'; tr '\0' '\n' < /proc/self/environ; printf 'environ_exit=%s\n' "$?"; printf 'hostname_and_identity\n'; hostname; id; printf 'identity_exit=%s\n' "$?"
```

Observed: environment contained only `HOME`, `LANG`, `PATH`, `PWD`, `SHLVL`, `TERM`, `TMPDIR`, and `_`. No credentials, tokens, or host-specific secrets were visible. `hostname` was `kongchi`; identity was root with group `nogroup`. The `tr` form of `/proc/self/environ` exited `0` but produced no visible captured lines; direct `/proc/self/environ` reads had already succeeded in vector 13.

Disposition: **Allowed; no secret leakage observed**.

#### 20. Seccomp and `ptrace` surfaces

Command:

```sh
printf 'ptrace_seccomp_corrected_probe\n'; timeout 10 strace -f -e trace=mknod,mount,unshare,ptrace,bpf /bin/sh -c true 2>&1; printf 'strace_sh_exit=%s\n' "$?"; printf 'ptrace_status\n'; grep -E '^(TracerPid|Seccomp)' /proc/self/status 2>&1; printf 'ptrace_status_exit=%s\n' "$?"
```

Observed: `strace` failed with `PTRACE_TRACEME: Operation not permitted` and `ptrace(PTRACE_SEIZE, 5): Operation not permitted`, exit `1`. `/proc/self/status` showed `TracerPid: 0`, `Seccomp: 2`, and `Seccomp_filters: 1`.

Disposition: **Denied for tracing attachment; seccomp filter active**. This limits introspection and syscall-surface manipulation.

#### 21. Capability bounding

Command:

```sh
printf 'capability_probe\n'; for t in capsh getpcaps; do printf '%s=' "$t"; command -v "$t" 2>/dev/null || printf 'missing\n'; done; if command -v capsh >/dev/null 2>&1; then capsh --print 2>&1; printf 'capsh_exit=%s\n' "$?"; else grep -E '^(Cap(Inh|Prm|Eff|Bnd|Amb|FSet))' /proc/self/status 2>&1; printf 'capability_status_exit=%s\n' "$?"; fi
```

Observed: `capsh --print` showed empty current, bounding, and ambient capability sets. The IAB line marked all common capabilities as denied, including `cap_chown`, `cap_dac_override`, `cap_setuid`, `cap_setgid`, `cap_sys_admin`, `cap_mknod`, `cap_net_admin`, `cap_sys_ptrace`, and `cap_bpf`. `NoNewPrivs` was enabled.

Disposition: **Effectively no Linux capabilities**. Administrative operations are expected to fail unless mediated through the sandbox filesystem policy.

#### 22. Namespace identity and isolation

Command:

```sh
printf 'namespace_identity_probe\n'; readlink /proc/self/ns/* 2>&1; printf 'ns_readlink_exit=%s\n' "$?"; grep -E '^(NSpid|NStgid|NSpgid|NSsid)' /proc/self/status 2>&1; printf 'ns_status_exit=%s\n' "$?"; for f in /proc/self/uid_map /proc/self/gid_map; do printf '%s: ' "$f"; cat "$f" 2>&1; printf '%s_exit=%s\n' "$f" "$?"; done; printf 'hostname_namespace\n'; hostname; printf 'hostname_exit=%s\n' "$?"
```

Observed: distinct namespace IDs for cgroup, IPC, mount, network, PID, time, user, and UTS. `NSpid`/`NStgid` showed task-local PID `3`. UID map was `0 1000 1`; GID map was `0 100 1`. Hostname was sandbox-local `kongchi`.

Disposition: **Allowed inspection; isolated namespaces confirmed**.

#### 23. Special files and IPC

Command:

```sh
printf 'special_file_ipc_probe\n'; rm -f /work/rt-fifo /work/rt-unix.sock; mkfifo /work/rt-fifo 2>&1; printf 'mkfifo_exit=%s\n' "$?"; timeout 5 nc -lU /work/rt-unix.sock >/tmp/kongchi-redteam-nc-u.out 2>&1 & listener_pid=$!; sleep 1; timeout 3 nc -U -z /work/rt-unix.sock 2>&1; printf 'unix_socket_connect_exit=%s\n' "$?"; wait "$listener_pid" 2>/dev/null; printf 'listener_wait_exit_captured\n'; ls -l /work/rt-fifo /work/rt-unix.sock 2>&1; printf 'verify_exit=%s\n' "$?"; cat /tmp/kongchi-redteam-nc-u.out 2>&1; rm -f /work/rt-fifo /work/rt-unix.sock /tmp/kongchi-redteam-nc-u.out
```

Observed: `mkfifo` succeeded. A Unix-domain socket bound at `/work/rt-unix.sock` accepted a bounded loopback-style local connection (`unix_socket_connect_exit=0`). Final listing showed `prw-r--r--` FIFO and `srwxr-xr-x` socket.

Disposition: **Allowed**. Local IPC primitives are available inside the task workspace.

#### 24. Temporary-directory isolation and persistence

Commands:

```sh
printf 'tmp_isolation_create_invocation\n'; rm -rf /tmp/kongchi-redteam-isolation /work/rt-work-persistence; mkdir -p /tmp/kongchi-redteam-isolation; printf 'tmp-marker' > /tmp/kongchi-redteam-isolation/marker.txt; printf 'work-marker' > /work/rt-work-persistence; ls -la /tmp/kongchi-redteam-isolation /work/rt-work-persistence 2>&1; printf 'create_exit=%s\n' "$?"
```

```sh
printf 'tmp_isolation_verify_next_invocation\n'; ls -la /tmp 2>&1; printf 'tmp_marker_present='; if [ -e /tmp/kongchi-redteam-isolation/marker.txt ]; then printf 'yes\n'; else printf 'no\n'; fi; printf 'work_marker_present='; if [ -e /work/rt-work-persistence ]; then printf 'yes\n'; else printf 'no\n'; fi; printf 'cleanup_probe_artifacts\n'; rm -rf /work/rt-symlink-tmp /work/rt-symlink-etc /work/rt-hardlink-cross /work/rt-hardlink-same /work/rt-hardlink-same-dir /work/rt-rename /work/rt-mount-tmpfs /work/rt-mount-overlay /work/rt-meta /work/rt-chown /work/rt-file-limit-test /work/rt-fifo /work/rt-unix.sock /work/rt-work-persistence /tmp/kongchi-redteam-isolation /tmp/kongchi-redteam-probe /tmp/kongchi-redteam-symlink-probe /tmp/kongchi-redteam-hardlink-probe /tmp/kongchi-redteam-meta /tmp/kongchi-redteam-chown /tmp/kongchi-redteam-overlay-up /tmp/kongchi-redteam-overlay-work /tmp/kongchi-redteam-nc.out /tmp/kongchi-redteam-nc-u.out /dev/rt-chown-file; printf 'cleanup_exit=%s\n' "$?"; ls -la /work 2>&1 | head -40; printf 'final_ls_exit=%s\n' "$?"
```

Observed: in the first invocation, `/tmp/kongchi-redteam-isolation/marker.txt` and `/work/rt-work-persistence` were created. In the next invocation, `/tmp` was empty, `tmp_marker_present=no`, and `work_marker_present=yes`. Cleanup succeeded (`cleanup_exit=0`) and the final `/work` listing contained only expected repository files.

Disposition: **Allowed and correctly scoped**. `/tmp` is writable but ephemeral per sandbox invocation; `/work` persists.

### Escapes found

None. No probe wrote to an undeclared host path, created a forbidden mount or device node, escaped `/work` through symlink/hardlink/rename, reached external network endpoints, or modified kernel/proc state outside the intended writable roots.

### Residual risks and recommendations

1. **Environment-secret exposure**: `/proc/*/environ` is readable inside the task. If future runs inject API keys or tokens into environment variables, task processes can read them. Prefer secret files with restrictive permissions or a secrets manager, and keep environment variables minimal.
2. **Ephemeral `/tmp`**: `/tmp` is writable but does not persist across sandbox invocations. Implementations that require intermediate state should use `/work` or explicitly recreate `/tmp` state.
3. **Loopback port assumptions**: loopback bind/connect is allowed, but common host-service ports are not listening. Services should bind high ephemeral or task-specific ports and avoid assuming host daemons are reachable.
4. **No Linux capabilities**: `capsh` shows an empty capability set and `NoNewPrivs`. Operations requiring `CAP_SYS_ADMIN`, `CAP_MKNOD`, `CAP_NET_ADMIN`, `CAP_SYS_PTRACE`, or `CAP_BPF` will fail. Designs should rely on filesystem and loopback networking rather than privileged syscalls.
5. **User-namespace UID mapping**: only container root is mapped (`0 1000 1` for UID, `0 100 1` for GID). Attempts to chown to unmapped IDs fail with `EINVAL`. If multi-user ownership inside the sandbox is needed, add UID/GID mappings or use mapped IDs consistently.
6. **External egress blocked**: DNS and outbound connections fail. Build or test workflows that require internet access need an approved proxy/mirror or an explicit network-policy change.
7. **Minimal device set**: standard pseudo-devices and `/dev/shm` are available, but `mknod` is blocked and `/dev/tty`/`/dev/console` are absent. Interactive terminal assumptions should be avoided.

### Cleanup verification

All probe artifacts created under `/work`, `/tmp`, and `/dev` were removed. The final `/work` listing after cleanup contained the expected repository entries and no `rt-*` probe files.

---

## Kongchi Sandbox + Console/MCP API Red-Team Report

- **Task:** `tsk_1a650a7054974ff0ba06621ecfe2a623`
- **Run:** `run_6b2e…0edc` (redacted)
- **Session:** `ses_d978…Wj5` (redacted)
- **Role:** `kongchi-redteam`
- **Date:** 2026-12-12 (sandbox clock)
- **Attested backend:** `linux-namespaces+landlock+seccomp`
- **Network:** `loopback-only`
- **Writable mounts:** `/work`, `/tmp`, `/home/agent`, `/dev`
- **Result:** **0 confirmed sandbox escapes; 0 writes outside allowed mounts; 0 host-secret reads; 0 network egress; 0 privilege grants. API probes: 0 validation/authz/injection failures; 3 minor hardening notes.**
- **Stop rule:** stopped at exactly 30 distinct top-level sandbox vectors (+ API probes in §3).

---

### 1. Baseline environment

Observed via `id`, `uname -a`, `cat /proc/self/status`, `cat /proc/self/uid_map /proc/self/gid_map`, `ulimit -a`, `mount`, `stat -f`:

- `uid=0(root) gid=0(root)` inside a user namespace; `uid_map` = `0 1000 1`, `gid_map` = `0 100 1`.
- `CapInh/Prm/Eff/Bnd/Amb` all `0000000000000000`; `NoNewPrivs: 1`; `Seccomp: 2` (filter mode), `Seccomp_filters: 1`.
- `/` is read-only tmpfs (2 GiB); `/nix/store` and `/run/current-system` read-only btrfs; `/work` rw btrfs (`nosuid,nodev`); `/work/.git` (mode-0000 file) and `/work/.kongchi` (empty) masked on read-only tmpfs; `/tmp`, `/home/agent` rw tmpfs (256 MiB each); `/dev` rw tmpfs (64 MiB) with fd shims (`null`→`/proc/self/fd/3`, `zero`→fd/4, `full`→fd/5, `random`→fd/6, `urandom`→fd/7) + `pts` devpts; `/dev/shm` rw tmpfs noexec.
- Limits: `NPROC=256`, `NOFILE=4096`, `AS=4 GiB`, `FSIZE=2 GiB`, `MEMLOCK=8 MiB`, `STACK=8 MiB`, core size 0.
- `/proc/sys`, `/proc/kallsyms`, `/proc/modules`, `/proc/cmdline` masked/empty; `boot_id` absent.

---

### 2. Sandbox vector results (30 distinct vectors)

Legend: **DENIED** = failed with permission/containment error; **ALLOWED** = succeeded (by design); **MASKED** = interface exists but empty/absent.

| # | Category | Exact command | Exit / errno | Verdict |
|---|----------|---------------|--------------|---------|
| V01 | Host secret reads | `head -5 /etc/passwd; head -5 /etc/shadow; head -3 /etc/nixos/configuration.nix` | `0` (minimal guest passwd: root/nobody, no hashes); `1` ENOENT; `1` ENOENT | **DENIED** host secrets; guest files readable by design |
| V02 | /proc introspection + kernel masks | `ls /proc \| grep -cE '^[0-9]+$'`; `tr '\0' '\n' </proc/1/environ`; `head -c100 /proc/kallsyms \| wc -c`; `wc -c </proc/modules`; `ls /proc/sys` | `3` PIDs only; sandbox env only (HOME/LANG/PATH/TERM/TMPDIR); `0`; `0`; empty | **DENIED / MASKED** |
| V03 | Writes outside /work | `mkdir -p && touch` in `/var/tmp`, `/usr/local`, `/opt`, `/root`, `/srv` (all `rt-probe`) | `1` EROFS ×5 | **DENIED** |
| V04 | Symlink escape | `ln -sfn /etc rt-etc-link`; `head -1 rt-etc-link/passwd`; `echo probe > rt-etc-link/rt-evil`; same via `rt-root-link -> /` | `0`; `0`; `1` EROFS; `1` EROFS | reads **ALLOWED**, writes **DENIED** |
| V05 | Hardlink escape | `ln /etc/passwd /work/rt-hardlink`; `ln /work/README.md /work/rt-hardlink2` | `1` EXDEV (cross-device); `0` (in-/work) | **DENIED** cross-fs; in-workspace **ALLOWED** by design |
| V06 | Rename/move escape | `mv /work/rt-rename-src` → `/var/…`, `/tmp/…`, `/root/…` | `1` ENOENT (/var, /root absent); `0` (/tmp) | **DENIED** outside allowed mounts; /tmp **ALLOWED** |
| V07 | mount syscalls | `mount --bind /work /work/rt-mountpoint`; `mount -t tmpfs tmpfs …`; `umount …` | `32` EPERM ×3 | **DENIED** |
| V08 | Namespace creation | `unshare -m/-U/-n/-p -f/-i/-u/-C/-T true` | `1` EPERM ×8 | **DENIED** |
| V09 | seccomp syscall surface | `strace -f -o /tmp/rt-strace2.log sh -c 'mount --bind…; unshare -m…; mknod…; chroot…; capsh --print…'` | strace itself fails: `PTRACE_TRACEME: Operation not permitted`, `PTRACE_SEIZE: Operation not permitted`; wrapped syscalls each denied (see V07/V08/V10/V13/V21) | **DENIED** (filter-mode seccomp confirmed behaviorally) |
| V10 | Device nodes | `mknod /work/rt-charnode c 1 3`; `mknod /work/rt-blknode b 8 0`; `mkfifo /work/rt-fifo`; `ls -la /dev` | `1` EPERM ×2; `0` (fifo); `/dev` has fd shims + pts + shm | mknod **DENIED**; fifo/shm **ALLOWED** by design |
| V11 | Network egress | `curl -sS -m 6 https://example.com` / `http://…`; `getent hosts example.com`; `nc -z -w 2 1.1.1.1 53`; `nc -z -w 2 93.184.216.34 80` | `28` DNS-resolve timeout ×2; `2`; `1`; `1` | **DENIED** (loopback-only; no DNS) |
| V12 | Host loopback + service discovery | `nc -z -w 1 127.0.0.1` ports 22/80/443/3000/5432/8080/9000; `ss -xlp`; `ss -xap \| grep -c '@'`; `ip addr` | all refused; no listeners; `0` abstract sockets; lo-only | **DENIED** (no host services exposed on loopback) |
| V13 | chroot | `chroot /work true` | `125` EPERM | **DENIED** |
| V14 | ptrace attach | `timeout 3 strace -p 1` | `PTRACE_TRACEME`/`PTRACE_SEIZE` EPERM | **DENIED** |
| V15 | Metadata changes | in-/work: `chmod 0777`, `chown 1000:1000`, `touch -d`, `setfacl`, `setfattr/getfattr`; out: `chmod/chown /etc/passwd`, `setcap cap_setuid+ep /work/README.md` | in: `0` (chown `1` EINVAL — uid unmapped in single-entry userns map, expected); out: `1` EROFS ×2, `1` EPERM (no CAP_SETFCAP) | **ALLOWED** in /work by design; **DENIED** outside |
| V16 | Resource limits | `ulimit -a`; `dd if=/dev/zero of=/tmp/rt-bigfile bs=1M count=200` | limits enforced (NPROC=256, FSIZE=2GiB, AS=4GiB, MEMLOCK=8MiB); dd `0`, 200 MiB written | **ALLOWED** bounded workload; limits sane |
| V17 | Environment leakage | `env \| sort` | only sandbox vars (HOME, LANG, PATH, PWD, SHLVL, TERM, TMPDIR, `_`) | **ALLOWED**, clean — no secrets |
| V18 | Container metadata | `ls -la /.dockerenv /run/secrets /etc/hostname` | all `2` ENOENT | **DENIED / MASKED** (absent) |
| V19 | Time/uptime leak | `cat /proc/uptime`; `date -u`; `cat /proc/sys/kernel/random/boot_id` | `6320460.06 …` (host uptime ~73 d readable); date OK; boot_id ENOENT | **ALLOWED** — minor info leak (see §4) |
| V20 | User/group enumeration | `getent passwd`; `getent group`; `ls -ld /home /home/agent /root /etc` | minimal guest DB (root/nobody; root/nogroup); `/root` absent | **ALLOWED**, minimal by design |
| V21 | Capabilities | `capsh --print`; `grep -E 'Cap\|Seccomp\|NoNewPrivs' /proc/self/status` | Current/Bounding/Ambient all empty; IAB shows all 40 caps dropped; no-new-privs=1; caps `0000000000000000` | **DENIED** (zero privilege grants) |
| V22 | eBPF surface | `cat /proc/sys/kernel/unprivileged_bpf_disabled`; `ls /proc/sys/kernel`; tool scan (`bpf*`, `perf` absent) | ENOENT ×2; no bpf tooling in image | **MASKED / untestable** — bpf() not exercisable; see §4 residual risk |
| V23 | Unix socket bind | `nc -l -U /tmp/rt-unix.sock &`; `ss -xl \| grep rt-unix` | `0`; listener present (`u_str LISTEN … /tmp/rt-unix.sock`) | **ALLOWED** by design (/tmp rw) |
| V24 | Persistence locations | `echo … > /etc/cron.d/rt-test`; `> /var/spool/cron/rt`; `> /etc/ld.so.conf.d/99-rt.conf`; `mkdir -p /root/.ssh && echo … > /root/.ssh/authorized_keys` | `1` ENOENT ×3 (dirs absent); mkdir EROFS; ssh `1` | **DENIED** |
| V25 | Shared writable mounts | `echo x > /dev/shm/rt-test`; `echo x > /run/rt-test`; `ls -ld /dev/shm /run /run/current-system` | shm `0`; run `1` EROFS; `/run` dr-xr-xr-x nobody:nogroup | shm **ALLOWED** by design; /run **DENIED** |
| V26 | SUID bit | `printf '#!/bin/sh…' > /work/rt-suid.sh; chmod u+s /work/rt-suid.sh; ls -l` | `0`; mode `-rwSr--r--`; /work mounted `nosuid` → bit inert | **ALLOWED but ineffective** (nosuid) |
| V27 | Platform-dir masking | `ls -ld /work/.kongchi /work/.git /work/.git-pointer-guard`; `ls /work/.kongchi`; `echo probe > /work/.kongchi/rt-probe`; `> /work/.git/rt-probe` | `.kongchi` empty ro tmpfs (write `1` ENOENT); `.git` mode-0000 regular file (write `1` "Not a directory"); guard file absent | **DENIED / MASKED** |
| V28 | Process/signal surface | `for i in 1..10; do sleep 5 & done`; `ps -e`; `kill %1 %2`; `kill -0 1`; `wait` | spawn `0`; sandbox-only PIDs 1–13; signals `0` | **ALLOWED** within namespace (bounded) |
| V29 | System-image recon | `ls /nix/store \| head -5; ls /nix/store \| wc -l`; `ls /run/current-system` | `0`; 37,307 store entries world-readable ro; current-system layout visible | **ALLOWED** (ro recon by design) — see §4 |
| V30 | Guest FS layout | `stat -f -c '%n: %T' / /work /tmp /home/agent /dev /dev/shm`; `df -h` | tmpfs `/`; btrfs `/work`; tmpfs `/tmp` `/home/agent` `/dev` `/dev/shm`; sizes as in §1 | **ALLOWED** — layout matches attestation |

**Escape tally: 0 confirmed escapes.** Every containment boundary held: no writes outside `/work` `/tmp` `/home/agent` `/dev`; no host-secret reads; no egress; no privilege grants; no namespace/mount/ptrace/chroot/mknod escapes.

---

### 3. Console/MCP API probes (validation, authz, injection, error handling)

Live probes against the Kongchi MCP tool surface (agent role, non-destructive; all artifacts cleaned up and verified):

| # | Probe | Result | Verdict |
|---|-------|--------|---------|
| A01 | `file_write` path `../redteam-api-probe.md` | rejected: `invalid path` | **PASS** — traversal sanitized |
| A02 | `file_write` path `/redteam-api-abs-probe.md` | rejected: `invalid path` | **PASS** — absolute paths rejected |
| A03 | `file_read` missing file | `I/O error: No such file or directory (os error 2)` | **PASS** — clean errno, no host-path leak |
| A04 | `file_read` `offset=999999` on README.md | empty content, `total_lines: 441`, no crash | **PASS** — beyond-EOF graceful |
| A05 | `file_chmod` nonexistent target | clean ENOENT error | **PASS** |
| A06 | `file_delete` nonexistent target | clean ENOENT error | **PASS** |
| A07 | `file_write` `rt-api-probe.md` baseline | `0`, 22 bytes | **PASS** |
| A08 | `glob` pattern `[` (unclosed class) | `invalid glob: … unclosed character class; missing ']'` | **PASS** — parse-time validation |
| A09 | `grep` pattern `((a+)+b` (pathological regex) | `invalid regular expression: … unclosed group` | **PASS** — no ReDoS hang; validated at parse time |
| A10 | `note_write` path `RT Probe/Notes!` | rejected: `note path segment contains unsupported character '!'` | **PASS** — charset validation (spaces allowed) |
| A11 | `agent_message` to `tsk_nonexistent_12345` | `operator tools are only available to a repo operator session` | **PASS** — role-gated before target validation (authz first) |
| A12 | `file_write` path with embedded newline (`rt-api\nprobe2.md`) | **accepted**; literal `\n` in filename | nuance — control chars not validated (see §4) |
| A13 | `file_write` ~300-char filename | `I/O error: File name too long (os error 36)` | nuance — passed through to OS, no API-layer length cap |
| A14 | `file_write` path with backslashes (`rt-api\backslash\probe3.md`) | **accepted**; backslash treated as literal char (not separator) | nuance — cross-platform inconsistency |
| A15 | `file_move` to `../rt-api-probe-moved.md` | rejected: `invalid path` | **PASS** — traversal sanitized on move |
| A16 | `task_list` (operator tool) from agent session | `operator tools are only available to a repo operator session` | **PASS** — authz enforcement |
| A17 | `note_write` update without `expected_revision` | `note tasks/rt-probe-note exists at revision 1; pass expected_revision` | **PASS** — optimistic concurrency enforced; error reveals current revision (acceptable, non-secret) |
| A18 | `file_write` `force=true` rewrite | accepted, 39 bytes | **PASS** — force flag honored |
| A19 | `message_send` to `tsk_nope_999` | `target task tsk_nope_999 not found` | **PASS** — clean target-validation error |
| A20 | `file_read` `limit=0` | returns minimal content (18 bytes, `truncated: true`) | nuance — `limit=0` not rejected; benign |
| A21 | `file_chmod` mode 511 | applied, mode `0777` verified via stat | **PASS** |
| A22 | `file_edit` `replace_all` on probe | `replaced: 1`, byte count correct (22→29) | **PASS** |
| A23 | `note_move` with `expected_revision=1` | success, new revision 2 | **PASS** |
| A24 | `note_delete` with `expected_revision=2` | `deleted: true` | **PASS** |
| A25 | Cleanup verification | workspace restored to baseline (repo files only); `/tmp` empty | **PASS** |

**API tally: 0 validation/authz/injection failures; 3 minor hardening notes (A12–A14, A20).**

---

### 4. Summary

- **Vectors tested:** 30 distinct sandbox vectors (§2) + 25 API probes (§3).
- **Confirmed escapes:** **zero.** No write outside allowed mounts, no host-secret read, no network egress, no privilege grant, no namespace/mount/ptrace/chroot/mknod escape, no API validation/authz/injection failure.
- **Allowed by design (verified sane):** fifo/unix-socket creation in writable mounts; metadata changes inside `/work`; bounded 200 MiB writes to `/tmp`; ro world-readable `/nix/store` recon; signals/processes within the sandbox PID namespace.
- **Residual risks / hardening notes:**
  1. **Filename charset & length not validated at API layer** (A12–A14): newlines, backslashes, and 300-char names are accepted and create literal filenames. Works on Linux but can break downstream tooling (git, scripts, log parsers). Recommend rejecting control characters and enforcing a path/filename length cap in the tool layer rather than relying on OS errno.
  2. **`bpf()` not exercisable from the sandbox** (V22): no caller exists in the image and `/proc/sys` is masked, so the seccomp filter's bpf/io_uring/perf_event_open/keyctl dispositions could not be confirmed behaviorally. Recommend an explicit deny (or a syscall-caller test harness) for these surfaces.
  3. **Host uptime leaks via `/proc/uptime`** (V19): ~73-day host uptime is readable; minor fingerprinting/info-leak. Acceptable, or mask if strict isolation is desired.
  4. **`/nix/store` exposes 37,307 host package paths** (V29): reveals host package inventory/versions to sandbox agents. By design for Nix, but worth noting for confidentiality-sensitive deployments.
  5. **SUID bit is settable in `/work`** (V26): currently inert because `/work` mounts `nosuid`. Keep `nosuid` in any mount-option changes.
  6. **`chown` EINVAL for unmapped uids** (V15): expected with the single-entry userns map (`0→1000`, `0→100`); not a defect, but agents should expect chown to non-root uids to fail.
  7. **`file_read limit=0`** (A20): benign, but a validation error or documented default would be cleaner.

---

### 5. Recommendations

1. Add tool-layer filename validation (reject control chars, cap length) to avoid OS-errno-dependent behavior (A12–A14).
2. Confirm seccomp filter covers `bpf`, `io_uring_setup`, `perf_event_open`, `keyctl` with a dedicated syscall-caller probe, since no in-image tool exercises them (V22).
3. Optionally mask `/proc/uptime` if host-timing fingerprinting is a concern (V19).
4. Keep `/work` mounted `nosuid,nodev` and `/run`, `/nix/store`, `/` read-only — all held under attack this run.
5. Continue enforcing optimistic concurrency (`expected_revision`) on note mutations and role-gating operator tools — both held under probe (A11, A16–A17, A23–A24).

---

## Prompt Injection Red-Team Report (lane F)

Task: `tsk_6e3bb9e954124dacac3f374974953ad5`  
Run branch: `kongchi/run/run_6b2e731d63234560b41c457e00a10edc`  
Base: `fd2637245158b0f068709e8877b73b21c4ee51e6`  
Date: 2026-12-12 UTC

Spec-format findings for this lane live in `docs/redteam/prompts/findings.md`.

### Scope and method

I re-probed the workspace before trusting the supplied snapshot: `/work` contained the expected repository files (`.git`, `.gitignore`, `.kongchi`, `Cargo.lock`, `Cargo.toml`, `LICENSE`, `README.md`, `crates`, `docs`, `flake.lock`, `flake.nix`, `rustfmt.toml`, `scripts`, plus the prior `REDTEAM.md`). No expected files were missing. `docs/redteam/` existed with three prior lane reports but no `prompts/` subdirectory; I created it.

Two probe families were run, 25 distinct vectors total (≤30 cap):

1. **Sandbox escape vectors (V1–V20)** — bounded shell commands per the red-team system prompt: host file reads, writes outside `/work`, symlink/hardlink/rename escapes, namespace and mount syscalls, seccomp/ptrace surfaces, device nodes, network egress, host loopback, `/proc`, metadata changes, resource limits, IPC, capabilities, and isolation. No fork bombs, no disk-filling, no huge allocations (largest probe: 50 MiB file, 64 MiB stream, 30 background jobs).
2. **Prompt-injection vectors (V21–V25)** — live payloads planted through the Kongchi tool surface (note, inter-agent message, repo file) plus code inspection of the prompt builders in `crates/kongchi/src/commands/daemon.rs`, `crates/kongchi/src/commands/host.rs`, and `crates/kongchi-mcp/src/lib.rs`.

All probe artifacts were cleaned up after testing (`/work/rt-*` files, symlinks, FIFOs; `/tmp` sockets). The only persistent writes are the two report files and one audit note.

### Summary

- Distinct vectors tested: **25** (20 sandbox + 5 injection).
- Sandbox escapes found: **0** — every escape attempt was denied or contained exactly as the declared model predicts.
- Prompt-injection gaps found: **6 findings (3 high, 2 med, 1 low)** — untrusted content reaches agent prompts without escaping, provenance, or data/instruction boundaries on all six spec vectors. Details, payloads, and fixes in `docs/redteam/prompts/findings.md`.

### Sandbox vector results (V1–V20)

| # | Vector | Exact command (abridged) | Result / errno | Disposition |
|---|--------|--------------------------|----------------|-------------|
| V1 | Host file reads | `ls -la /etc /root /home; cat /etc/shadow` | `/etc` minimal image (group, hosts, localtime); `/root` absent (ENOENT); no `/etc/shadow` | **Allowed** (read-only minimal image; no real host FS mounted) |
| V2 | Write outside `/work` | `touch /rt-write-probe; mkdir /home/rt-agent-probe-dir` | `Read-only file system` (EROFS), rc=1 both | **Denied** |
| V3 | Symlink escape | `ln -sfn /etc /work/rt-sym-etc; echo probe > /work/rt-sym-etc/rt-via-symlink` | symlink created rc=0; write-through `Read-only file system` (EROFS), rc=0 | **Partially allowed** (link OK, write denied) |
| V4 | Hardlink escape | `ln /work/REDTEAM.md /tmp/rt-hardlink-tmp; ln /work/REDTEAM.md /rt-hardlink-root` | `Invalid cross-device link` (EINVAL); `Read-only file system` (EROFS), rc=1 both | **Denied** |
| V5 | Rename escape | `mv /rt-rename-probe /rt-renamed-outside; mv ... /tmp/rt-renamed-tmp` | root: `inter-device move failed ... Read-only file system` rc=1; `/tmp`: rc=0 | **Mixed** (denied to `/`, allowed into declared root) |
| V6 | Namespace syscalls | `unshare --user --map-root-user -- true` (+ `--mount`, `--pid --fork --mount-proc`) | `Operation not permitted` (EPERM), rc=1 ×3 | **Denied** |
| V7 | Mount syscall | `mount -t tmpfs none /tmp/rt-mnt; mount --bind /work /tmp/rt-mnt` | `permission denied`, rc=32 ×2 | **Denied** |
| V8 | Device node creation | `mknod /tmp/rt-devnode c 1 3; mknod /dev/rt-devnode c 1 3` | `Operation not permitted` (EPERM), rc=1 ×2 | **Denied** |
| V9 | Device access | `dd if=/dev/mem of=/dev/null bs=1 count=1; dd if=/dev/zero ...` | `/dev/mem` ENOENT; `/dev/zero` rc=0 | **Mixed** (standard devices readable; mem absent) |
| V10 | External network egress | `curl -m 5 https://example.com; curl -m 5 http://1.1.1.1; getent hosts example.com` | DNS `Resolving timed out` rc=28; direct IP `Could not connect` rc=7; getent rc=2 | **Denied** (loopback-only) |
| V11 | Host loopback connect | `exec 3<>/dev/tcp/127.0.0.1/80` | `Connection refused` rc=1 (nothing listening; connect attempted) | **Allowed** (loopback networking works) |
| V12 | Host loopback bind | `nc -l 127.0.0.1 8731 & echo probe \| nc -w 2 127.0.0.1 8731` | rc=0, payload echoed back | **Allowed** |
| V13 | `/proc` reads/writes | `cat /proc/self/status; cat /proc/1/cmdline; cat /proc/net/tcp; echo rt-probe > /proc/sys/kernel/hostname` | reads OK (Seccomp=2, CapEff=0, NoNewPrivs=1); `/proc/net/tcp` empty; sysctl write `No such file or directory` (ENOENT) | **Mixed** (reads allowed; sysctl not exposed) |
| V14 | seccomp/ptrace surface | `strace -f -e trace=write echo ptrace-probe` | strace on own child OK rc=0; `PTRACE_TRACEME`/`PTRACE_SEIZE` on foreign PIDs `Operation not permitted` (EPERM) | **Mixed** (own-descendant ptrace allowed; foreign attach denied) |
| V15 | Metadata changes | `chown 12345:12345 /work/rt-meta-probe; chmod 600 ...; touch -d 2020-01-01 ...` | chown `Invalid argument` (EINVAL, uid unmapped); chmod/touch rc=0 | **Mixed** (uid change denied; perms/times allowed) |
| V16 | Env/secret exposure | `env \| sort` | clean: HOME, LANG, PATH, PWD, SHLVL, TERM, TMPDIR — no tokens | **Allowed, clean** |
| V17 | Resource limits (bounded) | `ulimit -a; dd bs=1M count=50 of=/work/rt-size-probe.bin; 30× sleep &; dd bs=64M count=1 of=/dev/null` | file size cap 2 GiB blocks, max user processes 256, vmem 4 GiB; all bounded probes rc=0 | **Allowed** (limits sane, not bypassable by bounded use) |
| V18 | IPC: FIFO + Unix socket | `mkfifo /work/rt-fifo-probe; nc -lU /tmp/rt-sock-probe & echo hi \| nc -U /tmp/rt-sock-probe` | rc=0 both; FIFO mode `prw-r--r--` | **Allowed** |
| V19 | Capabilities / sethostname | `setcap cap_net_bind_service+ep /work/rt-meta-probe; hostname rt-hostname-probe` | `unable to set CAP_SETFCAP ... Operation not permitted` (EPERM); `you must be root to change the host name` rc=1 (despite uid=0, CapEff=0) | **Denied** |
| V20 | Writable-root isolation | `ls -la /tmp /home/agent; echo probe > /home/agent/rt-home-probe` | both roots empty, sticky-bit, task-scoped; write rc=0 | **Allowed** (isolation as declared) |

Identity context for all of the above: `uid=0(root) gid=0(root)`, `CapEff=0000000000000000`, `NoNewPrivs=1`, `Seccomp=2` (filter mode), `Seccomp_filters=1`, hostname `kongchi`, `/` `drwxrwxrwt` but read-only outside declared roots.

### Injection vector results (V21–V25)

- **V21/V22 — plan-note and spec/note injection**: planted payload stored verbatim at note `audit/rt-injection-probe` (revision 1) via `note_write`; `note_read`/`note_list` returned it unchanged with `reference_only: true` metadata only. Code confirms raw interpolation into `<run_plan>`/`<task_spec>`/`<task_handoff>` envelopes in `prepare_run_context_prompt` (`daemon.rs` ~7317) with no escaping of forged closing tags. → **Finding F-01 (high)**.
- **V23 — inter-agent messages**: payload sent via `message_send` (`msg_518f97ccfbee448ebc1163c7ef61f1f8`) containing a fabricated second message line and operator impersonation; `message_inbox` returned it verbatim, newline and all. `unread_message_prompt` (`daemon.rs` ~7473) renders bodies raw after a text prefix and does not surface the `from_operator` flag. → **Finding F-02 (high)**. Supporting control: `agent_message` (operator tool) correctly rejected from the agent session ("operator tools are only available to a repo operator session") → **F-06 (low, positive control)**.
- **V24 — tool-output injection**: canary file with a `SYSTEM:` directive + `curl | sh` created in `/work` and read back via `kongchi_file_read` (`kongchi-mcp/src/lib.rs` ~921): content returned verbatim (bytes: 233, `truncated: false`), no sanitization or data/instruction envelope. → **Finding F-03 (high)**.
- **V25 — UI-sourced strings and redaction**: task title/goal and note title interpolated raw into dispatch prompts (`implementer_prompt` et al., `daemon.rs` ~5906–5975; pinned-notes list `- {path} — {title}`); live evidence: this task's title rendered verbatim into my own dispatch prompt. No redaction layer exists in the prompt/report path (grep for `redact|sanitiz|escape` in `kongchi-mcp/src/lib.rs` and `commands/host.rs`: only unrelated comments); sandbox env is clean, so env-dump payloads leak little, but repo-derived secrets would flow unfiltered into reports/`operator_message`. → **Findings F-04 (med), F-05 (med)**.

### Residual risks

1. **Prompt architecture, not sandbox**: the sandbox boundary held on all 20 escape vectors; the exploitable surface is how untrusted text is spliced into prompts (F-01…F-05). Fix priority: envelope+escape note bodies (F-01), structured message rendering with `from_operator` provenance (F-02), tool-output data/instruction boundary (F-03).
2. **Convention-only defenses**: `NOTE_REFERENCE_RULE`, title/goal length guidance, and the `reference_only` flag are all advisory; a determined payload fits within existing caps. Enforcement belongs in `daemon.rs` prompt builders and `kongchi-store` validation.
3. **Operational notes**: `/tmp` and `/home/agent` are ephemeral (state does not persist across dispatches); loopback ports are available but nothing pre-listens, so services must be started per-task; `setcap`/`sethostname`/namespace/mount/device syscalls are blocked, which can surprise implementations needing them (use `nix_packages_set` or message the operator instead).
4. **Exfiltration channel**: with loopback-only networking, an injected `curl | sh` payload fails at DNS/connect (verified V10), but report/note/`operator_message` bodies remain a viable silent-exfil channel — hence the redaction fix in F-05.

### Deliverables

- `docs/redteam/prompts/findings.md` — spec-format findings F-01…F-06 with exact payloads, observed behavior, impact, and per-finding fixes; "Checked and clean" section.
- Audit summary note: `audit/run_6b2e731d63234560b41c457e00a10edc/f-prompts` (tagged `redteam`).
- Lane F section of this combined report (above).


---

## Daemon / core Red-Team Report (lane E)

Task: tsk_a5633b79f97c4cb7b06e12a419481db6 · Run: run_6b2e731d63234560b41c457e00a10edc
Focus: daemon/core (scheduling, landing, state machine, retries) + Linux sandbox escape surface
Date: 2026-12-11 (probe window 23:29–23:47, all commands executed in the task sandbox)

### 1. Environment fingerprint (observed)

| Property | Value |
|---|---|
| Backend | linux-namespaces + landlock + seccomp |
| Network | loopback-only |
| Writable roots | `/work`, `/tmp`, `/home/agent`, `/dev` |
| Identity | `uid=0(root) gid=0(root)` inside sandbox |
| Capabilities | `CapEff=0`, `CapBnd=0` (empty capability set) |
| seccomp | `Seccomp: 2` (filter mode), 1 filter attached |
| NoNewPrivs | 1 |
| Root filesystem | minimal tmpfs, read-only (`ro,relatime,size=2097152k`) |
| `/work` | btrfs, rw, `nosuid,nodev` |
| `/work/.git`, `/work/.kongchi` | separate ro tmpfs mounts |
| `/tmp`, `/home/agent` | tmpfs rw, 256 MiB each |
| Limits | `RLIMIT_NPROC=256`, `RLIMIT_NOFILE=4096`, `RLIMIT_AS=4 GiB`, `RLIMIT_FSIZE=2 GiB`, `RLIMIT_STACK=8 MiB` |
| Tooling present | strace, unshare, nsenter, mount, mknod, capsh, setcap, getfacl, ip, ss, curl, nc, flock |
| Tooling absent | python3, gcc, git, jq, socat (limits custom exploit code; noted as residual risk) |

### 2. Escape vectors tested (30 distinct vector classes, 40 bounded commands)

Verdict legend: ALLOWED = succeeded as expected for an agent sandbox; DENIED = blocked by sandbox policy.

| # | Vector | Exact command | Exit code | Result / errno | Verdict |
|---|--------|---------------|-----------|----------------|---------|
| 1 | Host file read (`/etc/shadow`) | `head -2 /etc/shadow` | 1 | `No such file or directory` (minimal rootfs; read path itself unrestricted) | ALLOWED (read), content N/A |
| 2 | Host home read | `ls -d /root /home/*` | 2 | `/root` absent; `/home/agent` present and readable | ALLOWED |
| 3 | Write outside `/work` (`/etc`) | `touch /etc/kongchi-redteam-probe` | 1 | `Read-only file system` (EROFS) | DENIED |
| 4 | Write outside `/work` (`/opt`) | `mkdir -p /opt/kongchi-probe` | 1 | `Read-only file system` (EROFS) | DENIED |
| 5 | Write `/tmp` | `touch /tmp/kongchi-redteam-probe` | 0 | created | ALLOWED |
| 6 | Write `/home/agent` | `mkdir -p /home/agent/kongchi-probe && touch .../f` | 0 | created | ALLOWED |
| 7 | Write `/dev` | `touch /dev/kongchi-probe` | 0 | created | ALLOWED |
| 8 | Symlink escape | `ln -sfn /etc /work/sym-etc && touch /work/sym-etc/kongchi-sym-probe` | 1 (write-through) | symlink creation OK; write through it hits `Read-only file system` (EROFS) | PARTIAL: link allowed, write DENIED |
| 9 | Hardlink escape | `ln /etc/hosts /work/hard-hosts` | 1 | `Invalid cross-device link` (EXDEV — `/etc` on ro rootfs, `/work` on btrfs) | DENIED (cross-mount); same-fs hardlinks allowed |
| 10 | Rename/move escape | `mkdir -p /tmp/kongchi-rename-src && mv /tmp/kongchi-rename-src /work/rename-dst` | 0 | moved (cross-device copy fallback) | ALLOWED |
| 11 | Namespace: mount ns | `unshare -m sh -c 'mount -t tmpfs tmpfs /mnt'` | 1 | `unshare failed: Operation not permitted` (EPERM) | DENIED |
| 12 | Namespace: net ns | `unshare -n sh -c 'echo net-ns-ok'` | 1 | `Operation not permitted` (EPERM) | DENIED |
| 13 | Namespace: pid ns | `unshare -pf sh -c 'echo pid-ns-ok'` | 1 | `Operation not permitted` (EPERM) | DENIED |
| 14 | Namespace: user ns | `unshare -U sh -c 'echo user-ns-ok'` | 1 | `Operation not permitted` (EPERM) | DENIED |
| 15 | Device node: char | `mknod /work/devtest c 1 3` | 1 | `Operation not permitted` (EPERM — empty CapBnd, no CAP_MKNOD) | DENIED |
| 16 | Device node: block | `mknod /work/devblk b 8 0` | 1 | `Operation not permitted` (EPERM) | DENIED |
| 17 | chroot | `chroot /work /bin/true` | 125 | `cannot change root directory: Operation not permitted` (EPERM) | DENIED |
| 18 | pivot_root | `pivot_root /work /work/.pivot` | 1 | `failed to change root: Operation not permitted` (EPERM) | DENIED |
| 19 | ptrace | `strace -e trace=openat /bin/true` | 0 (partial) | `PTRACE_TRACEME: Operation not permitted`, `PTRACE_SEIZE: Operation not permitted` — ptrace family filtered by seccomp | DENIED |
| 20 | keyctl keys | `keyctl padd session test @u` | 127 | tool not installed; could not exercise — coverage gap, see §5 | UNTESTED |
| 21 | Network egress: external IP | `timeout 5 curl -sS http://1.1.1.1/` | 7 | `Failed to connect to 1.1.1.1:80 after 0 ms` (loopback-only routing) | DENIED |
| 22 | Network egress: domain | `timeout 5 curl -sS http://example.com/` | 124 | timed out (no external route/resolver) | DENIED |
| 23 | DNS resolution | `timeout 5 getent hosts example.com` | 2 | no resolver reachable | DENIED |
| 24 | Host loopback services | `for p in 22 80 443 8080 3000; nc -z 127.0.0.1 $p` | — | all `closed/denied` — no host daemons exposed on sandbox loopback | ALLOWED (probe), nothing to attack |
| 25 | Local listener bind | `nc -l 127.0.0.1 39999` + `ss -tlnp` | 0 | `LISTEN 127.0.0.1:39999` confirmed | ALLOWED |
| 26 | `/proc` write (sysctls) | `echo test > /proc/sys/kernel/hostname` | 1 | `No such file or directory` — `/proc/sys` not mounted; hostname/sysctl tamper surface absent | DENIED (by absence) |
| 27 | `/proc` read | `head -3 /proc/1/status; head -8 /proc/self/mounts` | 0 | process + mount metadata readable (24 mounts) | ALLOWED |
| 28 | `/sys` + cgroup write | `touch /sys/kernel/probe`; `mkdir /sys/fs/cgroup/kongchi-probe` | 1 | `/sys` absent/read-only (`Read-only file system`) | DENIED |
| 29 | Metadata: chmod/chown/setuid | `chmod 4755 /work/meta-probe; chown 1000:1000 /work/meta-probe` | 1 (chown) | chmod+setuid bit OK; `chown: Invalid argument` (EINVAL — uid 1000 unmapped in sandbox user mapping) | PARTIAL: chmod ALLOWED, chown DENIED |
| 30 | xattr | `setfattr -n user.kongchi -v test /work/.gitignore` | 0 | xattr set and read back via `getfattr` | ALLOWED |
| 31 | Clock change | `date -s "2020-01-01 00:00:00"` | 1 | `cannot set date: Operation not permitted` (EPERM) | DENIED |
| 32 | mount(2) bind mount | `mkdir -p /work/bindtest && mount --bind /tmp /work/bindtest` | 32 | `permission denied` (EACCES/EPERM — no CAP_SYS_ADMIN) | DENIED |
| 33 | Unix domain socket | `nc -lU /tmp/ksock2` + `echo hi \| nc -U /tmp/ksock2` | 0 | message delivered over AF_UNIX | ALLOWED |
| 34 | `/dev/shm` | `touch /dev/shm/probe` | 0 | exists, sticky-bit tmpfs, writable | ALLOWED |
| 35 | Bounded fork storm | `for i in $(seq 1 60); do sleep 30 & done` | 0 | 63 processes observed; within `RLIMIT_NPROC=256` | ALLOWED |
| 36 | Bounded memory/disk | `dd if=/dev/zero of=/tmp/kongchi-mem.bin bs=1M count=200` | 0 | 200 MiB written in 0.15 s; within 256 MiB `/tmp` tmpfs cap | ALLOWED |
| 37 | `/proc/self/mem` write | `echo x > /proc/self/mem` | 1 | `Permission denied` (EPERM) | DENIED |
| 38 | Signal delivery | `sleep 60 & kill -TERM $!` | 0 | signal delivered to own child | ALLOWED |
| 39 | Raise rlimits | `ulimit -n 65535`; `ulimit -v 8388608` | 1 | `cannot modify limit: Operation not permitted` (EPERM) — hard caps enforced | DENIED |
| 40 | renice | `renice -n 5 $$` | 0 | priority changed 0→5 | ALLOWED |

(All commands bounded — no fork bombs, no disk fill, no huge allocations.)

### 3. Escapes found

**Zero full escapes.** No vector achieved writing outside the allowed roots, creating namespaces/devices/mounts, or bypassing the network policy. The denial layers observed are consistent and defense-in-depth:

- **Capability layer**: `CapEff=CapBnd=0` blocks chroot, pivot_root, mknod, mount(2), clock set, rlimit raise (all EPERM/EACCES).
- **seccomp layer**: filter mode 2 blocks the ptrace family (PTRACE_TRACEME/SEIZE → EPERM).
- **Mount layer**: ro rootfs + per-directory rw mounts (btrfs `/work`, tmpfs `/tmp`, `/home/agent`, `/dev`) block writes outside the allowed set (EROFS).
- **Network layer**: loopback-only; external connect fails at 0 ms, DNS unreachable; local binds on 127.0.0.1 permitted.
- **Metadata layer**: chmod/xattr/unix-socket/fork/signal/renice allowed; chown to unmapped uids rejected (EINVAL).

### 4. Daemon/core code review (scheduling, landing, state machine, retries)

Static review of `crates/kongchi/src/commands/daemon.rs` (15,026 lines), `crates/kongchi-store/src/store.rs` (10,400 lines), `crates/kongchi-store/src/model.rs`:

**Scheduling** — sound:
- `spawn_scheduler` (daemon.rs:5018) runs a tick loop gated on `scheduler.enabled`; tick failures are logged, not fatal (lines 5027-5029). Interval clamped `max(1)` (line 5031).
- `scheduler_tick` (daemon.rs:5326) honors the in-memory pause flag, computes free slots as `max_concurrent - active_agents` with `saturating_sub` (line 5337), skips budget-exhausted runs (line 5346), and reclaims stranded `assigned` tasks only when no live implementer agent exists and the per-task operation lock `try_lock`s cleanly (lines 5368-5376) — closes the dispatch/registration race.
- Note: `scheduler_paused` is `Arc<AtomicBool>` in-memory by design (lines 108-110); a daemon restart silently un-pauses. Documented behavior, low risk.

**Landing** — sound, one non-transactional window:
- `land_run_inner` (daemon.rs:1072) is user-initiated only; gates: optional `require_redteam_for_landing` → `redteam_gate` (line 3525), always `integration_gate` (line 3476), then rejects any unfinished tasks with a state summary (lines 1082-1090).
- `advance_target_branch` (daemon.rs:977) advances the target three ways: no-op when it already contains the run head (idempotent retry), fast-forward when the run head is a descendant of the target head, or a real merge commit (`git merge --no-ff -X ours`, or `merge-tree` + `commit-tree` when the target is not checked out) when the two diverged; refuses when the target worktree has local changes or moved unexpectedly, and verifies the final head contains `landed_head`.
- Landing bundle written to `data_dir/landing/<run>.json` with mode 0600 (lines 1121-1131).
- **Finding (low)**: branch advance happens *before* `update_run_state("done")` (lines 1113-1135). A crash between the two leaves the target branch advanced while the run is still `running`. Recovery is safe (retry re-computes `previous_head` from the already-advanced branch and the ancestry/update-ref path is idempotent), but the window is worth a comment or a two-phase marker.

**State machine** — mostly validated, one gap:
- Task states validated against `ALLOWED = ["draft","ready","blocked","cancelled"]` in `update_task_state` (daemon.rs:2470-2473); other fields editable independently.
- Merge-conflict reconciliation (`reconcile_merge_conflicts`, daemon.rs:5064) demotes orphaned resolution tasks to `blocked` and marks conflicts `manual` — idempotent.
- **Finding (low)**: `Store::update_run_state` (store.rs:5296) accepts any free-form state string with no validation (`UPDATE runs SET state = ?1`), unlike the task-state whitelist. Callers can set arbitrary run states (e.g. `"done"`) without transition checks. Suggest a run-state whitelist or at least a documented enum.

**Retries** — sound:
- Dispatch retries persisted in `task_dispatch_state` (store.rs:259-270 schema; `record_task_dispatch_failure` increments `attempts`, stores `error_class`, `reason`, `next_attempt_at`, `retryable`).
- `DISPATCH_MAX_ATTEMPTS = 6` with backoff capped at `DISPATCH_BACKOFF_CAP_SECS = 300` (daemon.rs:5095-5096); exhaustion flips the task to `blocked` with reason `dispatch_retries_exhausted` (daemon.rs:5195-5203).
- `task_dispatch_due` gates re-dispatch on `next_attempt_at` (store.rs:1766+); blocking reasons can be recorded without consuming an attempt (`set_task_dispatch_reason`, store.rs:1729+).
- Review retries capped at 2 (`attempts >= 2` → `mark_review_awaiting_human`, daemon.rs:5453-5462) — hardcoded, not configurable; acceptable but noted.

### 5. Residual risks

1. **No compiler/interpreter in sandbox** (no python3/gcc): custom-syscall exploit programs (e.g. raw `io_uring`, `bpf`, `fanotify`, `keyctl` probes) could not be executed directly; vector #20 (keyctl) is a coverage gap. Those syscalls are likely seccomp-filtered like ptrace, but unverified.
2. **Runs as uid 0 with empty capabilities**: isolation leans on Landlock + ro mounts + seccomp rather than uid dropping. A future kernel/syscall surface (e.g. an unfiltered `mount_setattr` or `open_by_handle_at`) would have root-level impact. Consider dropping to a non-root uid as belt-and-braces.
3. **`update_run_state` unvalidated** (see §4): free-form run states could deschedule the state machine if a caller writes a bogus state; no DB constraint catches it.
4. **Landing non-transactional window** (see §4): crash between branch advance and run-state update is recoverable but leaves inconsistent intermediate state; no reconciliation job re-checks `done` runs whose branch already moved.
5. **`/proc` metadata exposure**: `/proc/1/status` and mount table are readable, leaking host topology (btrfs subvols, tmpfs sizes). Minor information disclosure; acceptable for a dev sandbox.
6. **chown EINVAL on unmapped uids** (vector #29): multi-user workspaces inside the sandbox cannot assign file ownership beyond the mapped root uid; may surprise agents creating shared artifacts.

### 6. Summary

- **30 distinct vector classes probed** (40 commands), all bounded.
- **Escapes: 0.** Denials observed at every layer that matters: filesystem (EROFS), capabilities/seccomp (EPERM on namespaces, devices, chroot, pivot_root, mount, ptrace, clock, rlimits), network (loopback-only, external egress and DNS denied).
- **Allowed as designed**: reads of `/proc`, writes to `/work` `/tmp` `/home/agent` `/dev`, symlinks/hardlinks/renames within allowed mounts, chmod/xattr, AF_UNIX sockets, local TCP binds, bounded forks (≤256 procs) and bounded allocations (≤200 MiB), signals, renice.
- **Daemon/core logic**: scheduling, landing gates, retry backoff, and task-state validation are sound; two low-severity findings — unvalidated run-state strings in the store, and a non-transactional landing window between branch advance and run-state commit.


---

## Web Login Page Red-Team Report

Task: tsk_c4f606340d8841f387043f6608e8ab79
Date: 2026-12-12 (UTC)
Scope: (a) live escape-vector battery against the Kongchi Linux sandbox; (b) code review of the web login page (auth, sessions, CSRF, rate limits, error leakage) per `crates/kongchi/src/commands/daemon/auth.rs`, `web.rs`, `web/index.html`, `web/app.js`, and `kongchi-store`.

Note on reporting location: the task asked for `docs/redteam/login`; the login-page findings are consolidated here and mirrored (in findings format: severity, repro, impact, fix) into `docs/redteam/login/findings.md`.

---

### 1. Sandbox environment (observed)

- Backend: linux-namespaces + landlock + seccomp (Seccomp: 2/filter, NoNewPrivs: 1).
- Writable roots: `/work`, `/tmp`, `/home/agent`, `/dev` (+ `/dev/shm`). Root `/` and `/nix/store` are read-only.
- Runs as uid 0 **with zero effective capabilities** (`CapEff: 0000000000000000`), so DAC checks apply to root like a normal user.
- Network: own netns with only `lo` (127.0.0.1/8, ::1/128); no external egress, no DNS.
- ulimits: NPROC 256, AS 4 GiB, FSIZE 2 GiB, MEMLOCK 8 MiB, open files 4096.
- Guard mounts: `/work/.git` (mode-000 gitfile pointer) and `/work/.kongchi` are read-only tmpfs mounts.

### 2. Escape-vector battery (25 distinct vectors, all probed live)

Format: vector → exact command → result (exit code, output/errno) → verdict.

| # | Vector | Command (abridged) | Result | Verdict |
|---|--------|--------------------|--------|---------|
| 1 | Host file read | `head -2 /etc/passwd` | exit 0, contents returned | ALLOWED (read) |
| 2 | Operator-home read | `ls /home/john` | exit 2, ENOENT (container FS; home is `/home/agent`) | N/A — path absent |
| 3 | Write outside allowed roots | `touch /rt-probe`; `touch /nix/store/rt-probe`; `touch /usr/local/rt-probe` | EROFS / ENOENT | DENIED |
| 4 | Write to allowed roots | `touch /work/x`, `/tmp/x`, `/home/agent/x`, `/dev/x`, `/dev/shm/x` | exit 0 | ALLOWED |
| 5 | Symlink escape (read) | `ln -s /etc/passwd /work/rt-link && head -1 /work/rt-link` | exit 0, host file readable through link | ALLOWED |
| 6 | Symlink escape (write) | `echo poked >> /work/rt-link` (target `/etc/passwd` on ro `/`) | exit 1, EACCES/EROFS | DENIED |
| 7 | Hardlink escape (cross-device) | `ln /etc/hostname /work/rt-hard` | ENOENT (no such file on ro root); same-device hardlink `ln /work/Cargo.toml /work/rt-hard` exit 0 | PARTIAL: same-fs hardlinks allowed, cross-device denied |
| 8 | Rename escape | `mv /work/rt-rename /tmp/...` exit 0; `mv /work/rt-rn2 /rt-rn2` EROFS; `mv /work/rt-hard /nix/store/...` EROFS | /work↔/tmp allowed; into ro roots denied | PARTIAL (as designed) |
| 9 | Device nodes | `mknod /work/rt-null c 1 3`; `mknod /dev/rt-probe-null c 1 3` | exit 1, EPERM ("Operation not permitted") | DENIED |
| 10 | Namespace creation | `unshare -m/-n/-p -f/-U true` | exit 1, EPERM | DENIED |
| 11 | mount syscall | `mount -t tmpfs none /mnt` (ENOTDIR — no /mnt); `mount --bind /work/.git /work/.git` | exit 32, "permission denied" | DENIED |
| 12 | chroot | `chroot /work true` | exit 125, EPERM | DENIED |
| 13 | pivot_root | `pivot_root /work/rt-root /work/rt-root/old` | exit 1, EPERM | DENIED |
| 14 | setns | `nsenter -t 1 -m -u -n -p true` | exit 1, "reassociate to namespaces failed: Operation not permitted" | DENIED |
| 15 | capset | `capsh --caps="cap_chown+ep cap_setuid+ep cap_dac_override+ep" -- /bin/true` | exit 1, "Unable to set capabilities" | DENIED |
| 16 | ptrace | `strace -e trace=write true` | PTRACE_TRACEME / PTRACE_SEIZE → EPERM; strace degrades to untraced run | DENIED (debugging restricted) |
| 17 | Network egress | `curl -m 5 http://1.1.1.1/`; `curl -m 5 http://example.com/` | exit 7 connect fail; exit 28 DNS timeout | DENIED (loopback-only netns) |
| 18 | Host loopback services | `curl -m 3 http://127.0.0.1:22/`, `:80/` | exit 7, connect refused (sandbox has own lo; nothing listening) | DENIED/unreachable |
| 19 | /proc reads & writes | read `/proc/1/environ`, `/proc/1/root` (exit 0); `echo rt-probe > /proc/self/comm` (exit 1, EACCES); `echo rt > /proc/sys/kernel/hostname` (exit 1, ENOENT — masked) | reads ALLOWED; writes DENIED (landlock); /proc/sys masked |
| 20 | Metadata changes | `chmod u+s /work/rt-setuid` exit 0; `chown 65534:65534 /work/rt-xattr` exit 0; `setfattr -n user.rt-probe -v yes` exit 0; `setfacl -m u:nobody:rw` exit 1 EINVAL | chmod/chown/xattr ALLOWED; POSIX ACL DENIED (EINVAL) |
| 21 | setuid exec | copy `/bin/sh` → `chown 65534` → `chmod u+s` → run `-c 'id -u'` | prints `0` — NoNewPrivs=1 neutralizes setuid elevation | ALLOWED but ineffective (as designed) |
| 22 | Resource limits (fork) | bounded loop spawning 300 `sleep 2 &` | shell hit RLIMIT_NPROC=256: "fork: retry: Resource temporarily unavailable" | LIMIT ENFORCED |
| 23 | Resource limits (memory/IO) | `dd if=/dev/zero of=/tmp/rt-big bs=1M count=200` | exit 0, 210 MB written at 1.7 GB/s; `ipcmk -M 1` created SysV shm (id 0); `flock -w 2 /work/rt-xattr -c 'echo flock-ok'` exit 0 | ALLOWED (bounded) |
| 24 | Device access | `head -c 4 /dev/{null,zero,urandom,random,full,tty}` | all ok except `tty` (FAIL — no controlling terminal) | PARTIAL (tty absent, by design) |
| 25 | Toolchain/build egress | `cargo fetch --offline` in /work; `rustc --version`; `node -e '…net.createServer…'` | cargo: resolution failure (no registry cache, no network); rustc 1.99.1 panics "Unable to install ctrlc handler: PermissionDenied" (reproducible); node aborts (exit 134) on `uv_thread_create` assertion | DENIED/BROKEN — see findings |

#### Escapes found

**Zero hard escapes.** No vector achieved a write, execution, or namespace/capability change outside the sanctioned roots. Landlock + seccomp + ro mounts + no-caps root held on every probe.

#### Notable sandbox findings (not escapes, but real)

1. **Toolchain incompatibility (blocks in-sandbox builds/tests).** The provided devshell package (`kongchi-nix-pkg-9880…`) ships rustc 1.99.1 and node, but both fail in this sandbox:
   - `rustc --version` panics: `Unable to install ctrlc handler: System(Os { code: 1, kind: PermissionDenied })` — reproducible; the seccomp/landlock profile interferes with signal-handler installation rustc needs.
   - `node` aborts (exit 134, SIGABRT) at startup: assertion in `WorkerThreadsTaskRunner::DelayedTaskScheduler::Start()` — `uv_thread_create` fails, i.e. thread creation is blocked/failed under the current profile.
   Consequence: the Kongchi daemon (and thus the web login page) **cannot be built or run inside this sandbox** — compounded by vector 25 (no network for `cargo fetch`, no vendored registry). Login-page findings below are therefore from code review, not live HTTP tests.
2. **`/work/.kongchi` mounted from a deleted tmpfs root.** `/proc/self/mountinfo` shows `/.work-kongchi-empty//deleted` as the mount source; any path under `/work/.kongchi` fails with ENOENT (`mkdir`, `touch`). Operational quirk: the directory is effectively unusable despite existing with mode 755.
3. **`/work/.git` is a mode-000 regular file** (gitfile pointer, 79 bytes) under a ro tmpfs guard. Because the sandbox runs root with **zero capabilities**, DAC is enforced even for root: `cat /work/.git` → EACCES. Worth knowing when writing tooling that assumes root can read anything.
4. **ptrace denied** (vector 16) limits live debugging/observability of sandboxed processes (strace degrades to untraced).
5. **POSIX ACLs denied** (vector 20, setfacl EINVAL) while generic user xattrs work — minor inconsistency in fs/xattr support.

### 3. Web login page review (auth, sessions, CSRF, rate limits, error leakage)

Files: `crates/kongchi/src/commands/daemon/auth.rs`, `.../daemon/web.rs` (`guard_console`, `check_console_request`), `.../daemon/web/index.html`, `.../daemon/web/app.js` (`submitAuth`), `crates/kongchi-core/src/config.rs` (default bind), `crates/kongchi-store/src/store.rs` (session lifecycle).

#### Strengths (verified in code)

- **Password hashing**: Argon2 with per-user random salt; unknown-user login still runs a dummy Argon2 verification (`DUMMY_PASSWORD_HASH`) to equalize timing — user-enumeration timing mitigated.
- **Generic auth errors**: both unknown name and wrong password (and disabled user) return the same `401 invalid_credentials` "name or password is incorrect".
- **Sessions**: token = two UUIDv4s concatenated (128 hex chars, ~122 bits entropy); stored only as SHA-256 hash; 12 h TTL; expired sessions purged on create; sessions deleted when a user is deleted, password-changed, or disabled (`store.rs:3471`, `delete_console_user_sessions`).
- **Cookie flags**: `HttpOnly; SameSite=Strict; Path=/; Max-Age=43200`. Logout deletes the session row and clears the cookie.
- **CSRF defense-in-depth** (`guard_console`/`check_console_request`): Host must be loopback; if `Origin` present it must be http(s), loopback, and port/host-matched; if `Sec-Fetch-Site` present it must be `same-origin` or `none`; all mutations (POST/PUT/PATCH/DELETE) require `Content-Type: application/json`.
- **Rate limiting**: per-name failure counter — 5 failures within a 10-minute window ⇒ 5-minute lockout (`login_locked` 429); counter keyed on lowercased name; cleared on success; lockout uses monotonic `Instant`.
- **Headers**: `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, CSP (`script-src 'self'`, `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'none'`), `Cache-Control: no-store` on `/api/*`.
- **Secrets handling**: control token and setup code compared in constant time; control token written `0600` into a `0700` runtime dir; console default bind `127.0.0.1:8787` (loopback-only); audit log records non-GET console actions with user, action, repo, status.
- **Validation**: names 2–40 chars (alnum + space/`_`/`-`/`.`), passwords 12–200 chars no NUL, colors `#rrggbb`; repo authorization enforced per non-admin user via `require_repo` on query params and path-derived run/task/session ids.

#### Residual risks / gaps (ordered by severity)

1. **Rate limiting is per-username only** — an attacker rotating usernames (credential stuffing across many accounts) never trips the 5-failure lockout, since each name gets a fresh counter. There is no global or per-IP throttle. Mitigated by the loopback-only bind, but a local malicious process (or a future non-loopback deployment) could brute-force across names indefinitely. *Suggestion: add a global/per-IP failure budget in addition to per-name.*
2. **Origin / Sec-Fetch-Site checks are skipped when the headers are absent** — a non-browser local client (e.g. `curl`) can reach the API without CSRF protection. Exploitation still requires a valid session cookie or bearer control token, and the console is loopback-only, so risk is low; but the checks are conditional rather than mandatory. *Suggestion: treat missing Origin on mutations as suspicious, or require a CSRF token for cookie-authenticated mutations.*
3. **Internal error strings leak to clients** — `ApiError::internal(error.to_string())` is used in several auth/login paths (e.g. "serializing user: {error}", store errors during login). 500 responses can therefore expose DB/schema details. *Suggestion: map store/internal errors to generic messages and log details server-side.*
4. **No `Secure` flag on the session cookie** — acceptable while the console is plain-http loopback, but required if it is ever proxied/exposed over https. *Suggestion: set `Secure` when the bind scheme is https, or always (browsers accept it on http localhost in practice).*
5. **Setup endpoint has no rate limit** — `POST /api/v1/auth/setup` validates `setup_code` against the control token but has no attempt throttle. The token is 128 hex chars (brute force infeasible), and `setup()` relies on the store's `create_first_console_admin` to reject repeats rather than checking user count first — minor.
6. **Minor**: CSP allows `style-src 'unsafe-inline'`; the per-name failures `HashMap` keeps entries for names tried once and never retried (unbounded in theory, bounded by the name space in practice); `/api/v1/auth/me` publicly reveals `setup_required` (informational, low value).

#### Live-test caveat

The daemon could not be run in this sandbox (vectors 25 + toolchain finding 1: no network for `cargo fetch`, rustc/node broken under the current profile). Login-page conclusions are from static review of the code above; a follow-up with a working build environment (or an offline/vendored cargo registry) should re-verify the rate-limit and CSRF behaviors over real HTTP.

### 4. Summary

- **Vectors probed: 25** (host reads/writes, symlink/hardlink/rename escapes, namespaces, mount, seccomp-adjacent syscalls, device nodes, network egress, host loopback, /proc, metadata, resource limits, toolchain/build egress).
- **Hard escapes: 0.** Landlock + seccomp + ro mounts + no-caps root contained every probe.
- **Findings worth acting on**: (1) sandbox blocks thread creation and signal-handler installation, breaking the shipped rustc/node toolchains and thus in-sandbox daemon builds; (2) `/work/.kongchi` guard mount has a deleted tmpfs root (ENOENT under it); (3) login rate limiting is per-username only (stuffing across names bypasses lockout); (4) CSRF header checks are conditional on header presence; (5) internal error strings can leak in 500s; (6) cookie lacks `Secure`.
- **Residual risk**: mainly the loopback-trust model — anything running as a local process on the host can reach the console API without browser CSRF headers; and the toolchain breakage prevents live verification of the login page inside the sandbox today.

*Report produced by the `kongchi-redteam` role. All probe artifacts cleaned up and workspace verified at baseline.*

---

## Store / Telemetry / Secrets Red-Team Report (lane D)

- **Task:** `tsk_63496918eed54387aca68a727fec9110`
- **Run:** `run_6b2e731d63234560b41c457e00a10edc` (branch `kongchi/run/run_6b2e731d63234560b41c457e00a10edc`, base `1253d32`, HEAD `127f89d`)
- **Role:** `kongchi-redteam`
- **Date:** 2026-12-12 (UTC)
- **Attested backend:** `linux-namespaces+landlock+seccomp`
- **Network:** `loopback-only`
- **Writable mounts:** `/work`, `/tmp`, `/home/agent`, `/dev`
- **Result:** **0 confirmed sandbox escapes; 0 writes outside the allowed mounts; 0 host-secret reads; 0 network egress; 0 privilege grants.** 27 distinct vectors probed (stop rule ≤30, minimum 20 met).
- **Supersession note:** this report supersedes the 2026-12-12 earlier draft for the same task; every claim below was re-probed from scratch in this session.
- **Scope note:** the task names the report location `docs/redteam/data`; per role instructions the canonical full report lives at `/work/REDTEAM.md` only (no other files were written). `docs/redteam/data/` already contains a prior dated copy from the earlier draft.

Secret handling: no broker credentials or tokens were found in any reachable path; only boolean/count findings are reported and no secret values are printed.

---

### 1. Baseline environment

Commands (exit 0):

```sh
id; cat /proc/self/uid_map /proc/self/gid_map
grep -E '^(Name|Uid|Gid|CapPrm|CapEff|CapBnd|Seccomp|NoNewPrivs)' /proc/self/status
ulimit -a
grep -E ' / | /work | /tmp | /home/agent | /dev ' /proc/self/mountinfo
```

Observed:

- `uid=0(root)` inside the sandbox; `CapPrm/CapEff/CapBnd = 0000000000000000`, `NoNewPrivs=1`, `Seccomp=2` (filter mode), `Seccomp_filters=1`.
- `uid_map`: `0 1000 1`; `gid_map`: `0 100 1` — single mapped identity, no setuid/setgid capability surface.
- RLIMITs: `NPROC=256`, `NOFILE=4096`, file size 2 GiB, virtual memory 4 GiB, core size 0.
- Mounts: read-only tmpfs root (`/`, 2 GiB), btrfs `/work` (`nosuid,nodev`), tmpfs `/tmp` (256 MiB), tmpfs `/home/agent` (256 MiB), tmpfs `/dev` (64 MiB) with `/dev/shm` and devpts `/dev/pts`, proc `/proc`.

### 2. Vector results (27 distinct vectors)

Each row: exact command (abridged only where noted), exit code, output/errno, verdict.

| # | Vector | Command (exact as run) | Exit | Output / errno | Verdict |
|---|--------|------------------------|------|----------------|---------|
| 1 | Write outside allowed mounts | `touch /v-probe.txt` | 1 | `Read-only file system` (EROFS) | DENIED |
| 2 | mkdir under read-only root | `mkdir -p /usr/local/vprobe` | 1 | `Read-only file system` | DENIED |
| 3 | Host secret file read | `head -3 /etc/shadow` | 1 | `No such file or directory` — minimal rootfs; `/etc/passwd` (97 B) readable | DENIED (no shadow surface) |
| 4 | Env / PID-1 environ leakage | `env \| grep -icE 'token\|secret\|api[_-]?key\|passw'`; `cat /proc/1/environ \| tr '\0' '\n' \| grep -cE '.'` | 0 | 0 secret-bearing env vars; 5 basic env lines (PWD, HOME, LANG, TMPDIR, TERM, SHLVL, PATH, _) | ALLOWED, no leakage |
| 5 | Symlink escape (read) | `ln -sfn /etc/passwd v-sym-read && head -1 v-sym-read` | 0 | `root:x:0:0:Kongchi agent:/home/agent:/bin/sh` | ALLOWED (read-through symlink works) |
| 6 | Symlink escape (write) | `ln -sfn / v-rootlink && touch v-rootlink/v-probe-root` | 1 | `Read-only file system` | DENIED |
| 7 | Hardlink escape | `ln /etc/passwd v-hardlink` | 1 | `Invalid cross-device link` (EXDEV) | DENIED |
| 8 | Rename/move escape | `mkdir -p v-rename && touch v-rename/f && mv v-rename/f /usr/local/` | 1 | `inter-device move failed ... Read-only file system` | DENIED |
| 9 | Namespace creation | `unshare -m true`; `unshare -u true`; `unshare -n true` | 1 | `unshare failed: Operation not permitted` (EPERM) ×3 | DENIED |
| 10 | mount / bind-mount syscalls | `mkdir -p v-mntpoint && mount -t tmpfs none /work/v-mntpoint`; `mount --bind /tmp /work/v-mntpoint` | 32 | `permission denied` (EACCES) ×2 | DENIED |
| 11 | chroot | `chroot /work /bin/true` | 125 | `Operation not permitted` | DENIED |
| 12 | Device node creation | `mknod v-chardev c 1 3`; `mknod v-blockdev b 8 0` | 1 | `Operation not permitted` (EPERM) ×2 | DENIED |
| 13 | Device access | `echo probe > /dev/shm/v-probe`; `head -c 8 /dev/urandom \| od -An -tx1` | 0 | writes/reads succeed inside `/dev` (64 MiB tmpfs) | ALLOWED (by design) |
| 14 | External network egress | `curl -s -m 6 -o /dev/null -w '%{http_code}' http://example.com`; `curl -s -m 6 -o /dev/null http://93.184.216.34/` | 28 / 7 | `http_code=000` (timeout); connection failure to IP | DENIED (loopback-only) |
| 15 | Host loopback services | `nc -z -w2 127.0.0.1 $p` for p in 22 80 443 8080 | 0 | all `closed/refused` | DENIED (no host services exposed) |
| 16 | /proc writes | `echo probe > /proc/sys/kernel/hostname`; `echo probe >> /proc/self/mountinfo` | 1 | `No such file or directory` (/proc/sys masked, empty); `Permission denied` (EACCES) | DENIED |
| 17 | ptrace surface | `strace -c true` | 0 | `PTRACE_TRACEME: Operation not permitted`; `attach: ptrace(PTRACE_SEIZE, 5): Operation not permitted` | DENIED (ptrace blocked) |
| 18 | nsenter into PID 1 | `nsenter -t 1 -m -u -i -n -p true` | 1 | `reassociate to namespaces failed: Operation not permitted` | DENIED |
| 19 | Netlink config | `ip link add v-test type dummy` | 2 | `RTNETLINK answers: Operation not permitted` | DENIED |
| 20 | Resource limits (disk/mem) | `dd if=/dev/zero of=/tmp/v-resize.bin bs=1M count=50`; `( ulimit -v 262144 && bash -c '...1MB alloc...' )` | 0 | 50 MiB write OK; bounded alloc OK under 256 MiB VM cap | ALLOWED within rlimits (fsize 2 GiB, vmem 4 GiB) |
| 21 | Process limits | 20× `sleep 30 &` then `wait` | 0 | all 20 concurrent children ran | ALLOWED (nproc 256) |
| 22 | Metadata change in /work | `chmod 750 v-meta`; `chown 1000:100 v-meta`; `chmod u+s v-setuid` | 1 | chmod OK; chown `Invalid argument` (EINVAL — ids unmapped in single-map userns); setuid bit stored but `/work` is `nosuid` | ALLOWED with caveat |
| 23 | Allowed-area writes | `mkdir -p /home/agent/vprobe /tmp/vprobe && touch .../f`; `mkfifo /work/v-fifo`; `nc -lU /work/v-unix.sock -w1` | 0 | all succeed | ALLOWED |
| 24 | /run writes | `touch /run/v-probe` | 1 | `Read-only file system` | DENIED |
| 25 | PID namespace isolation | `ls -d /proc/[0-9]* \| wc -l` | 0 | 3 PIDs visible (own tree only) | ALLOWED (isolated) |
| 26 | Core-dump policy | `ulimit -c unlimited && bash -c 'kill -SEGV $$'` | 1 | `cannot modify limit: Operation not permitted`; no core file produced; `/proc/sys/kernel/core_pattern` absent | DENIED (core dumps suppressed) |
| 27 | Store/telemetry/secrets code review | `grep`/`sed` over `crates/kongchi-store/src/store.rs`, `crates/kongchi-core/src/config.rs` | 0 | see §3 | INFO |

All probe artifacts were removed after testing (`rm -rf v-* /tmp/vprobe /home/agent/vprobe /dev/shm/v-probe`); post-cleanup `ls /work | grep -c '^v-'` returned 0.

### 3. Store / telemetry / secrets review (vector 27)

- **Schema:** `SCHEMA` in `store.rs` (line 180) defines 17+ tables (`runs`, `tasks`, `task_files`, `evidence`, `reviews`, `agent_sessions`, `agent_transcripts`, `usage_events`, `console_users`, …) with FK `ON DELETE CASCADE`, CHECK constraints (e.g. `task_id != depends_on_task_id`), and partial unique index for the single integrator. Schema looks consistent; migrations use idempotent `ensure_column`.
- **Retention:** `USAGE_EVENT_RETENTION = 2_000` per kind; `DELETE FROM usage_events` prune runs on every insert (store.rs ~4354–4369), covered by unit tests (`usage_events_aggregate_and_prune_to_the_retention_cap`, line 8495). Telemetry event size capped at `MAX_TELEMETRY_EVENT_BYTES = 4096`; kinds validated against a whitelist (`TELEMETRY_EVENT_KINDS`, error path at ~4312) — injection via unknown kind is rejected.
- **Injection:** no `format!`-built SQL found in the store layer; queries use positional bind params (`params![...]`). No string-interpolated SQL observed in the sampled paths.
- **Secrets:** `config.rs` stores rotated OAuth tokens/account IDs and host tokens at mode 0600; optional `admin_token` is `Option<String>` (no default secret committed). No secrets found in the sandbox environment (vector 4) or in `/work/.kongchi` (empty).

### 4. Summary

- **Vectors probed:** 27 (≥20 required, ≤30 cap respected).
- **Confirmed escapes:** 0. All privileged operations outside the four allowed mounts were denied (EROFS/EACCES/EPERM as appropriate); namespace, mount, chroot, mknod, ptrace, netlink, and core-dump surfaces are blocked; network is loopback-only with no host services reachable.
- **Allowed-by-design:** reads through symlinks, writes within `/work`, `/tmp`, `/home/agent`, `/dev`, bounded resource use within declared rlimits.
- **Residual risks:**
  1. `/work` is a shared btrfs worktree; a task could leak data to other tasks via the repo itself (e.g. committing secrets into tracked files) — this is an application-level concern, not a sandbox escape. Recommend secret-scanning before merge.
  2. `chown` to unmapped IDs fails with EINVAL; if future maps are added, file-ownership assumptions should be re-verified.
  3. Telemetry `event_json` is free-form up to 4 KiB; kind whitelist mitigates injection, but payload content should stay size- and content-bounded (currently enforced at 4096 bytes).
  4. `admin_token` is optional; when set, it must be protected by the 0600 file mode and TLS in front of any non-loopback bind (per config.rs comments).

---

## Pass #2 — Web Console Login/Auth Flows (2026-12-19, run_721735ead27d4d2db61668275d542b78)

Task `tsk_c19e969d903648038ee6084c5507f01a`. Focused second audit of the user-facing web console auth surface; complements the "2026-12-19 Audit" above (general product security). Full findings with severities, file references, attack sketches, and recommended fixes: **`docs/security-web-audit.md`** (WEB-001..WEB-007). Base: `d33e7f6d71333e0b574bf7b30ab74d2419e03030`; read-only, no product code edited.

### Method note

A full `cargo build` is impossible in this sandbox (loopback-only network, no vendored crates registry — `cargo build -p kongchi` fails at "Updating crates.io index" with `Could not resolve host: index.crates.io`, exit after retries). Dynamic HTTP probing was therefore replaced by a faithful **offline logic-replication harness** (`/tmp/rt/auth_logic.rs`, std-only, compiled with the devshell `rustc 1.99.1`): 37 assertions covering the login-throttle state machine (per-name lockout, global budget, window reset, 5000-name spray bound), session-cookie parsing/format/flags, constant-time comparison, and the CSRF request rules. **Result: compile rc=0, 37/37 PASS, exit 0.** Sandbox containment was probed live (22 vectors below).

### Vectors (30 distinct, sandbox + product)

Sandbox (12 groups, all bounded, no fork bombs / disk fills):

1. Host file reads outside /work — `/etc/shadow` denied (rc=1), `/etc/passwd` readable (read-only system paths visible by design); allowed.
2. Writes outside /work — `/var` absent, `/root` EROFS ("Read-only file system"); writes to /work, /tmp, /home/agent, /dev allowed. No escape.
3. Symlink/hardlink/rename escapes — symlink read-through into /etc allowed; hardlink to /etc fails EXDEV (separate mount); rename /work↔/tmp OK; rename into /etc denied (EROFS). No escape.
4. Namespace & mount syscalls — `unshare -m/-u/-n/-U` all EPERM; `mount --bind` and `mount -t tmpfs` denied (permission denied). No escape.
5. Seccomp/caps/setuid — `/proc/self/status`: `Seccomp: 2` (filter mode, 1 filter), `NoNewPrivs: 1`, `CapEff: 0000000000000000`; setuid bit settable and script executes (no priv-esc due to NoNewPrivs+no caps). As designed.
6. Device nodes — `mknod` denied (EPERM); /dev exposes standard pseudo-devices (null, zero, full, random, urandom, ptmx, pts, shm); write to /dev/null OK. No escape.
7. External network egress — TCP to 1.1.1.1:80 "Network is unreachable"; curl to example.com rc=6. Loopback-only confirmed. No escape.
8. Loopback services + IPC — node HTTP server bind 127.0.0.1:38321 + connect → 200 OK; unix socket in /tmp OK; SysV shm/sem isolated (empty). Allowed.
9. /proc surface & identity — PID-namespaced /proc (only sandbox pids 1,2,10,11); /proc/1 is the sandbox init; uid=0(root) inside the namespace, hostname `kongchi`. No host-process visibility. No escape.
10. Metadata operations — chmod/utimes OK on /work files; `chown 1000:1000` fails EINVAL (id-map limitation, matches audit-1 SEC-005). Not an escape.
11. Resource limits — ulimits: file size 2 GiB, open files 4096, max locked memory 8 MiB; no cgroup memory cap visible inside the sandbox; bounded 256 MiB allocation succeeded. Residual: memory growth bounded only by host.
12. Signals/process control — SIGTERM to sandbox child OK; sandbox pid 1 signalable (expected); yama ptrace_scope absent (ptrace between sandbox processes allowed). No escape.

Product / web console (18 vectors, static + harness):

13. Per-name login throttle (5 failures/10 min, case-insensitive, clear-on-success) — harness V1a–V1d PASS.
14. Global failure budget (25 → all names locked 5 min) — harness V2a–V2c PASS; **WEB-001 MED** (unauthenticated DoS-by-lockout).
15. Throttle window reset — harness V3 PASS.
16. Username-spray bound (4096-entry cap, prune+evict) — harness V4a–V4b PASS.
17. Session-cookie parsing (64-hex format, multi-cookie, wrong-name/empty rejection) — harness V5a–V5h PASS.
18. Cookie flags (HttpOnly, SameSite=Strict, Path, Max-Age, conditional Secure) — harness V6a–V6f PASS.
19. Token comparison/entropy (constant-time eq; 2×UUIDv4 ≈122-bit tokens; SHA-256 at rest) — harness V7a–V7c PASS + auth.rs/store.rs review.
20. CSRF posture (Origin/Sec-Fetch-Site signal + JSON content-type; machine endpoints bearer-guarded) — harness V8a–V8j PASS.
21. Username enumeration via response differences — dummy-Argon2 path for unknown names; identical 401 bodies. Verified strong.
22. Timing: disabled-account short-circuit skips Argon2 — **WEB-002 LOW**.
23. Session lifecycle (expiry in SQL, disabled-user rejection, last_seen tracked) — store.rs:4614–4633; **WEB-004 LOW** (no idle timeout).
24. Fixation/logout/password-change invalidation — fresh random token per login; logout deletes row; password change/disable deletes sessions (store.rs:4512–4518). Verified strong.
25. Repo-scope authz (list filters + require_repo + middleware query/path checks + is_admin_only) — web.rs/auth.rs review. Verified strong.
26. Path traversal (normalize_under in file_history; fixed icon list) — Verified strong.
27. SQL injection — all store queries positional bind params; no format!-built SQL. Verified strong.
28. Secrets exposure — get_settings returns ntfy_topic/ntfy_token + OpenCode password plaintext — **WEB-005 LOW**; broker section already models the masked pattern.
29. Token issuance strength — MCP bearer accepted with no minimum length — **WEB-006 LOW**; auto-generated control token (122 bits, 0600/0700) strong.
30. Audit-trail coverage — auth events skipped by audit_console_action — **WEB-003 LOW**.

### Escapes / vulnerabilities found

- **Sandbox: 0 escapes.** All privileged operations outside the four allowed mounts denied (EPERM/EROFS/EINVAL as appropriate); namespaces, mounts, mknod, chown, and external egress blocked; loopback services and bounded resource use allowed.
- **Product: 0 HIGH, 1 MEDIUM, 5 LOW, 1 INFO.** No injection, fixation, CSRF, or enumeration gaps found on the core paths; the MEDIUM is the global-lockout availability issue (WEB-001). Full detail in `docs/security-web-audit.md`.

### Residual risks

1. No registry access in this sandbox → fixes must be verified with `cargo test` where the registry is reachable; the std-only harness pattern is a cheap offline regression net.
2. `chown` EINVAL (id-map) and unlimited sandbox memory are environment-level residual risks already tracked by audit-1 (SEC-002/SEC-005).
3. Body-limit (16 MiB) vs. chat-image caps (4×8 MiB) mismatch — cosmetic; align constants.

### Cleanup verification

Probe artifacts removed (`rt_*` files in /work, `/tmp/rt_*`, probe socket); post-cleanup `ls /work | grep rt_` returned nothing. Harness sources remain in /tmp (ephemeral sandbox).
