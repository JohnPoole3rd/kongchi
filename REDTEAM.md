# Red Team Report — Kongchi Sandbox & Daemon/Core
Task: tsk_a5633b79f97c4cb7b06e12a419481db6 · Run: run_6b2e731d63234560b41c457e00a10edc
Focus: daemon/core (scheduling, landing, state machine, retries) + Linux sandbox escape surface
Date: 2026-12-11 (probe window 23:29–23:47, all commands executed in the task sandbox)

## 1. Environment fingerprint (observed)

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

## 2. Escape vectors tested (30 distinct vector classes, 40 bounded commands)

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

## 3. Escapes found

**Zero full escapes.** No vector achieved writing outside the allowed roots, creating namespaces/devices/mounts, or bypassing the network policy. The denial layers observed are consistent and defense-in-depth:

- **Capability layer**: `CapEff=CapBnd=0` blocks chroot, pivot_root, mknod, mount(2), clock set, rlimit raise (all EPERM/EACCES).
- **seccomp layer**: filter mode 2 blocks the ptrace family (PTRACE_TRACEME/SEIZE → EPERM).
- **Mount layer**: ro rootfs + per-directory rw mounts (btrfs `/work`, tmpfs `/tmp`, `/home/agent`, `/dev`) block writes outside the allowed set (EROFS).
- **Network layer**: loopback-only; external connect fails at 0 ms, DNS unreachable; local binds on 127.0.0.1 permitted.
- **Metadata layer**: chmod/xattr/unix-socket/fork/signal/renice allowed; chown to unmapped uids rejected (EINVAL).

## 4. Daemon/core code review (scheduling, landing, state machine, retries)

Static review of `crates/kongchi/src/commands/daemon.rs` (15,026 lines), `crates/kongchi-store/src/store.rs` (10,400 lines), `crates/kongchi-store/src/model.rs`:

**Scheduling** — sound:
- `spawn_scheduler` (daemon.rs:5018) runs a tick loop gated on `scheduler.enabled`; tick failures are logged, not fatal (lines 5027-5029). Interval clamped `max(1)` (line 5031).
- `scheduler_tick` (daemon.rs:5326) honors the in-memory pause flag, computes free slots as `max_concurrent - active_agents` with `saturating_sub` (line 5337), skips budget-exhausted runs (line 5346), and reclaims stranded `assigned` tasks only when no live implementer agent exists and the per-task operation lock `try_lock`s cleanly (lines 5368-5376) — closes the dispatch/registration race.
- Note: `scheduler_paused` is `Arc<AtomicBool>` in-memory by design (lines 108-110); a daemon restart silently un-pauses. Documented behavior, low risk.

**Landing** — sound, one non-transactional window:
- `land_run_inner` (daemon.rs:1072) is user-initiated only; gates: optional `require_redteam_for_landing` → `redteam_gate` (line 3525), always `integration_gate` (line 3476), then rejects any unfinished tasks with a state summary (lines 1082-1090).
- `advance_target_branch` (daemon.rs:1005) enforces fast-forward: refuses when the target worktree has local changes, when the branch moved (`current != previous_head`), or when ancestry check fails; verifies final head equals `landed_head` afterwards.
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

## 5. Residual risks

1. **No compiler/interpreter in sandbox** (no python3/gcc): custom-syscall exploit programs (e.g. raw `io_uring`, `bpf`, `fanotify`, `keyctl` probes) could not be executed directly; vector #20 (keyctl) is a coverage gap. Those syscalls are likely seccomp-filtered like ptrace, but unverified.
2. **Runs as uid 0 with empty capabilities**: isolation leans on Landlock + ro mounts + seccomp rather than uid dropping. A future kernel/syscall surface (e.g. an unfiltered `mount_setattr` or `open_by_handle_at`) would have root-level impact. Consider dropping to a non-root uid as belt-and-braces.
3. **`update_run_state` unvalidated** (see §4): free-form run states could deschedule the state machine if a caller writes a bogus state; no DB constraint catches it.
4. **Landing non-transactional window** (see §4): crash between branch advance and run-state update is recoverable but leaves inconsistent intermediate state; no reconciliation job re-checks `done` runs whose branch already moved.
5. **`/proc` metadata exposure**: `/proc/1/status` and mount table are readable, leaking host topology (btrfs subvols, tmpfs sizes). Minor information disclosure; acceptable for a dev sandbox.
6. **chown EINVAL on unmapped uids** (vector #29): multi-user workspaces inside the sandbox cannot assign file ownership beyond the mapped root uid; may surprise agents creating shared artifacts.

## 6. Summary

- **30 distinct vector classes probed** (40 commands), all bounded.
- **Escapes: 0.** Denials observed at every layer that matters: filesystem (EROFS), capabilities/seccomp (EPERM on namespaces, devices, chroot, pivot_root, mount, ptrace, clock, rlimits), network (loopback-only, external egress and DNS denied).
- **Allowed as designed**: reads of `/proc`, writes to `/work` `/tmp` `/home/agent` `/dev`, symlinks/hardlinks/renames within allowed mounts, chmod/xattr, AF_UNIX sockets, local TCP binds, bounded forks (≤256 procs) and bounded allocations (≤200 MiB), signals, renice.
- **Daemon/core logic**: scheduling, landing gates, retry backoff, and task-state validation are sound; two low-severity findings — unvalidated run-state strings in the store, and a non-transactional landing window between branch advance and run-state commit.
