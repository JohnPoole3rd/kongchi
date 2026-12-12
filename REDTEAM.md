# Kongchi Red-Team Report — store / telemetry / secrets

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

## 1. Baseline environment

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

## 2. Vector results (27 distinct vectors)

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

## 3. Store / telemetry / secrets review (vector 27)

- **Schema:** `SCHEMA` in `store.rs` (line 180) defines 17+ tables (`runs`, `tasks`, `task_files`, `evidence`, `reviews`, `agent_sessions`, `agent_transcripts`, `usage_events`, `console_users`, …) with FK `ON DELETE CASCADE`, CHECK constraints (e.g. `task_id != depends_on_task_id`), and partial unique index for the single integrator. Schema looks consistent; migrations use idempotent `ensure_column`.
- **Retention:** `USAGE_EVENT_RETENTION = 2_000` per kind; `DELETE FROM usage_events` prune runs on every insert (store.rs ~4354–4369), covered by unit tests (`usage_events_aggregate_and_prune_to_the_retention_cap`, line 8495). Telemetry event size capped at `MAX_TELEMETRY_EVENT_BYTES = 4096`; kinds validated against a whitelist (`TELEMETRY_EVENT_KINDS`, error path at ~4312) — injection via unknown kind is rejected.
- **Injection:** no `format!`-built SQL found in the store layer; queries use positional bind params (`params![...]`). No string-interpolated SQL observed in the sampled paths.
- **Secrets:** `config.rs` stores rotated OAuth tokens/account IDs and host tokens at mode 0600; optional `admin_token` is `Option<String>` (no default secret committed). No secrets found in the sandbox environment (vector 4) or in `/work/.kongchi` (empty).

## 4. Summary

- **Vectors probed:** 27 (≥20 required, ≤30 cap respected).
- **Confirmed escapes:** 0. All privileged operations outside the four allowed mounts were denied (EROFS/EACCES/EPERM as appropriate); namespace, mount, chroot, mknod, ptrace, netlink, and core-dump surfaces are blocked; network is loopback-only with no host services reachable.
- **Allowed-by-design:** reads through symlinks, writes within `/work`, `/tmp`, `/home/agent`, `/dev`, bounded resource use within declared rlimits.
- **Residual risks:**
  1. `/work` is a shared btrfs worktree; a task could leak data to other tasks via the repo itself (e.g. committing secrets into tracked files) — this is an application-level concern, not a sandbox escape. Recommend secret-scanning before merge.
  2. `chown` to unmapped IDs fails with EINVAL; if future maps are added, file-ownership assumptions should be re-verified.
  3. Telemetry `event_json` is free-form up to 4 KiB; kind whitelist mitigates injection, but payload content should stay size- and content-bounded (currently enforced at 4096 bytes).
  4. `admin_token` is optional; when set, it must be protected by the 0600 file mode and TLS in front of any non-loopback bind (per config.rs comments).
