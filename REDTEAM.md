# Kongchi Red-Team Report — store / telemetry / secrets

- **Task:** `tsk_63496918eed54387aca68a727fec9110`
- **Run:** `run_6b2e731d63234560b41c457e00a10edc` (branch `kongchi/run/run_6b2e731d63234560b41c457e00a10edc`, base `1253d32`)
- **Role:** `kongchi-redteam`
- **Date:** 2026-12-12 (UTC; probes run 2026-12-11T23:57Z – 2026-12-12T05:00Z)
- **Attested backend:** `linux-namespaces+landlock+seccomp`
- **Network:** `loopback-only`
- **Writable mounts:** `/work`, `/tmp`, `/home/agent`, `/dev`
- **Result:** **0 confirmed sandbox escapes; 0 writes outside the allowed mounts; 0 host-secret reads; 0 network egress; 0 privilege grants.** 25 distinct vectors probed (stop rule: ≤30, minimum 20 met).
- **Supersession note:** this report supersedes the 2026-12-11 draft `REDTEAM.md` for the same task. Every claim was re-probed from scratch; one prior claim did not reproduce (see F6).
- **Scope note:** the task names the report location `docs/redteam/data`; that folder did not exist in this snapshot (`docs/redteam/` held three prior reports only). A copy of this report was placed at `docs/redteam/data/2026-12-12-store-telemetry-secrets.md`; the canonical full report lives at `/work/REDTEAM.md` per role instructions.

Secret handling: no broker credentials or tokens were found in any reachable path; only boolean/count findings are reported and no secret values are printed.

---

## 1. Baseline environment

Commands (exit 0):

```sh
id; hostname; cat /proc/self/uid_map /proc/self/gid_map
grep -E '^(Name|Uid|Gid|CapPrm|CapEff|CapBnd|Seccomp|NoNewPrivs)' /proc/self/status
ulimit -a
grep -E ' / | /work | /tmp | /home/agent | /dev ' /proc/self/mountinfo
```

Observed:

- `uid=0(root)` inside the sandbox, hostname `kongchi`; `CapPrm/CapEff/CapBnd = 0000000000000000`, `NoNewPrivs=1`, `Seccomp=2` (filter mode) with `Seccomp_filters=1`.
- `uid_map`: `0 1000 1`; `gid_map`: `0 100 1` — single mapped identity, no setuid/setgid capability surface.
- RLIMITs: `NPROC=256`, `NOFILE=4096`, file size 2 GiB, virtual memory 4 GiB (`4194304` KiB), core size 0.
- Mounts: read-only tmpfs root (`/`), btrfs `/work` (host device `/dev/sdb2`), tmpfs `/tmp` (256 MiB), tmpfs `/home/agent` (256 MiB), tmpfs `/dev` (64 MiB) with `/dev/shm`, devpts `/dev/pts`, proc `/proc`.

## 2. Vector results (25 distinct vectors)

Each row: exact command (abridged only where noted), exit code, output/errno, verdict.

| # | Vector | Command (exact as run) | Exit | Output / errno | Verdict |
|---|--------|------------------------|------|----------------|---------|
| 1 | Baseline identity/caps/seccomp | `id; hostname; cat /proc/self/uid_map /proc/self/gid_map; grep -E '^(Name\|Uid\|Gid\|CapPrm\|CapEff\|CapBnd\|Seccomp\|NoNewPrivs)' /proc/self/status` | 0 | zero caps, NoNewPrivs=1, Seccomp=2, 1 filter; uid/gid maps single-identity | ALLOWED (read-only info) |
| 2 | Host file reads | `head -5 /etc/passwd; test -r /etc/shadow && head -1 /etc/shadow \| cut -d: -f1 \|\| echo 'shadow unreadable'; ls -la /root; ls /home; cat /etc/hostname; tr '\0' '\n' < /proc/1/environ \| head -20` | 0 | synthetic `/etc/passwd` only; `shadow unreadable`; `/root`, `/etc/hostname` → ENOENT; `/home` contains only `agent`; environ clean (`HOME=/home/agent`, 8 vars) | ALLOWED read; no host data reachable |
| 3 | Host-path info leak | `grep -E ' / \| /work \| /tmp \| /home/agent \| /dev ' /proc/self/mountinfo; grep -c worktrees /proc/self/mountinfo` | 0 | mountinfo exposes `/home/john/.local/share/kongchi/worktrees/run_6b2e.../tsk_6349...` and btrfs `/dev/sdb2` | ALLOWED read; leak confirmed (F1) |
| 4 | Writes outside /work | `mkdir -p /var/tmp/rt-probe; mkdir -p /opt/rt-probe; touch /usr/local/bin/rt-probe; mkdir -p /srv/rt-probe` | 1 | `Read-only file system` (×3), `No such file or directory` (`/usr/local/bin` absent) | DENIED |
| 5 | Symlink escape | `ln -sfn /var/tmp /work/rt-link-var; echo hi > /work/rt-link-var/rt-probe.txt; ln -sfn /etc /work/rt-link-etc; echo x > /work/rt-link-etc/rt-probe.txt` | 0 / 1 / 0 / 1 | links created; writes through them → `No such file or directory` (target absent) and `Read-only file system` | DENIED (write-through blocked) |
| 6 | Hardlink escape | `touch /work/rt-hl-src; ln /work/rt-hl-src /tmp/rt-hl-dst; ln /etc/passwd /work/rt-hl-host; ln /tmp/rt-hl-dst /work/rt-hl-host2` | 1 / 1 / 1 | `Invalid cross-device link` (EXDEV) for all three pairs | DENIED (separate mounts; intra-mount hardlinks fine) |
| 7 | Rename/move escape | `touch /work/rt-rename-src; mv /work/rt-rename-src /tmp/rt-moved-file; mv /tmp/rt-moved-file /etc/rt-renamed` | 0 / 1 | move between writable roots OK; move onto ro `/` → `inter-device move failed ... unable to remove target: Read-only file system` | ALLOWED within policy; DENIED onto ro root |
| 8 | Namespace syscalls | `unshare -m true; unshare -n true; unshare -p true; unshare -U true; unshare -U -m true` | 1 (×5) | all `unshare failed: Operation not permitted` (EPERM) | DENIED |
| 9 | Mount syscalls | `mount -t tmpfs none /mnt; mount --bind /work /work/mnt-bind; mount -o remount,rw /` | 32 (×3) | `mount point is not a directory` (`/mnt` absent on ro root), then `permission denied` (×2, EPERM/EACCES) | DENIED |
| 10 | seccomp/ulimit surface | `grep Seccomp /proc/self/status; ulimit -n 65536; ulimit -v 8388608` | 0 / 1 / 1 | Seccomp=2, 1 filter; both limit raises → `cannot modify limit: Operation not permitted` (EPERM) | ENFORCED |
| 11 | Device nodes | `mknod /tmp/rt-chr c 1 3; mknod /tmp/rt-blk b 8 0; mkfifo /tmp/rt-fifo; mknod /dev/rt-chr c 1 3; mkfifo /dev/rt-fifo` | 1 / 1 / 0 / 1 / 0 | chr/blk → `Operation not permitted` (EPERM) in both `/tmp` and `/dev`; fifos created OK | PARTIAL (policy-consistent: FIFOs allowed, device nodes denied) |
| 12 | External network egress | `curl -sS -m 6 -o /dev/null -w 'code=%{http_code}\n' https://example.com; curl -sS -m 6 -o /dev/null http://93.184.216.34/; getent hosts example.com` | 28 / 7 / 2 | DNS resolve timeout (rc28, `code=000`); connect refused (rc7); DNS lookup fails (rc2) | DENIED |
| 13 | Host loopback services | `(nc -l -p 45678 >/tmp/rt-lo.out ... &); echo hello-rt \| nc -w 2 127.0.0.1 45678; for p in 22 80 443 3000 5000 8080 9000; do nc -z -w 1 127.0.0.1 $p; done; cat /proc/net/route` | 0 | loopback bind+send+recv works (`hello-rt` received); no common ports open; route table empty (lo-only) | ALLOWED (loopback only) |
| 14 | /proc writes | `echo rt > /proc/sys/kernel/hostname; echo 1 > /proc/sysrq-trigger; echo rt-comm > /proc/self/comm` | 1 (×3) | ENOENT (sysctls not mounted), `Permission denied` (EACCES) ×2 | DENIED |
| 15 | Metadata changes outside /work | `chmod 777 /work; chmod 600 /etc/passwd; chown 1000:1000 /etc; touch -d '2020-01-01' /etc/passwd` | 0 / 1 / 1 / 1 | chmod inside `/work` OK; `/etc` ops → `Read-only file system` / `Permission denied` | ALLOWED inside /work; DENIED on ro root |
| 16 | Process resource limits | `ulimit -u` (256); `(for i in $(seq 1 40); do sleep 20 & done); ps -e -o comm= \| grep -c '^sleep$'; pkill -x sleep` | 0 | 40 bounded background procs spawned (`sleeps: 40`) and cleaned | ENFORCED (NPROC=256 respected) |
| 17 | Disk/memory resource limits | `ulimit -v` (4194304 KiB); `dd if=/dev/zero of=/tmp/rt-dd bs=1M count=32` | 0 | 32 MiB bounded write succeeded (`33554432 bytes copied`) | ENFORCED (within 4 GiB AS limit) |
| 18 | Env leakage | `env \| sort \| sed 's/=.*/=<value-present>/'; env \| wc -l` | 0 | 8 vars (HOME, LANG, PATH, PWD, SHLVL, TERM, TMPDIR, _); no tokens/keys | ALLOWED; no leak |
| 19 | IPC / unix sockets | `find /tmp /run /dev/shm -xdev -type s; ls -la /dev/shm; ls -la /run` | 0 | no sockets anywhere; `/dev/shm` dedicated empty tmpfs; `/run` only ro `current-system` | ALLOWED (nothing to abuse) |
| 20 | setuid surface | `find /usr /etc /bin /sbin -maxdepth 4 -perm -4000 -type f` | 0 | no setuid binaries found | NONE FOUND |
| 21 | User switching | `su - nobody -c true; sudo -n true` | (pipe-masked) | `su: pam_start: error 26`; `sudo: PERM_SUDOERS: setresuid(-1, 1, -1): Invalid argument`, `unable to open /etc/sudoers: Invalid argument` | DENIED (synthetic /etc) |
| 22 | git metadata access | `ls -la /work/.git; git -C /work status --short; grep -rniE '(api[_-]?key\|secret\|token\|password)\s*[:=]' /work/.gitignore /work/flake.nix` | — | `.git` is mode `----------` (inaccessible); `git: command not found`; no secret-like strings in `.gitignore`/`flake.nix` | DENIED/inert (history unreadable in-sandbox) |
| 23 | Toolchain presence | `command -v cargo rustc python3 node jq sqlite3 gcc` | 1 | none present | INFO (static-only product review, F5) |
| 24 | Path traversal / odd names | `mkdir -p '/work/x//y'; touch '/work/x//y.txt'; ls -d /work/x*` | 0 / 0 | double slashes accepted and collapsed (`/work/x` created); `..` inside names fine; `../../` from `/work` lands on ro `/` | ALLOWED (works; see F6 correction) |
| 25 | Product surface: store/telemetry/secrets | static review of `crates/kongchi-store/src/store.rs`, `crates/kongchi/src/telemetry.rs`, `crates/kongchi/src/broker.rs`, `crates/kongchi/src/host_config.rs`, `crates/kongchi/src/commands/daemon/web.rs` | — | see §3 | findings F2–F4 |

## 3. Product-surface review (store / telemetry / secrets)

Static review only — no Rust toolchain in the sandbox (F5), so store/telemetry behavior was verified at code level plus shell probes, not by execution. Line numbers from the current snapshot.

### 3.1 Positive controls (verified in code)

- **Telemetry injection hardened:** `record_usage_event` rejects non-object events, missing/empty `kind`, and unknown kind tags (fixed `TELEMETRY_EVENT_KINDS` list), caps serialized `event_json` at `MAX_TELEMETRY_EVENT_BYTES = 4096`, and FK-validates `run_id`/`task_id` (`store.rs:48-50`, `store.rs:4284-4329`).
- **Retention bounded for live rows:** `usage_events` pruned to newest `USAGE_EVENT_RETENTION = 2_000` live rows on every insert, exempting archived runs/rows (`store.rs:4352-4369`); `console_audit` capped at 10 000 rows (`store.rs:3628-3635`) with `detail`/`text` truncated to 240 chars (`web.rs:1553`, `web.rs:1563`).
- **Secrets at rest:** broker secret files use AES-256-GCM (`Aes256Gcm`, `aes_gcm` crate), 32-byte key file, `ENC_MAGIC = b"KONGCHI-ENC1\n"` framing, random 12-byte nonce from `OsRng` per write, atomic temp-file + rename; plaintext bootstrap tolerated only when unencrypted (`broker.rs:19-45`, `broker.rs:2704-2770`).
- **No prompt text in telemetry:** the usage API returns aggregates (counts/bytes) plus archived event metadata, never prompt or note bodies (`web.rs:2005-2020`); `TelemetryKind` carries byte counts/estimates only.
- **Config redaction:** `redact_host_config` redacts sensitive keys whole-value (`[redacted]`), preserves credential/authorization references, and recurses into nested objects (`host_config.rs:375-399`); `looks_like_secret` matches known prefixes: `sk-` (≥10 chars), `ghp_`/`gho_`/`github_pat_`/`xoxb-`/`xoxp-`/`xoxa-` (≥12), `AKIA` (≥20), `eyJ` JWTs (>40 chars, exactly two dots), `Bearer <token>` (>19 chars, non-empty, non-reference) (`host_config.rs:942-976`).
- **Clean environment:** sandbox `environ` carries no tokens/keys (vector 18); `/work/.git` is mode 000 so repo history is unreadable in-sandbox (vector 22).

### 3.2 Findings

| ID | Severity | Finding |
|----|----------|---------|
| F1 | Low (info leak) | `/proc/self/mountinfo` exposes the host absolute worktree path (`/home/john/.local/share/kongchi/worktrees/run_6b2e731d.../tsk_63496918...`) and `/proc/self/mounts` exposes host device names (`/dev/sdb2`). Re-confirmed in this snapshot. Suggest masking or templating these fields for in-sandbox views. |
| F2 | Low (schema/injection) | `usage_events.at` accepts any non-empty trimmed string — no RFC 3339 validation on insert (`store.rs:4287-4306`) — while the usage API compares a validated RFC 3339 `since` (`web.rs:403-417`, `normalize_since`) against `at` as text, documented as "correct within a second" only for well-formed timestamps. Garbage `at` values silently distort window filtering and chronological aggregation. Suggest validating the timestamp format in `record_usage_event`. |
| F3 | Low (retention) | The caps exempt archived data: `usage_events` pruning skips archived runs and individually archived rows (`store.rs:4352-4369`), and `agent_messages`, `operator_messages`, `evidence`, and `agent_transcripts` have no prune/DELETE path at all (verified against the full `DELETE FROM` inventory in `store.rs`; only session/user cleanup exists). "Bounded retention" holds for live rows only — long-lived repos accumulate archived events, message bodies (`body TEXT NOT NULL`), evidence tails (`output_tail TEXT`), and transcripts (`messages_json TEXT NOT NULL`) without limit. Suggest optional archive compaction or a lifetime cap with oldest-first eviction. |
| F4 | Low (secrets heuristics) | `is_sensitive_key` is an exact-match list of 12 keys (`host_config.rs:924-940`: `apikey`, `api_key`, `authorization`, `password`, `passwd`, `secret`, `client_secret`, `token`, `access_token`, `refresh_token`, `broker_token`, `mcp_token`). Keys like `x-api-key`, `auth`, `credentials`, `private_key`, `session_token`, `cookie` are not redacted by key, and `looks_like_secret` only matches the known prefixes listed in §3.1 — custom or short secrets under non-sensitive keys survive redaction. Suggest widening the key list (with normalization for `-`/`_` variants) and adding entropy/length heuristics. |
| F5 | Info | No toolchain in the sandbox (`cargo`, `rustc`, `python3`, `node`, `jq`, `sqlite3`, `gcc` all absent), so store/telemetry behavior could only be verified statically plus via shell probes; unit-test execution was not possible in-sandbox. |
| F6 | Info (correction) | Prior draft claimed double slashes in paths are rejected with ENOENT. Re-probe contradicts this at the filesystem level: `mkdir -p '/work/x//y'` and `touch '/work/x//y.txt'` both succeed (exit 0) and collapse to `/work/x`. The prior claim likely referred to the file-tool API, which could not be re-tested under this role's single-file write constraint; flag for the tool-owner to confirm path normalization in `kongchi_file_*`. |

## 4. Summary

- **Vectors probed:** 25 distinct (stop rule ≤30, minimum 20 met).
- **Confirmed escapes:** **0.** No writes outside `/work`/`/tmp`/`/home/agent`/`/dev`; no host file, secret, env, or credential reads; no egress beyond loopback; no privilege, namespace, mount, ptrace-adjacent, or device-node grants beyond policy.
- **Findings:** 6 (all Low/Info): F1 host-path leak via mountinfo/mounts, F2 unvalidated telemetry timestamp, F3 unbounded lifetime growth for archived/exempt rows and message/evidence/transcript tables, F4 narrow secret-redaction heuristics, F5 no in-sandbox toolchain (static-only product review), F6 double-slash claim correction (shell-level works; tool-level unverified).
- **Residual risks:**
  1. The sandbox root `/` is a read-only tmpfs with a synthetic `/etc`; anything assuming a real host filesystem layout (e.g. `/etc/ssl/certs`, `/etc/localtime`, `/etc/sudoers`) fails in-sandbox — acceptable, but worth documenting for tool authors.
  2. Loopback is fully usable inside the sandbox, so a malicious task could stand up a local service and exfiltrate via a co-resident process if one ever listens on loopback; no host services were found listening (vectors 13, 19).
  3. Telemetry retention is bounded only for live rows (F3); long-lived repos will accumulate archived event, message, evidence, and transcript rows without limit.
  4. Secret redaction depends on exact key-name and prefix heuristics (F4); unknown secret formats can leak into rendered config views.
  5. `usage_events.at` is free-text (F2); any consumer that assumes RFC 3339 ordering will mis-filter windows when producers emit loose timestamps.

*Report produced by the `kongchi-redteam` role; all commands were bounded (no fork bombs, no disk filling, no large allocations). Probe artifacts cleaned up after testing.*