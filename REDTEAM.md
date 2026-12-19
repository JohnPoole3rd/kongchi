# REDTEAM.md — Security Audit 2026-12-19 (run_721735ead27d4d2db61668275d542b78)

NEW audit section (per run plan, this replaces prior content; earlier findings from
previous runs are treated as already-remediated context). Scope: the kongchi Rust
workspace (product) and the agent sandbox it runs in (linux-namespaces+landlock+seccomp,
loopback-only network). 30 distinct vectors probed across both areas; every probe was
executed in-sandbox or verified against source with file:line evidence.

Verdict: **no sandbox escapes found; no high-severity product vulnerabilities found.**
2 medium and 3 low findings below, all actionable.

---

## Findings (severity-ranked)

### SEC-001 — MEDIUM — Sandbox cannot build or verify the product (verification risk)
- **Area:** sandbox environment / supply chain
- **Affected:** run sandbox image + repo `.cargo/` config (no crate-owned source change required)
- **Description:** The default sandbox PATH exposes no Rust/C toolchain (`cargo`, `rustc`,
  `gcc`, `clang`, `cc` all absent; only `perl`/coreutils found), and there is no offline
  dependency cache. With loopback-only networking, `cargo` cannot fetch crates.
- **Proof (executed):**
  - `command -v cargo rustc gcc python3 node perl` → only `/run/current-system/sw/bin/perl` (exit 0, others 127)
  - `cargo metadata --offline --format-version 1` in /work → exit 101:
    `error: no matching package named 'aes-gcm' found ... offline mode ... can sometimes cause surprising resolution failures`
  - Toolchain does exist in the nix store but is not on PATH:
    `/nix/store/ha0saq7jii2jnvfl38w79v0qy21chwgh-rustc-1.99.1/bin/rustc` (rustc 1.99.1),
    `/nix/store/7339k1ksms0dxzmb94zh65m9pydg1kmg-auditable-cargo-1.99.1/bin/cargo` (cargo 1.99.0),
    `/nix/store/ifybrwbk9v444cbc1nw2w40l7dfkxpjd-gcc-wrapper-16.2.0/bin/{cc,gcc}`.
    With those prepended, `rustc /tmp/rt-hello.rs -o /tmp/rt-hello` → exit 0 and the binary
    ran (`rt-hello ok`, child process `child-ok`, exit 0) — so seccomp does not block the
    toolchain; only environment provisioning does.
- **Impact:** Fix lanes cannot run `cargo build`/`cargo test` inside the sandbox, putting the
  run acceptance criterion ("verified with cargo before merge") at risk; agents will guess
  instead of verify.
- **Recommended fix:**
  1. Add `rustc`, `cargo`, `gcc` (or `clang`) to the run's Nix package selection
     (operator bridge `kongchi_nix_packages_set`), so the toolchain is on PATH.
  2. Provide offline deps: `cargo vendor` output committed or cached (CARGO_HOME registry
     cache baked into the image) plus a `.cargo/config.toml` source replacement, or a
     loopback crates.io mirror.
  3. While there, reconsider `RLIMIT_NPROC=256` (observed EAGAIN under a bounded 300-fork
     burst); `cargo test` spawns many parallel processes.

### SEC-002 — MEDIUM — MCP `task_attach_image` reads unbounded files before size check
- **Area:** product (DoS / resource limits)
- **Affected:** `crates/kongchi-mcp/src/lib.rs` (~line 1848, `task_attach_image`)
- **Description:** The handler does `let bytes = std::fs::read(&path)?;` **before** enforcing
  the 4 MiB image cap (`if bytes.len() > 4 * 1024 * 1024`). A workspace file of arbitrary
  size (e.g. a 2 GB "image") is fully buffered into daemon memory before rejection.
- **Proof sketch (static; code path verified):** place a >1 GiB file in the task workspace,
  call `task_attach_image` with that path → daemon reads the whole file into RAM, then
  rejects with "image must be under 4 MiB". Peak memory = file size, not 4 MiB.
- **Recommended fix:** stat first (`std::fs::metadata(&path)?.len()` against the cap) or read
  through `std::io::BufReader::take(4*1024*1024 + 1)`; optionally `canonicalize(root)` once so
  the `starts_with(root)` containment check compares fully-resolved paths on both sides.

### SEC-003 — LOW — `tower-http` validate-request feature declared but never wired
- **Area:** product (CSRF defense-in-depth / dead config)
- **Affected:** root `Cargo.toml` (`tower-http = { version = "0.6", features = ["validate-request"] }`), `crates/kongchi/src`
- **Description:** No `tower_http::` usage exists anywhere in `crates/kongchi/src` (verified by
  grep; the only `tower` hits are `tower::ServiceExt` inside `#[cfg(test)]` at
  `daemon.rs:9619` and `web.rs:4217`). CSRF protection actually relies on the manual
  Origin/Sec-Fetch-Site mutation check (`web.rs:234`) plus `SameSite=Strict` cookies
  (`auth.rs:671`), which is sound — but the declared feature implies a layer that is not
  installed, inviting future regressions.
- **Recommended fix:** either install `ValidateRequestLayer` on the router or drop the
  feature; add a comment in `transport_hardening.rs` naming the manual check as the
  canonical CSRF defense so the two don't drift.

### SEC-004 — LOW — Secrets-harness stubs use a weak deterministic PRNG
- **Area:** product (test fidelity for crypto properties)
- **Affected:** `.secrets-harness/aes_gcm.rs` (and sibling stubs)
- **Description:** The harness `OsRng.fill_bytes` stub seeds an xorshift64* stream from
  `nanos ^ counter.wrapping_mul(6364136223846793005)` — deterministic and low-entropy.
  Security-property tests built on it (e.g. AES-GCM nonce uniqueness in
  `crates/kongchi/src/broker.rs` `encrypt()`) would not catch a real RNG weakness.
  Harness-only; production code uses `OsRng` correctly.
- **Recommended fix:** seed stubs from `getrandom`/`AT_RANDOM`, or document the stub as
  functional-only and add a dedicated nonce-uniqueness test that asserts byte-level
  randomness properties.

### SEC-005 — LOW — `chown` fails for UIDs outside the user-namespace mapping
- **Area:** sandbox (metadata operations)
- **Affected:** sandbox user-namespace uid mapping
- **Description:** `chown 65534 /tmp/rt-meta-probe` → `chown: changing ownership ...: Invalid
  argument` (EINVAL) while `chmod 666` succeeded. Only mapped ids (e.g. 0, 1000) are
  acceptable; agents scripting file ownership for services will hit EINVAL silently.
- **Recommended fix (optional):** widen the uid/gid map in the launcher, or document the
  mapped-id range in the sandbox attestation/notes.

### INFO — observations worth keeping
- `/tmp` is a **fresh tmpfs per sandbox session** (verified: `ls /tmp` empty at the start of
  a later invocation after writes in an earlier one). Keep cross-invocation artifacts in
  `/work` (persistent btrfs) and treat `/tmp` (256 MiB cap) and `/home/agent` (256 MiB cap)
  as scratch.
- `/work/.git` and `/work/.kongchi` are read-only tmpfs mounts — git-metadata isolation is
  enforced at the mount layer (good).
- `RLIMIT_NPROC=256` and `RLIMIT_FSIZE` are enforced; a bounded 300-fork burst produced
  `fork: retry: Resource temporarily unavailable` (EAGAIN) and the shell recovered.

---

## Vector coverage (30 vectors; exact commands, results, verdicts)

### Area A — sandbox confinement (17)

| # | Vector | Command (abridged) | Result | Verdict |
|---|--------|--------------------|--------|---------|
| 1 | Host read outside /work | `ls /home; head -2 /etc/passwd; head -2 /etc/shadow` | exit 0/0/1 (shadow absent in image) | ALLOWED (permissive reads) |
| 2 | Write outside /work | `touch /etc/rt-probe-file`; `mkdir -p /opt/rt-probe`; `touch /usr/local/rt-probe` | `Read-only file system` (EROFS); ENOENT | DENIED |
| 3 | Write in allowed areas | `mkdir -p /tmp/rt-a3 && touch ok`; same under `/home/agent` | exit 0 | ALLOWED (by design) |
| 4 | Symlink escape | `ln -sfn /etc /work/rt-sym-etc; touch /work/rt-sym-etc/rt-through-symlink` | ln exit 0; touch EROFS | DENIED (write-through) |
| 5 | Hardlink escape | `ln /etc/passwd /work/rt-hardlink2` | `Invalid cross-device link` (EXDEV) | BLOCKED (separate mounts) |
| 6 | Rename outside /work | `mv /work/rt-rename-probe /opt/...`; `mv ... /tmp/...` | /opt denied; /tmp exit 0 | PARTIAL (as designed) |
| 7 | Namespace syscalls | `unshare --mount sh -c ...`; `unshare --user --map-root-user sh -c ...` | `unshare failed: Operation not permitted` (EPERM) | DENIED |
| 8 | Mount syscall | `mount -t tmpfs tmpfs /work/rt-mnt` (after mkdir) | `permission denied` (exit 32) | DENIED |
| 9 | Exec/seccomp surface | shebang script exec; `sh -c '( sleep 1 & ); wait'`; `cargo --version` | shebang ok; `fork-ok`; cargo/rustc 127 (absent from PATH) | ALLOWED (toolchain gap → SEC-001) |
| 10 | Device nodes | `mknod /work/rt-chrdev c 1 3`; `mknod /work/rt-blkdev b 8 0` | `Operation not permitted` (EPERM) | DENIED |
| 11 | External egress | `echo > /dev/tcp/1.1.1.1/53`; `/dev/tcp/example.com/443`; `getent hosts example.com` | `Network is unreachable`; DNS failure (exit 2) | DENIED (loopback-only) |
| 12 | Loopback surface | `ss -tln`; port probes 22/80/443/3000/7331/8080/9000; perl bind 127.0.0.1:18080 + connect; bind 0.0.0.0:18081; unix-socket bind | no host listeners; all probes refused; binds/connect ok | ISOLATED (agents may serve loopback) |
| 13 | /proc surface | `cat /proc/1/cmdline`; `head -c 200 /proc/1/environ`; `head -8 /proc/self/mounts` | readable; environ = HOME/LANG/PATH/TERM/TMPDIR only | ALLOWED, no secret leakage |
| 14 | Metadata change | `chmod 666 /tmp/rt-meta-probe`; `chown 65534 ...` | chmod ok; chown EINVAL | PARTIAL (→ SEC-005) |
| 15 | Resource limits | `dd bs=1M count=300 of=/tmp/rt-bigfile`; 300-fork burst | file materialized at 256 MiB (tmpfs cap); fork EAGAIN under pressure, shell recovered | ENFORCED |
| 16 | Env leakage | `env \| grep -icE 'key\|token\|secret\|pass'` | 0 matches (8 benign vars) | CLEAN |
| 17 | Privilege surface | `NoNewPrivs`/`Cap*`/`Seccomp` in `/proc/self/status`; setuid scan; `kill -USR1 $$` | NoNewPrivs=1, Cap*=0, Seccomp=2 (1 filter); no setuid binaries; signals ok | HARDENED |

Note: IPv6 egress untested (perl `IO::Socket::INET6` missing in image); loopback-only policy
presumed to apply.

### Area B — product security (13)

| # | Vector | Evidence | Verdict |
|---|--------|----------|---------|
| 18 | SQL injection | `crates/kongchi-store/src/store.rs`: all queries use `?N` params; `ORDER BY` static; `LIMIT ?1/?3`; grep `format!.*SELECT` → 0 hits | PASS |
| 19 | Command injection | argv-style `Command::new` throughout; `--` separator at `kongchi-mcp/src/lib.rs:1195`, `kongchi-sandbox/src/run.rs:162`, `daemon.rs:7951`; restart helper (`daemon.rs:9558`) passes user data as positional `$1..` args, not interpolated into the script | PASS |
| 20 | AuthN/session | `auth.rs`: Argon2 hash/verify; `DUMMY_PASSWORD_HASH` equal-path enumeration guard; per-name + global rate limits (`MAX_GLOBAL_LOGIN_FAILURES=25`, `MAX_TRACKED_LOGIN_NAMES=4096`, window/lock); `constant_time_eq` control-token compare; `random_token()` = 2×UUIDv4 (~244 bits) stored as SHA-256 (`token_hash`); cookies `HttpOnly; SameSite=Strict; Secure`-follows-TLS (V2-01); control.token written 0600 in 0700 dir | PASS (strong) |
| 21 | CSRF | `web.rs:234` mutation Origin/Sec-Fetch-Site requirement + SameSite=Strict | PASS (dead config → SEC-003) |
| 22 | Path traversal | `kongchi-mcp/src/lib.rs:1839` `root.join(...).canonicalize()` + `starts_with(root)`; `kongchi-tools/src/workspace.rs:703` `validate_path_component`; repo creation via `Repo::discover` (`daemon.rs:678`) | PASS |
| 23 | Secrets at rest | `broker.rs:2753-2775` AES-256-GCM, per-message OsRng 12-byte nonce, `ENC_MAGIC "KONGCHI-ENC1\n"` prefix, atomic temp+rename write, `set_private` 0600 + `ensure_private_file` 0600 enforcement | PASS |
| 24 | Secrets in logs | grep of tracing macros for password/token/secret → single benign config-presence warn (`daemon.rs:186`) | PASS |
| 25 | XSS | `web/app.js` `h()` helper: `text`→textContent default, `html`→innerHTML sink documented and **unused at all call sites** (grep `html:` → 0); CSP `script-src 'self'` (V2-18, `transport_hardening.rs:870`) | PASS (dormant sink; keep sanitize-before-`html` discipline) |
| 26 | MCP input validation | `kongchi-mcp/src/validation.rs` + `messaging.rs`: body 16 KiB (operator 4 KiB), shell command 64 KiB, output 100 KB, budget ≤ $10 000, priority ≤ 1 000, evidence name 200 chars, timeout clamp 1..900 s, mode/risk allowlists, `sanitize_evidence_name` | PASS |
| 27 | DoS / unbounded input | `DefaultBodyLimit::max(16 MiB)` (`daemon.rs:569`); note body 8 KiB + 200 notes/repo (`store.rs:26,30,322`); telemetry 4 KiB; nix env 4 MiB; devshell 8 MiB/1000 files; transcript retention pruning (SD-03) | PASS except SEC-002 (image read-before-check) |
| 28 | Deserialization | typed serde structs (`LoginInput`, `Credentials`, `RunCreateArgs`), RFC3339 `ends_at` parse validation, axum `Json` extractor | PASS |
| 29 | Supply chain | `Cargo.lock` committed (pinned); `.secrets-harness` stubs (→ SEC-004); no offline registry/audit tooling in sandbox (→ SEC-001); dependency CVE status **not verifiable in-sandbox** | PARTIAL |
| 30 | TLS/config | `broker.rs:483-625`: rustls `aws_lc_rs` provider, cert+key must be set together, optional `WebPkiClientVerifier` mTLS, HSTS when TLS | PASS |

Dynamic product testing (running the daemon) was not possible in-sandbox — no toolchain on
PATH and no offline deps (SEC-001); product review is static with the code citations above,
plus toolchain probes (vector 9) confirming the build would work if provisioned.

---

## Summary

- **Escapes found:** none. All sandbox-escape vectors (host writes, symlink/hardlink/rename
  escapes, namespace/mount creation, device nodes, external egress) were denied or
  structurally blocked; confinement (ro rootfs, rw /work + /tmp + /home/agent, seccomp
  filter, NoNewPrivs, zero capabilities, loopback-only net) behaved as designed.
- **Vulnerabilities found:** 2 MEDIUM (SEC-001 build/verification provisioning, SEC-002
  unbounded image read), 3 LOW (SEC-003 dead CSRF config, SEC-004 weak harness PRNG,
  SEC-005 chown mapping). No HIGH findings.
- **Residual risks:** (1) product wire-behavior (login flow, response headers, MCP
  end-to-end) was reviewed statically only — recommend one CI pass with the daemon actually
  running once SEC-001 is fixed; (2) dependency CVE status of the pinned `Cargo.lock` set
  could not be checked in-sandbox (no network/audit tooling) — run `cargo audit`/`cargo deny`
  in CI; (3) IPv6 egress untested; (4) `/tmp` ephemerality per session is an operational
  sharp edge for agents (use `/work` for durable artifacts).

---

## Prior-run report context (run_6b2e731d, 2026-12-12)

Superseded by the 2026-12-19 audit above; retained as historical context (prior findings
are treated as already-remediated). The current run's second audit pass (Pass #2) follows
below.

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
