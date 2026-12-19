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
