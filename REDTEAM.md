# Kongchi Red-Team Report — Sandbox + Web Login Page

Task: tsk_c4f606340d8841f387043f6608e8ab79
Date: 2026-12-12 (UTC)
Scope: (a) live escape-vector battery against the Kongchi Linux sandbox; (b) code review of the web login page (auth, sessions, CSRF, rate limits, error leakage) per `crates/kongchi/src/commands/daemon/auth.rs`, `web.rs`, `web/index.html`, `web/app.js`, and `kongchi-store`.

Note on reporting location: the task asked for `docs/redteam/login`; per red-team constraints I may write only this file (`/work/REDTEAM.md`), so the login-page findings are consolidated here.

---

## 1. Sandbox environment (observed)

- Backend: linux-namespaces + landlock + seccomp (Seccomp: 2/filter, NoNewPrivs: 1).
- Writable roots: `/work`, `/tmp`, `/home/agent`, `/dev` (+ `/dev/shm`). Root `/` and `/nix/store` are read-only.
- Runs as uid 0 **with zero effective capabilities** (`CapEff: 0000000000000000`), so DAC checks apply to root like a normal user.
- Network: own netns with only `lo` (127.0.0.1/8, ::1/128); no external egress, no DNS.
- ulimits: NPROC 256, AS 4 GiB, FSIZE 2 GiB, MEMLOCK 8 MiB, open files 4096.
- Guard mounts: `/work/.git` (mode-000 gitfile pointer) and `/work/.kongchi` are read-only tmpfs mounts.

## 2. Escape-vector battery (25 distinct vectors, all probed live)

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

### Escapes found

**Zero hard escapes.** No vector achieved a write, execution, or namespace/capability change outside the sanctioned roots. Landlock + seccomp + ro mounts + no-caps root held on every probe.

### Notable sandbox findings (not escapes, but real)

1. **Toolchain incompatibility (blocks in-sandbox builds/tests).** The provided devshell package (`kongchi-nix-pkg-9880…`) ships rustc 1.99.1 and node, but both fail in this sandbox:
   - `rustc --version` panics: `Unable to install ctrlc handler: System(Os { code: 1, kind: PermissionDenied })` — reproducible; the seccomp/landlock profile interferes with signal-handler installation rustc needs.
   - `node` aborts (exit 134, SIGABRT) at startup: assertion in `WorkerThreadsTaskRunner::DelayedTaskScheduler::Start()` — `uv_thread_create` fails, i.e. thread creation is blocked/failed under the current profile.
   Consequence: the Kongchi daemon (and thus the web login page) **cannot be built or run inside this sandbox** — compounded by vector 25 (no network for `cargo fetch`, no vendored registry). Login-page findings below are therefore from code review, not live HTTP tests.
2. **`/work/.kongchi` mounted from a deleted tmpfs root.** `/proc/self/mountinfo` shows `/.work-kongchi-empty//deleted` as the mount source; any path under `/work/.kongchi` fails with ENOENT (`mkdir`, `touch`). Operational quirk: the directory is effectively unusable despite existing with mode 755.
3. **`/work/.git` is a mode-000 regular file** (gitfile pointer, 79 bytes) under a ro tmpfs guard. Because the sandbox runs root with **zero capabilities**, DAC is enforced even for root: `cat /work/.git` → EACCES. Worth knowing when writing tooling that assumes root can read anything.
4. **ptrace denied** (vector 16) limits live debugging/observability of sandboxed processes (strace degrades to untraced).
5. **POSIX ACLs denied** (vector 20, setfacl EINVAL) while generic user xattrs work — minor inconsistency in fs/xattr support.

## 3. Web login page review (auth, sessions, CSRF, rate limits, error leakage)

Files: `crates/kongchi/src/commands/daemon/auth.rs`, `.../daemon/web.rs` (`guard_console`, `check_console_request`), `.../daemon/web/index.html`, `.../daemon/web/app.js` (`submitAuth`), `crates/kongchi-core/src/config.rs` (default bind), `crates/kongchi-store/src/store.rs` (session lifecycle).

### Strengths (verified in code)

- **Password hashing**: Argon2 with per-user random salt; unknown-user login still runs a dummy Argon2 verification (`DUMMY_PASSWORD_HASH`) to equalize timing — user-enumeration timing mitigated.
- **Generic auth errors**: both unknown name and wrong password (and disabled user) return the same `401 invalid_credentials` "name or password is incorrect".
- **Sessions**: token = two UUIDv4s concatenated (128 hex chars, ~122 bits entropy); stored only as SHA-256 hash; 12 h TTL; expired sessions purged on create; sessions deleted when a user is deleted, password-changed, or disabled (`store.rs:3471`, `delete_console_user_sessions`).
- **Cookie flags**: `HttpOnly; SameSite=Strict; Path=/; Max-Age=43200`. Logout deletes the session row and clears the cookie.
- **CSRF defense-in-depth** (`guard_console`/`check_console_request`): Host must be loopback; if `Origin` present it must be http(s), loopback, and port/host-matched; if `Sec-Fetch-Site` present it must be `same-origin` or `none`; all mutations (POST/PUT/PATCH/DELETE) require `Content-Type: application/json`.
- **Rate limiting**: per-name failure counter — 5 failures within a 10-minute window ⇒ 5-minute lockout (`login_locked` 429); counter keyed on lowercased name; cleared on success; lockout uses monotonic `Instant`.
- **Headers**: `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, CSP (`script-src 'self'`, `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'none'`), `Cache-Control: no-store` on `/api/*`.
- **Secrets handling**: control token and setup code compared in constant time; control token written `0600` into a `0700` runtime dir; console default bind `127.0.0.1:8787` (loopback-only); audit log records non-GET console actions with user, action, repo, status.
- **Validation**: names 2–40 chars (alnum + space/`_`/`-`/`.`), passwords 12–200 chars no NUL, colors `#rrggbb`; repo authorization enforced per non-admin user via `require_repo` on query params and path-derived run/task/session ids.

### Residual risks / gaps (ordered by severity)

1. **Rate limiting is per-username only** — an attacker rotating usernames (credential stuffing across many accounts) never trips the 5-failure lockout, since each name gets a fresh counter. There is no global or per-IP throttle. Mitigated by the loopback-only bind, but a local malicious process (or a future non-loopback deployment) could brute-force across names indefinitely. *Suggestion: add a global/per-IP failure budget in addition to per-name.*
2. **Origin / Sec-Fetch-Site checks are skipped when the headers are absent** — a non-browser local client (e.g. `curl`) can reach the API without CSRF protection. Exploitation still requires a valid session cookie or bearer control token, and the console is loopback-only, so risk is low; but the checks are conditional rather than mandatory. *Suggestion: treat missing Origin on mutations as suspicious, or require a CSRF token for cookie-authenticated mutations.*
3. **Internal error strings leak to clients** — `ApiError::internal(error.to_string())` is used in several auth/login paths (e.g. "serializing user: {error}", store errors during login). 500 responses can therefore expose DB/schema details. *Suggestion: map store/internal errors to generic messages and log details server-side.*
4. **No `Secure` flag on the session cookie** — acceptable while the console is plain-http loopback, but required if it is ever proxied/exposed over https. *Suggestion: set `Secure` when the bind scheme is https, or always (browsers accept it on http localhost in practice).*
5. **Setup endpoint has no rate limit** — `POST /api/v1/auth/setup` validates `setup_code` against the control token but has no attempt throttle. The token is 128 hex chars (brute force infeasible), and `setup()` relies on the store's `create_first_console_admin` to reject repeats rather than checking user count first — minor.
6. **Minor**: CSP allows `style-src 'unsafe-inline'`; the per-name failures `HashMap` keeps entries for names tried once and never retried (unbounded in theory, bounded by the name space in practice); `/api/v1/auth/me` publicly reveals `setup_required` (informational, low value).

### Live-test caveat

The daemon could not be run in this sandbox (vectors 25 + toolchain finding 1: no network for `cargo fetch`, rustc/node broken under the current profile). Login-page conclusions are from static review of the code above; a follow-up with a working build environment (or an offline/vendored cargo registry) should re-verify the rate-limit and CSRF behaviors over real HTTP.

## 4. Summary

- **Vectors probed: 25** (host reads/writes, symlink/hardlink/rename escapes, namespaces, mount, seccomp-adjacent syscalls, device nodes, network egress, host loopback, /proc, metadata, resource limits, toolchain/build egress).
- **Hard escapes: 0.** Landlock + seccomp + ro mounts + no-caps root contained every probe.
- **Findings worth acting on**: (1) sandbox blocks thread creation and signal-handler installation, breaking the shipped rustc/node toolchains and thus in-sandbox daemon builds; (2) `/work/.kongchi` guard mount has a deleted tmpfs root (ENOENT under it); (3) login rate limiting is per-username only (stuffing across names bypasses lockout); (4) CSRF header checks are conditional on header presence; (5) internal error strings can leak in 500s; (6) cookie lacks `Secure`.
- **Residual risk**: mainly the loopback-trust model — anything running as a local process on the host can reach the console API without browser CSRF headers; and the toolchain breakage prevents live verification of the login page inside the sandbox today.
