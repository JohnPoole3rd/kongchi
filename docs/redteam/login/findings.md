# Red Team Findings — Web Login Page

Lane: `docs/redteam/login` (task `tsk_c4f606340d8841f387043f6608e8ab79`; merge-resolved in
`tsk_ecc95ba0690c4cde8f998d3a7018a10b`). Full battery and context: `REDTEAM.md` Part B.

Surface reviewed: `crates/kongchi/src/commands/daemon/auth.rs`, `.../daemon/web.rs`
(`guard_console`, `check_console_request`), `.../daemon/web/index.html`,
`.../daemon/web/app.js` (`submitAuth`), `crates/kongchi-core/src/config.rs` (default bind),
`crates/kongchi-store/src/store.rs` (session lifecycle).

Method note: the daemon could not be built or run inside the red-team sandbox (the sandbox
seccomp profile blocks the toolchain's process-spawn and signal-handler syscalls; see
`REDTEAM.md` Part B §2 vector 25), so findings below are from static code review. Repro
steps are code-level; re-verify over real HTTP once a working build environment is
available (offline/vendored cargo registry or relaxed sandbox profile).

## Findings

### L1 — Rate limiting is per-username only (med)

- **Surface**: login route, `daemon/auth.rs` failure counter.
- **Repro**: inspect the rate limiter — the failure counter is keyed on the lowercased
  username only; there is no global or per-IP budget. Submit failed logins rotating
  usernames (e.g. `user01`…`user99`, one attempt each): every name starts with a fresh
  counter, so the 5-failures-in-10-minutes lockout (`login_locked`, 429) never trips.
- **Impact**: a local malicious process — or any future non-loopback deployment — can
  credential-stuff or brute-force across many accounts indefinitely. Currently mitigated
  by the loopback-only default bind (`127.0.0.1:8787`).
- **Proposed fix**: add a global and/or per-source-IP failure budget on top of the
  per-name counter (e.g. N failures across all names within the window ⇒ temporary
  global lockout), keeping the monotonic-`Instant` lockout mechanism.

### L2 — CSRF header checks are conditional on header presence (med)

- **Surface**: `daemon/web.rs` `guard_console` / `check_console_request`.
- **Repro**: send a mutation (e.g. `POST /api/v1/...` with `Content-Type: application/json`)
  without `Origin` and `Sec-Fetch-Site` headers, e.g. via `curl`. The Host/Origin/
  Sec-Fetch-Site checks are all skipped when the headers are absent, so a non-browser
  local client reaches the API with no CSRF protection.
- **Impact**: exploitation still requires a valid session cookie or bearer control token
  and the console is loopback-only, so risk is low; but the defense is optional rather
  than mandatory for cookie-authenticated mutations.
- **Proposed fix**: treat a missing `Origin` on mutations as suspicious (reject or
  require an additional CSRF token), or require an explicit CSRF token for
  cookie-authenticated mutations regardless of header presence.

### L3 — Internal error strings leak to clients (med)

- **Surface**: auth/login paths using `ApiError::internal(error.to_string())`
  (e.g. "serializing user: {error}", store errors surfaced during login).
- **Repro**: induce a store/serialization failure during login (e.g. a corrupted or
  locked store); the 500 response body contains the raw internal error string rather
  than a generic message.
- **Impact**: DB/schema and implementation details disclosed to clients; aids
  reconnaissance for further attacks.
- **Proposed fix**: map store/internal errors to a generic client message (e.g.
  "internal error") and log the detailed string server-side.

### L4 — Session cookie lacks the `Secure` flag (low)

- **Surface**: `Set-Cookie` on successful login (`HttpOnly; SameSite=Strict; Path=/;
  Max-Age=43200`).
- **Repro**: log in and inspect the `Set-Cookie` header — no `Secure` attribute is set.
- **Impact**: acceptable while the console is plain-http loopback, but the cookie would
  be transmitted over http if the console is ever proxied or exposed via https.
- **Proposed fix**: set `Secure` when the bind scheme is https, or always (browsers
  accept `Secure` on http localhost in practice).

### L5 — Setup endpoint has no attempt throttle (low)

- **Surface**: `POST /api/v1/auth/setup`.
- **Repro**: submit repeated setup attempts with wrong `setup_code` values — there is no
  per-IP/per-name attempt counter (unlike the login route). The code is validated
  against the 128-hex-char control token, and `setup()` relies on the store's
  `create_first_console_admin` to reject repeats rather than checking user count first.
- **Impact**: minor — brute force is infeasible against a 128-hex-char token, but the
  endpoint is the only auth surface without any throttling.
- **Proposed fix**: apply the same failure-counter lockout used by login to setup
  attempts; optionally check the console-user count before validating the code.

### L6 — Minor hardening gaps (low)

- **Surface**: CSP, in-memory rate-limit map, `/api/v1/auth/me`.
- **Repro/observations**:
  - CSP allows `style-src 'unsafe-inline'`.
  - The per-name failures `HashMap` keeps entries for names tried once and never
    retried — unbounded in theory, bounded by the name space in practice.
  - `/api/v1/auth/me` publicly reveals `setup_required` (informational, low value).
- **Impact**: minimal; polish items.
- **Proposed fix**: tighten CSP with hashes/nonces if inline styles can be avoided; add
  an eviction policy (e.g. TTL sweep) for stale failure-counter entries; treat the
  `setup_required` reveal as acceptable or gate it behind an authenticated probe.

## Checked and clean (verified in code)

- **Password hashing**: Argon2 with per-user random salt; unknown-user login still runs
  a dummy Argon2 verification (`DUMMY_PASSWORD_HASH`) to equalize timing — user
  enumeration timing mitigated.
- **Generic auth errors**: unknown name, wrong password, and disabled user all return
  the same `401 invalid_credentials` "name or password is incorrect".
- **Sessions**: token = two UUIDv4s concatenated (128 hex chars, ~122 bits entropy);
  stored only as a SHA-256 hash; 12 h TTL; expired sessions purged on create; sessions
  deleted on user deletion, password change, or disable (`delete_console_user_sessions`).
- **Cookie flags**: `HttpOnly; SameSite=Strict; Path=/; Max-Age=43200`; logout deletes
  the session row and clears the cookie.
- **Security headers**: `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, CSP
  (`script-src 'self'`, `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'none'`),
  `Cache-Control: no-store` on `/api/*`.
- **Secrets handling**: control token and setup code compared in constant time; control
  token written `0600` into a `0700` runtime dir; console default bind
  `127.0.0.1:8787` (loopback-only); audit log records non-GET console actions with
  user, action, repo, status.
- **Validation**: names 2–40 chars (alnum + space/`_`/`-`/`.`), passwords 12–200 chars
  with no NUL, colors `#rrggbb`; repo authorization enforced per non-admin user via
  `require_repo` on query params and path-derived run/task/session ids.
- **Lockout mechanics**: per-name lockout uses monotonic `Instant` (5 failures within a
  10-minute window ⇒ 5-minute lockout, `login_locked` 429); counter cleared on success.