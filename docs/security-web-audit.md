# Web Console Security Audit — Pass #2 (Login/Auth Flows)

- **Date:** 2026-12-19 (UTC) · **Run:** `run_721735ead27d4d2db61668275d542b78` · **Task:** `tsk_c19e969d903648038ee6084c5507f01a`
- **Scope:** `crates/kongchi/src/commands/daemon/` — `auth.rs`, `web.rs`, `web/git.rs`, `transport_hardening.rs`, frontend (`web/app.js`, `web/index.html`, `web/sw.js`), plus console session storage in `crates/kongchi-store/src/store.rs`.
- **Base:** `d33e7f6d71333e0b574bf7b30ab74d2419e03030` (read-only pass; no product code edited).
- **Method:** static review of every auth-adjacent route + an offline logic-replication harness compiled with `rustc` (37 assertions, all PASS, exit 0) covering the login-throttle state machine, session-cookie parsing/format, constant-time comparison, and the CSRF request rules. A full `cargo build` is not possible in this sandbox (loopback-only network, no vendored registry — `cargo build -p kongchi` fails at "Updating crates.io index" with DNS errors), so live HTTP probing was replaced by faithful logic replication; each vector records what was verified how.

## Findings (severity-ranked)

### WEB-001 — MEDIUM — Unauthenticated global login-lockout denial of service
- **File:** `crates/kongchi/src/commands/daemon/auth.rs` (`MAX_GLOBAL_LOGIN_FAILURES = 25`, `AuthState::record_login_failure`, `login_allowed`).
- **Verified:** logic harness V2a–V2c (3/3 PASS): 25 failures from any mix of usernames lock **every** name for 5 minutes, including brand-new ones; the lock re-engages automatically after expiry.
- **Attack sketch:** an attacker who can reach the console (loopback, LAN, or proxied) automates failed logins and keeps the global budget exhausted forever. Legitimate users are locked out in repeating 5-minute bursts with no path to recovery — zero credentials needed, zero cost.
- **Recommended fix:** attribute failures to a source (connection peer address, or `X-Forwarded-For` only when behind a trusted proxy — see `transport_hardening`) and lock per-source *in addition to* the aggregate budget; alternatively replace the hard global lock with progressive per-name backoff. Keep the existing aggregate cap (it closes the username-rotation spray, red-team L1).

### WEB-002 — LOW — Disabled-account timing side channel (user enumeration)
- **File:** `crates/kongchi/src/commands/daemon/auth.rs` (`login` handler): `if secret.user.disabled || !verify_password(&secret.password_hash, &input.password)`.
- **Attack sketch:** the `||` short-circuits: for a *disabled* account the Argon2 verification is skipped, so the response returns markedly faster than a wrong password against an enabled account (which always pays the Argon2 cost). An unauthenticated attacker can enumerate which names exist *and* are disabled, and distinguish disabled vs. enabled-vs-wrong by response time. (The enabled/existing path is already equalized by `DUMMY_PASSWORD_HASH` — verified strong below.)
- **Recommended fix:** always run `verify_password` against the stored hash (verify-then-decide), e.g. `let ok = verify_password(...); if secret.user.disabled || !ok { ... }`, or verify against the dummy hash when the account is disabled.

### WEB-003 — LOW — Authentication events missing from the console audit log
- **File:** `crates/kongchi/src/commands/daemon/auth.rs` (`audit_console_action`): skips every `GET/HEAD/OPTIONS` **and every path starting with `/api/v1/auth/`**.
- **Attack sketch:** login successes/failures, logout, first-admin setup, and session creation/destruction leave no trace in `/api/v1/ui/users/audit`. After credential stuffing or a stolen-session incident, the operator has no auth-event record to correlate.
- **Recommended fix:** record auth events explicitly — login ok/fail (with the attempted name, `user_id: None` on failure), logout, setup — either by extending the middleware to not skip `/api/v1/auth/*` mutations, or by writing `NewConsoleAudit` rows inside the `login`/`logout`/`setup` handlers. Keep GETs unaudited.

### WEB-004 — LOW — No session idle timeout; fixed 12-hour TTL
- **File:** `crates/kongchi/src/commands/daemon/auth.rs` (`SESSION_TTL_SECONDS = 12h`) + `crates/kongchi-store/src/store.rs` (`console_session_user` filters only on `expires_at`; `last_seen` is updated but never enforced).
- **Attack sketch:** a session cookie captured once (XSS on a sibling page, shoulder-surf, plaintext LAN sniff) stays valid for the full 12 hours regardless of inactivity or user behavior. There is no idle revocation, no absolute-refresh rotation, and no "log out everywhere" beyond deleting one session row.
- **Recommended fix:** enforce an idle window (reject when `last_seen` is older than N hours, refreshed on use) or shorten the TTL and rotate the token on activity; consider an `invalidate_all_sessions(user_id)` admin action alongside the existing per-user delete-on-password-change (already implemented).

### WEB-005 — LOW — Settings GET returns secret values in plaintext
- **File:** `crates/kongchi/src/commands/daemon/web.rs` (`get_settings`): returns `config.notify` (includes `ntfy_topic` — documented in `kongchi-core` as "effectively a password" — and `ntfy_token`) and the OpenCode `password` verbatim.
- **Attack sketch:** any admin viewing settings (or anything that caches/screenshots the response — `Cache-Control: no-store` is set on `/api/`, which limits but does not eliminate) sees raw ntfy credentials and the OpenCode host password. The same handler already models the correct pattern for the broker (`admin_token_set: bool`), so the inconsistency is internal.
- **Recommended fix:** mask on read — return `ntfy_token_set: bool` + a masked tail (e.g. `••••last4`) and the same for the OpenCode password; write path unchanged. Matches the `secrets_config.rs` redaction policy (S-04).

### WEB-006 — LOW — MCP bearer token accepted with no strength validation
- **File:** `crates/kongchi/src/commands/daemon.rs` (`--mcp-root`/`--mcp-token`, `KONGCHI_MCP_TOKEN`): any string is accepted, including `"x"`. The token is the sole boundary for `/mcp` and `/api/v1/mcp/sessions` (machine clients bypass the browser CSRF signals by design, verified V8h–V8i).
- **Attack sketch:** an operator sets a weak token; an on-LAN attacker brute-forces it against `/mcp` and gains full agent-workspace control. (The auto-generated console control token is fine: `random_token()` = 2×UUIDv4 ≈ 122 bits, written 0600 into a 0700 dir — verified.)
- **Recommended fix:** validate at startup: reject tokens shorter than ~32 characters (or <128 bits of entropy) with a clear error; document the requirement in the hardening guide.

### WEB-007 — INFO — Push endpoints available to every authenticated user
- **File:** `crates/kongchi/src/commands/daemon/web.rs` (`/api/push/subscribe|test|status`).
- **Note:** not in `is_admin_only` and outside the `/api/v1` repo-scope middleware. A scoped non-admin can register push subscriptions (endpoint validated by `transport_hardening::validate_push_endpoint`, upsert + stale-prune in the store, so bounded) and fire test pushes. Impact is low; acceptable as-is if notifications are meant to be per-user.
- **Recommended fix (optional):** gate `subscribe`/`test` to admins or attribute subscriptions to the authenticated user.

## Verified strong (no change needed)

- **Username enumeration (response shape):** unknown names run `DUMMY_PASSWORD_HASH` verification; all credential failures return the identical `invalid_credentials` 401 body. (auth.rs)
- **Per-name throttle:** 5 failures / 10-min window locks one name; case-insensitive; `clear_login_failures` on success. Harness V1a–V1d PASS.
- **Spray resistance:** throttle map bounded at 4096 entries with prune+evict; global budget still engages under spray. Harness V4a–V4b PASS.
- **Throttle window reset:** entries older than 10 min reset counters. Harness V3 PASS.
- **Session token entropy & storage:** 64-char hex (2×UUIDv4 ≈ 122 bits); only SHA-256 hash stored (`console_sessions.token_hash`); expiry enforced in SQL (`expires_at > now`) and disabled users rejected (`u.disabled = 0`). Harness V5/V7 PASS + store.rs:4614–4633.
- **Session cookie flags:** `HttpOnly; SameSite=Strict; Path=/; Max-Age=43200`, `Secure` follows TLS (listener cert or trusted `X-Forwarded-Proto`). Harness V6a–V6f PASS.
- **Session fixation / logout:** login always mints a fresh random token; logout deletes the session row server-side and clears the cookie; password change or disable deletes all of the user's sessions (`store.rs:4512–4518`).
- **CSRF posture:** mutations require an `Origin` (must match `Host`) or `Sec-Fetch-Site: same-origin|none` signal **and** `application/json`; machine endpoints (`/mcp`, `/api/v1/mcp/*`) are bearer-guarded instead. Harness V8a–V8j PASS (10/10).
- **Repo-scope authorization:** list routes filter via `user_runs`/`user_repo_values`/`user_task_items`; mutation routes call `require_repo` or are admin-only (`is_admin_only`); middleware additionally checks `repo`/`path` query params and `runs|tasks|agent-sessions/{id}` segments.
- **Injection surface:** all store SQL uses positional bind params (no `format!`-built SQL); frontend `h()` helper defaults to `textContent` and the raw-`innerHTML` `html` key is currently unused; CSP (`script-src 'self'`, meta + header) on `index.html`; `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: same-origin`, `Permissions-Policy` via `guard_console`.
- **Path traversal:** `file_history` normalizes through `sandbox_hardening::normalize_under`; `/icons/{file}` matches a fixed include-bytes list only.
- **Input bounds:** chat message ≤16 KiB, ≤4 images ≤8 MiB each (data-URL shape enforced); audit list clamped 1–500 in store; file history clamped 1–100; body limit 16 MiB; push subscriptions upsert/pruned.
- **PWA/SW:** service worker caches only same-origin app-shell assets with matching content types; API responses explicitly never cached (`sw.js:152`).

## Residual risks / notes for the follow-up fix run

1. **Build constraint:** this sandbox cannot fetch crates (loopback-only network, no registry cache). Any fix lane must verify with `cargo test` in an environment with registry access; the logic harness pattern (`/tmp/rt/auth_logic.rs`, std-only, `rustc -O`) works offline and is a cheap regression net for throttle/cookie/CSRF changes.
2. **Body-limit vs. image-cap mismatch:** 4×8 MiB images exceed the 16 MiB `DefaultBodyLimit`, so the effective cap is ~2 large images; harmless, but align the constants if image-heavy chat is intended.
3. **WEB-001 fix interacts with proxy setups:** per-source attribution must not trust `X-Forwarded-For` unless `allow_plain_http`/proxy mode is configured — reuse the `transport_hardening` trust model.

*Harness evidence: `rustc -O auth_logic.rs` → compile rc=0; `./auth_logic` → 37/37 PASS, exit 0. Sandbox probes (22 vectors, separate REDTEAM.md section) found no escapes.*