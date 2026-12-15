# Lane A — Auth & Session Security Findings

Run `run_2b31f0999c554c87aaff55cd27ae5d5a` · task `tsk_f36a75c4a4df47d486b49d8319d9fac6` · 2026-12-15.
Audit surface (advisory scope from the run plan): `crates/kongchi/src/commands/daemon/web.rs`
(routes, `guard_console`/`check_console_request`, push endpoints), `daemon/auth.rs`
(`require_console_auth`, login/setup/logout flows, session cookies, CSRF, rate limiting,
error leakage, repo authorization), plus the middleware wiring in `daemon.rs` and the
session/user/push-subscription store functions in `crates/kongchi-store/src/store.rs`.
Base: `main` @ `646fa5b` (includes the merged PWA/push backend).

**Verification constraint.** The sandbox seccomp profile blocks process spawn, so
`cargo check`/`rustc`/`node` cannot run here (`node --check web/sw.js` exits 134 with a
`uv_thread_create` assertion — recorded, not claimed as a pass). Findings are from
structural review: full reads of `auth.rs`, the router/middleware/push sections of
`web.rs`, the `app()` wiring in `daemon.rs`, and the store functions cited below;
`jq` (available) was used for JSON-shape cross-checks. Repro steps are code-level and
HTTP-verifiable once a build environment is available.

## 1. Prior red-team cross-reference (run_6b2e731d, `docs/redteam/login/findings.md`)

| Prior finding | Status in current base | Evidence |
|---|---|---|
| L1 — rate limiting per-username only | **Fixed** | Global failure budget added: `MAX_GLOBAL_LOGIN_FAILURES = 25` with `global_failures` lock across all names (`auth.rs:40`, `AuthState::login_allowed`/`record_login_failure`); per-name counters retained; bounded tracking map (`MAX_TRACKED_LOGIN_NAMES = 4096`, prune + evict) addresses L6's unbounded-map half. Unit test `login_failure_map_stays_bounded_under_username_spray` present. |
| L2 — CSRF checks conditional on header presence | **Fixed** | `check_console_request` (`web.rs:158`) now tracks `saw_csrf_signal`: mutations (POST/PUT/PATCH/DELETE) require `Origin` (matching Host) **or** `Sec-Fetch-Site`, plus `application/json` content type. Machine endpoints (`/mcp`, `/api/v1/mcp/*`) are exempt because they carry their own bearer token (`daemon.rs` `require_bearer`, constant-time). Tests `console_mutations_require_a_positive_csrf_signal`, `mcp_machine_endpoints_skip_browser_csrf_signals` present. |
| L3 — internal error strings leak to clients | **Partially fixed** | Auth flows use the `internal_error()` helper → generic "internal error; see the daemon log for details" (`auth.rs:692`). But the generic `From<StoreError> for ApiError` still maps unmatched store errors to `internal(other.to_string())` (`daemon.rs:8860`), and many non-auth handlers call `ApiError::internal(error.to_string())` with raw strings (see finding A2). |
| L4 — session cookie lacks `Secure` | **Fixed** | Scheme-aware `Secure` flag via `X-Forwarded-Proto` (`session_cookie_header`/`clear_cookie_header`/`request_is_https`, `auth.rs:661-690`); `HttpOnly; SameSite=Strict; Path=/; Max-Age=43200` always set. Unit test present. |
| L5 — setup endpoint has no attempt throttle | **Fixed** | `SETUP_ATTEMPT_KEY = "setup:first-admin"` throttled through the same login-allowed/failure machinery (`auth.rs:778`); `create_first_console_admin` is an atomic `INSERT … WHERE NOT EXISTS` that conflicts on a second admin (`store.rs:3590`). |
| L6 — CSP / bounded map / `auth/me` reveal | **Mostly addressed** | CSP expanded in `guard_console` (`default-src 'self'`, `connect-src 'self'`, `form-action 'self'`, `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'none'`) plus new `Referrer-Policy: same-origin` and `Permissions-Policy` headers; throttle map bounded (see L1). Residual: `style-src 'unsafe-inline'` kept (acceptable), `/api/v1/auth/me` still publicly reveals `setup_required` (previously accepted as informational). |

No regressions found in the prior areas; the new PWA/push code introduces the findings below.

## 2. New findings (this run's base)

### A1 — `/api/push/*` has no per-user ownership or throttling (med)

- **Surface**: `web.rs` routes `/api/push/{status,subscribe,test}` + `DELETE /api/push/subscribe`
  (`web.rs:40-45`, handlers at `web.rs:359-467`); `store.rs` `push_subscriptions`
  (`upsert_push_subscription` 6723, `list_push_subscriptions` 6776, `delete_all_push_subscriptions` 6809).
- **Repro**:
  1. Sign in as any **non-admin** console user (push routes are not in `is_public_path`, so a
     session or control token is required — but nothing beyond that).
  2. `DELETE /api/push/subscribe` with no `?endpoint=` and no JSON body →
     `delete_all_push_subscriptions()` wipes **every** stored subscription for **every**
     device (`store.rs:6809`). The console's own "disable notifications" button
     (`app.js` `disablePushNotifications`) sends exactly this shape, so any user disabling
     notifications silently unsubscribes all devices.
  3. `POST /api/push/test` with no throttling fans a test push out to up to
     `PUSH_SUBSCRIPTION_LIST_LIMIT = 100` stored endpoints per call; repeated calls generate
     unbounded outbound push traffic and notification spam to other users' devices.
  4. `POST /api/push/subscribe` accepts any endpoint string with no ownership concept —
     the `push_subscriptions` table has no `user_id` column, so subscriptions are global
     and any user can overwrite another device's keys via the `ON CONFLICT(endpoint)`
     upsert (`store.rs:6723`).
- **Impact**: authorization gap on the new push surface: any authenticated user can delete
  all devices' notifications, overwrite other devices' subscription keys, and spam all
  devices with test pushes. On multi-user consoles (a first-class feature: repo-scoped
  non-admin users exist) this is a cross-user nuisance/interruption vector; loopback-only
  default bind limits exposure.
- **Proposed fix**: add `user_id` to `push_subscriptions` (FK → `console_users`, cascade);
  scope `list`/`delete` by the calling `AuthUser` (the handlers already receive
  `Extension<AuthUser>` — `push_status`/`push_subscribe`/`push_unsubscribe`/`push_test`
  currently do not extract it); require an `endpoint` (or device id) for single-device
  unsubscribe and make "delete all" admin-only; add a per-user rate limit on
  `push_subscribe`/`push_test` (the login throttle pattern in `auth.rs` is the template).
  Coordinate with lane C (endpoint URL validation / SSRF on send) and lane B (input
  validation of subscribe/test bodies).

### A2 — raw internal error strings leak outside the auth flows (low)

- **Surface**: `daemon.rs:8860` `impl From<StoreError> for ApiError` (unmatched variants →
  `internal(other.to_string())`); `web.rs` handlers at 1139, 1150, 1506, 1544, 2670, 2832,
  2947, 3039, 3059, 3111-3112, 3246, 3410, 3441, 3456, 3462, 3508, 3556; `web/git.rs:218`
  (`git: {error}`); `diagnostics.rs:267/295/397`.
- **Repro**: induce a store/host/git failure on any console endpoint (e.g. a corrupted
  store row, an unreachable OpenCode host); the 500 body contains the raw error string
  (SQLite text, host URLs, git messages) instead of a generic message. This is the L3
  pattern applied only inside `auth.rs` via `internal_error()`, not console-wide.
- **Impact**: implementation/schema/infrastructure details disclosed to any authenticated
  client; aids reconnaissance. Low because the default bind is loopback and the strings
  are non-credential.
- **Proposed fix**: route all `ApiError::internal` construction through the existing
  generic-message helper (log detail server-side via `tracing`, return "internal error;
  see the daemon log for details"); keep 4xx messages specific since they are
  user-actionable.

### A3 — no audit trail for authentication events (low)

- **Surface**: `auth.rs` `audit_console_action` middleware skips `GET/HEAD/OPTIONS` and all
  `/api/v1/auth/*` paths; unauthenticated requests (`user == None`) are not audited at all.
- **Repro**: perform logins (success and failure), lockouts, setup, and logout; then query
  `GET /api/v1/ui/users/audit` — none of these events appear. Brute-force/credential-
  stuffing detection rests entirely on the in-memory throttle, which resets on daemon
  restart and leaves no persisted evidence.
- **Impact**: reduced incident visibility for the auth surface; no way to retrospectively
  correlate lockout events with audit history.
- **Proposed fix**: record auth events in `console_audit` via `record_console_audit` with
  a synthetic system attribution (e.g. user "auth"): login success/failure, lockout
  engaged, setup completed, logout. Keep bodies out of the audit row (name only, per
  existing redaction conventions).

### A4 — PWA statics not public pre-login (low)

- **Surface**: `auth.rs:346` `is_public_path` covers `/`, `/health`, `/assets/`,
  `/api/v1/auth/`, `/mcp*`, `/api/v1/mcp/sessions*` — but **not** `/sw.js`,
  `/manifest.webmanifest`, or `/icons/{file}` (`web.rs` routes at 36-44).
- **Repro**: load the console logged out; the login page at `/` references
  `/manifest.webmanifest` (`index.html:10`), which returns 401 `login_required` until the
  visitor signs in. Safari "Add to Home Screen" install prompts and service-worker
  registration (`app.js:2639`, registered inside `enablePushNotifications`, post-login)
  can therefore fail or be degraded on the pre-auth page.
- **Impact**: fail-closed, so not a vulnerability; a PWA UX/authz consistency gap —
  the manifest and SW are static, non-sensitive, and safe to serve publicly.
- **Proposed fix**: add `/sw.js`, `/manifest.webmanifest`, `/icons/` to `is_public_path`
  (they carry no session data), or consciously accept the current behavior and note it.

### A5 — service worker navigates to push-payload URL unvalidated (low, latent)

- **Surface**: `web/sw.js` `notificationclick` handler: `client.navigate(url)` /
  `clients.openWindow(url)` with `url` taken verbatim from the push payload's `url` field.
- **Repro**: current server-side payloads are fixed (`push_test` sends
  `{title, body, url: "/"}`, `web.rs:423-467`), so nothing exploitable today. But any
  future payload builder (or a push service/subscription-key holder forging a payload —
  lane C's crypto boundary) can set `url` to an absolute external address, and the SW
  would navigate the console window there — a phishing vector via notification click.
- **Impact**: latent; becomes real the moment push payload construction is extended
  beyond `push_test`.
- **Proposed fix**: in `sw.js`, validate `url` is same-origin or a relative path before
  navigating (e.g. reject anything matching `^https?://` with a different origin, default
  to `/` otherwise); keep the same validation in any future server-side payload builder.

### A6 — `X-Forwarded-Proto` trusted from any client (info)

- **Surface**: `auth.rs:677` `request_is_https` decides the `Secure` cookie flag from a
  client-supplied header.
- **Observation**: a direct (non-proxied) deploy that terminates TLS itself, or an attacker
  spoofing the header, only toggles the `Secure` flag — no secret is exposed and the
  flag's absence on plain HTTP is the intended L4 design. No action needed unless the
  console is deployed behind a proxy that does not strip/forward this header; document
  the trust assumption in `docs/WEB.md` when that deployment mode is used.

## 3. Checked and clean (verified in code this pass)

- **Password storage**: Argon2 with per-user random salt (`hash_password`, `auth.rs`);
  unknown-user logins still run a dummy Argon2 verification (`DUMMY_PASSWORD_HASH`) —
  enumeration timing mitigated; generic `401 invalid_credentials` for unknown name,
  wrong password, and disabled user.
- **Sessions**: token = two UUIDv4 `simple()` = 64 hex chars (~244 bits entropy; note the
  prior report's "128 hex chars" figure was off — the cookie validator in
  `session_cookie` correctly requires exactly 64 hex); stored only as SHA-256
  (`token_hash`); 12 h TTL; expired rows purged on create (`create_console_session`);
  `console_session_user` enforces `expires_at > now AND u.disabled = 0`; `last_seen`
  updated on use.
- **Session lifecycle**: sessions deleted on password change or disable
  (`update_console_user`), and on user delete via `ON DELETE CASCADE`
  (`console_sessions.user_id REFERENCES console_users(id)`, `PRAGMA foreign_keys = ON`,
  `store.rs:569-580/827`). Role/permission changes are re-read per request
  (`AuthUser::from_user` on every authenticate) — no stale-privilege window.
- **CSRF / origin**: `check_console_request` requires a valid `Host`, matching
  `Origin` (scheme http/https, host+port match) or `Sec-Fetch-Site` on mutations, and
  JSON content type; machine endpoints exempt with bearer. DNS-rebinding shape is
  mitigated: cross-site fetches carry no `SameSite=Strict` session cookie and no bearer.
- **Security headers**: `guard_console` sets CSP (`script-src 'self'` etc.),
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`,
  `Permissions-Policy`, and `Cache-Control: no-store` on `/api/*` (`web.rs:113-156`).
- **Control token**: fresh `random_token()` per daemon start, written `0600` into a
  `0700` runtime dir (`write_control_token`); constant-time compares for bearer auth and
  the setup code (`daemon.rs require_bearer`, `auth.rs authenticate/setup`); no
  cross-restart reuse (no stale setup codes).
- **Authorization**: admin-only route list (`is_admin_only`, `auth.rs:357`) covers
  diagnostics, scheduler, nix, devshells, host-config, users, settings, providers,
  hosts, usage, archive, restarts, and repo-mutating routes; non-admin repo scoping is
  enforced three ways — query params `repo`/`path` (`authorize_repo_request`,
  `auth.rs:404`), path-derived run/task/agent-session ids, and explicit
  `user.require_repo` in body-carrying handlers (notes, playbook, chat — verified in
  `web.rs:1262-1500, 3261-3400`); list endpoints filter by `can_access_repo`
  (`list_runs`, `overview`, `inbox`, `search`, `read_user_message`). Last-enabled-admin
  protection on update/delete (`store.rs:3620-3700`).
- **Defaults**: console default bind `127.0.0.1:8787` (loopback-only,
  `kongchi-core/src/config.rs:33`); `DefaultBodyLimit` 16 MiB; `/api/v1/auth/setup`
  single-shot atomic admin creation; login/setup validation (name 2–40 alnum+` _-.`,
  password 12–200 no NUL, color `#rrggbb`) intact.
- **Frontend auth flow** (`web/app.js`, `web/index.html`): password input
  `type="password"`, autocomplete `current-password`/`new-password` for setup, form
  cleared after `showAuth`, 401 handling re-shows the sign-in screen; SW caches API
  responses never (`sw.js` `/api/` → network-only), so no authenticated-response
  caching across sessions/users.

## 4. Suggested follow-ups (post-review, outside this lane's file scope)

1. A1: push subscription ownership (`user_id` column + per-user scoping in handlers) and
   `push_test`/`push_subscribe` throttling — needs store + web.rs changes (integrator/
   follow-up task).
2. A2: console-wide generic internal-error mapping — one `map_err` sweep.
3. A3: auth-event audit rows — small, self-contained in `auth.rs`.
4. A4/A5: PWA public-path list + SW URL validation — small, `auth.rs`/`sw.js`.