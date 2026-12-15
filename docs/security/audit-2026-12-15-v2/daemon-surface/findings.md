# Daemon HTTP/WS surface audit — findings (v2 lane 1)

Run `run_05a98dab67d94aaa80a1e8434101f551` · task `tsk_4196a8b0a9f24000a341024cb90524d0` ·
lane **daemon-surface** · base `646fa5bec0f0ff04b470b95ba3a552f5edd5ed53` (worktree snapshot
2026-12-15). Lens: HTTP/WS routes, auth coverage, CORS, security headers, request parsing,
DoS. Docs-only lane; no product code changed.

**Dedup baseline:** v1 audit notes `audit/run_2b31f0999c554c87aaff55cd27ae5d5a/{a,b,c,d}`
(reports under `docs/security/2026-12-15/`). The run plan's shorthand
`docs/security/remediation-2026-12-15/` **does not exist** in this worktree
(`ls docs/security/` → `2026-12-15` only), so no in-flight remediation diffs were
available to check against; items listed in §3 are believed still open in base.

## Result at a glance

**7 new findings: 1 med, 4 low, 2 info; 0 crit/high.** The route/auth layer is solid:
every non-public route passes `require_console_auth` (auth.rs:264), admin-only gating
covers settings/providers/hosts/users/usage/archive/restart/diagnostics (auth.rs:357-402),
non-admin repo scoping is enforced three ways (query params + path ids in
`authorize_repo_request`, auth.rs:404-455, plus per-handler `user.require_repo` for
body-borne repos, e.g. web.rs:1286, 3373), CSRF needs Origin-or-Sec-Fetch-Site plus
JSON content-type on mutations (web.rs:158-241), security headers are global via
`guard_console` (web.rs:113-156), and store-side limits clamp user-controlled
`limit` params (store.rs:2761, 2964). The gaps are transport/availability shaped.

## Findings

### DS-01 (med) — Console listener has no TLS option; credentials and session cookies ride plaintext on non-loopback binds

- **Evidence:** `crates/kongchi/src/commands/daemon.rs:176-179` (plain
  `TcpListener::bind`), `daemon.rs:228` (`axum::serve` — no TLS layer);
  `crates/kongchi-core/src/config.rs:25-35` (`ServerConfig` has only `bind` +
  `socket`, no TLS fields). Non-loopback binds are supported and tested
  (`daemon.rs:13871` `web_console_serves_on_a_non_loopback_bind`, bind
  `0.0.0.0:8787`). Contrast: the broker already does rustls
  (`crates/kongchi/src/broker.rs:542` `axum_server::bind_rustls`).
- **Attack:** operator sets `server.bind = "0.0.0.0:8787"` (a supported config).
  An on-path attacker on the LAN sniffs: session cookies (the `Secure` flag is only
  set when a client-sent `X-Forwarded-Proto` claims https — auth.rs:677-687, itself
  v1 A6), the `Authorization: Bearer` MCP/control token, and all console payloads
  (run goals, transcripts, audit detail). Passive read, no auth needed.
- **Fix:** add optional rustls to the console listener mirroring the broker
  (`bind_rustls` path), or document "TLS-terminating proxy required for any
  non-loopback bind" and make the `Secure` cookie flag unconditional when
  `X-Forwarded-Proto` is absent but the bind is non-loopback. At minimum, reject
  non-loopback binds without a TLS signal at startup instead of serving plaintext.
- **Dedup:** adjacent to v1 A6 (which covered only the `Secure`-flag heuristic);
  the missing transport-encryption option itself is new.

### DS-02 (low) — No HTTP-level timeouts or connection limits: slowloris / unbounded-connection DoS

- **Evidence:** `daemon.rs:228` uses bare `axum::serve(listener, app(...))`; no
  hyper/hyper-util connection options are set anywhere in the daemon (grep for
  `keep_alive|timer|http1|http2|timeout` around the serve path: none). The only
  request-level bound is the 16 MiB body limit (`daemon.rs:449`). Default bind is
  loopback (`config.rs:33`), which limits exposure, but the surface is configurable.
- **Attack:** pre-auth (before any cookie/token exists): open many TCP connections
  and trickle request bytes. With no idle/read/keep-alive timer and no per-IP cap,
  each connection holds a task + buffers indefinitely; a few thousand connections
  exhaust fds/memory. Also applies post-auth to slow clients on large JSON bodies.
- **Fix:** wrap the listener with a `hyper_util::server::conn` builder (or
  `axum-server`'s tuned builder — already a dependency, `kongchi/Cargo.toml:18`)
  setting header/body read timeouts (e.g. 30 s), keep-alive idle timeout, and an
  optional per-peer connection cap. Keep `DefaultBodyLimit`.

### DS-03 (low) — One global `chat_lock` serializes every operator chat across all repos, held for the whole agent turn

- **Evidence:** `web.rs:3394` — `run_operator_turn` takes
  `state.chat_lock.lock().await` (a single `Arc<tokio::sync::Mutex<()>>`,
  `daemon.rs:112`) and holds it across `prompt_with_images` **plus** the
  completion poll `for _ in 0..90 { … sleep(2s) }` (`web.rs:3488-3505`), i.e. up to
  ~180 s + prompt latency. The background operator waker shares the same function
  (`web.rs:3385-3387` doc comment), and `host_action_ui` gates managed-host actions on
  `chat_lock.try_lock()` (`web.rs:3144`).
- **Attack:** any user with repo access starts one heavy operator turn; every
  other user's `POST /api/v1/ui/chat` (and the waker, and managed-host
  enable/disable) queues behind it, each holding an HTTP connection open. Repeated
  slow turns stall the whole operator UX — availability only, no privilege gain.
- **Fix:** per-repo locking (sessions are already per-repo: `get_operator_session`
  keyed by `repo_key`, `web.rs:3420`), or decouple: return 202 immediately and let
  the console poll turn status.

### DS-04 (low) — `ChatRequest.message` has no length cap; ~16 MiB of text can be injected per chat turn

- **Evidence:** `web.rs:3314-3322` (`ChatRequest` — `message: String`, no cap;
  images capped 4 × 8 MiB at `web.rs:3360-3369`), handler checks only non-empty
  (`web.rs:3352-3355`); effective ceiling is the global 16 MiB body limit
  (`daemon.rs:449`). The message is embedded verbatim into the operator prompt
  (`web.rs:3470` `scoped` format). Compare existing caps elsewhere: search `q`
  ≤ 200 chars (`web.rs:750-753`), user-message caps from v1 B-06.
- **Attack:** any authenticated user sends one 16 MiB chat message; it flows to
  the OpenCode host and inflates model spend per turn (chat is per-repo but the
  prompt cost is real money). Also amplifies DS-03 (longer turns hold `chat_lock`
  longer). Low because it needs an authenticated account and cost is bounded by
  model pricing, not server resources.
- **Fix:** cap `message` at the handler (e.g. 16-64 KiB, matching the user-message
  convention) and return 400 beyond; optionally cap `repo`/image counts too.

### DS-05 (low) — CSP permits `style-src 'unsafe-inline'`; no COOP/CORP/HSTS headers

- **Evidence:** `web.rs:138-148` — CSP literal:
  `default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline';
  script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none';
  form-action 'self'; frame-ancestors 'none'`. No
  `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, or
  `Strict-Transport-Security` anywhere in `guard_console`.
- **Attack:** inline-style allowance weakens CSP as a defense against content
  injection (style-based exfil/injection channels stay open even if script
  injection is blocked); missing COOP/CORP leave cross-origin isolation defaults.
  Low severity — `script-src 'self'` (no unsafe-inline/eval) is the strong part
  and is intact; lane 2 (console-pwa) owns the XSS-sink side.
- **Fix:** move inline styles to a nonce or hash (or a single `<style>` block with
  `style-src 'self' <hash>`); add `Cross-Origin-Opener-Policy: same-origin`,
  `Cross-Origin-Resource-Policy: same-site`, and HSTS once TLS exists (DS-01).

### DS-06 (info) — Public unauthenticated surface leaks minimal recon data

- **Evidence:** `is_public_path` (auth.rs:346-357) exposes `/`, `/health`,
  `/assets/*`, `/api/v1/auth/*`, `/mcp*` without login. `/health` returns
  name+version (`daemon.rs:299`, handler `daemon.rs:470-478`); `/api/v1/auth/me`
  reveals `setup_required` (zero console users) pre-auth (auth.rs:749-774).
- **Attack:** version fingerprinting from `/health` helps target known
  vulnerabilities; `setup_required` tells an attacker a fresh instance awaits
  first-admin creation (though `/api/v1/auth/setup` still requires the control
  token, auth.rs:796-802). Negligible on the default loopback bind.
- **Fix:** optional: keep `/health` generic (`{"status":"ok"}`) or move version to
  an authenticated endpoint; `setup_required` is acceptable for the login flow.

### DS-07 (info) — No WebSocket/SSE surface; live views are 5 s HTTP polling (lane-scope note)

- **Evidence:** grep for WebSocket/tungstenite/upgrade across `crates/kongchi/src`:
  zero hits — the console polls. `web/app.js:7505-7515` (`POLL_INTERVAL_MS = 5000`,
  two `setInterval` loops); each poll re-runs bounded scans (`list_all_tasks(1000)`
  etc., `web.rs:2139`).
- **Attack/impact:** not a vulnerability; noted because the task lens assumed a WS
  surface. Polling cost scales linearly with concurrent console users (bounded per
  request, so no DoS beyond DS-02's connection layer).
- **Fix (optional):** SSE for the activity/inbox views if multi-user poll load
  becomes measurable; no action required now.

## 3. Dedup — v1 items still open in base (not re-reported as new)

Verified still present at base `646fa5b` (no remediation folder exists in the
worktree to mark fixed):

| v1 item | Status check in this audit |
|---|---|
| C-02 push send: no timeout/redirect control, serial fan-out | open — `push.rs:235-249` (`reqwest::Client::new()`, default = no timeout; `web.rs:437-461` sequential awaits) |
| C-01/B-02 push endpoint validation / SSRF | open — `web.rs:374-392` (`push_subscribe` accepts any ≤2048-char string) |
| A1 push ownership (any user deletes all subs) | open — `web.rs:394-421` (`push_unsubscribe` no endpoint → `delete_all_push_subscriptions`) |
| A2 raw internal error strings on non-auth endpoints | open — e.g. `web.rs:1139`, `1506`, `2670` (`ApiError::internal(error.to_string())`) |
| B-04 `save_repo` field validation | open — `web.rs:1516-1550` (`RepoSettingsInput` unvalidated base_branch/checks/paths) |
| B-05 `put_settings` ntfy scheme/unix-path | open — settings handler validates none of these at write time |
| A6 `X-Forwarded-Proto` trust | open — auth.rs:677-687 (see DS-01 for the adjacent transport gap) |

## 4. Verified clean (this lane)

- **Route/auth coverage inventory** (web.rs:31-107, daemon.rs:298-376, auth.rs:249-259):
  every non-public route passes `require_console_auth`; public set is exactly
  `{/, /health, /assets/*, /api/v1/auth/*, /mcp*, /api/v1/mcp/sessions*}`; MCP
  routes additionally bearer-guarded (`daemon.rs:415-429`, constant-time compare
  `daemon.rs:456-467`); `/mcp` Host allowlist intentionally empty with token as
  boundary (documented, daemon.rs:403-410).
- **CSRF**: mutations need Origin-or-Sec-Fetch-Site + `application/json`
  (web.rs:203-240); Origin must match Host host+port (web.rs:170-201); machine
  endpoints exempted by path prefix (web.rs:213-216). Cross-site form/no-cors
  fetches fail the content-type or host checks.
- **Headers**: global `guard_console` adds CSP/XFO/nosniff/no-store(/api)/
  Referrer-Policy/Permissions-Policy to every response including 403/401
  (web.rs:113-156).
- **Parsing/DoS bounds**: 16 MiB body limit global (daemon.rs:449); search `q`
  ≤ 200 chars + store clamp 1..=50 (web.rs:746-758, store.rs:2761); file_history
  limit clamp 1..=100 (store.rs:2964); `since` RFC3339-validated (web.rs:621-636);
  icon allowlist blocks traversal (web.rs:303-321); `normalize_diff_path` rejects
  absolute/`..` segments (git.rs:225-240); `resolve_commit` hex-validates (repo.rs:163-174);
  diagnostics probe uses fixed argv + bounded timeout (diagnostics.rs:210-254);
  `host_config` document is size-bounded and credential-free (`{env:NAME}`
  placeholders, host_config.rs:26-28).
- **Scoping**: non-admin repo access enforced at middleware (query `repo`/`path`
  params + runs/tasks/agent-sessions path ids, auth.rs:404-455) and per-handler for
  body-borne repos (put_note/delete_note/move_note/pin_note/put_playbook/revert/
  decide/chat/add_repo — e.g. web.rs:1286, 1455, 3373). `overview`/`runs`/`inbox`/
  `agents`/`search` all filter via `user_runs`/`user_task_items`/`retain` helpers.

## Verification method (seccomp-constrained; recorded, not claimed as test runs)

`cargo check`/`rustc`/`node` are blocked by sandbox seccomp (playbook note), so this
lane used structural analysis only. Exact commands (all from `/work`):

- `grep -n "route\|\.nest\|web::resource" crates/kongchi/src/commands/daemon/web.rs`
  → 33 route registrations + `merge(auth::routes())` + `merge(git::routes())` (lines 31-107).
- `grep -rn "WebSocket\|tungstenite\|warp::ws\|axum::extract::ws" crates/kongchi/src --include=*.rs`
  → 0 hits (DS-07).
- `grep -n "keep_alive\|timer\|http1\|http2" crates/kongchi/src/commands/daemon.rs`
  (serve-path filter) → no connection-option hits (DS-02).
- `grep -n "reqwest::Client::new\|send_push(&client" web.rs push.rs`
  → web.rs:437, 441 (C-02 dedup check).
- `sed -n` reads of web.rs (routes, guard, push, overview, notes, playbook, chat),
  auth.rs (require_console_auth, is_public_path, is_admin_only, authorize_repo_request,
  cookie helpers), daemon.rs (router assembly, serve, require_bearer),
  diagnostics.rs (config/sandbox/sandbox_probe), git.rs (overview/diff),
  push.rs (send_push), host_config.rs (module header), store.rs (search/file_history
  clamps), config.rs (ServerConfig).
- `find docs/security -type d` → only `2026-12-15` (+ lane subdirs); no
  `remediation-2026-12-15` folder exists in this worktree.

Secrets: none appear in this report (names/masks only).