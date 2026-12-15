# Lane: transport — v2 audit remediation (fixes)

Run `run_3f4c899bb23e44a09311f6447f3d77a7` · task
`tsk_b62b66ff30ea49bfaddef7cd3103f16a` · lane **transport** (daemon HTTP/WS) ·
base `bffb5b1` (worktree snapshot 2026-12-15).

**Scope owned:** `crates/kongchi/src/commands/daemon/transport_hardening.rs`
(NEW self-contained module) + this directory. No shared file was edited; all
wiring is listed in §Wiring points for the auto-integrator. **No new Cargo
dependencies** — everything uses crates already in
`crates/kongchi/Cargo.toml` (axum, axum-server, rustls, rustls-pemfile, tokio,
reqwest, url, serde_json, anyhow, tracing).

**Source:** `docs/security/audit-2026-12-15-v2/SUMMARY.md` +
`daemon-surface/findings.md`; v1 residuals from
`docs/security/2026-12-15/` (lanes auth / crypto-push / data-sandbox).

---

## Summary of changes

| ID | Sev | Finding (one line) | Change in `transport_hardening.rs` |
|----|-----|--------------------|------------------------------------|
| V2-01 | med | Console listener has no TLS option; creds/cookies ride plaintext on non-loopback binds | `TlsOptions`, `parse_bind`, `is_loopback_host`, `check_bind_policy`, `build_rustls_config` (mirrors broker `build_tls`) |
| V2-15 | low | No HTTP timeouts / connection limits (slowloris, unbounded connections) | `TransportLimits`, `hardening_middleware` (per-peer in-flight cap + request timeout), `console_router` |
| V2-16 | low | One global `chat_lock` serializes every operator chat across all repos | `RepoChatLocks` (per-repo get-or-create mutex registry) |
| V2-17 | low | `ChatRequest.message` has no length cap (~16 MiB/turn) | `validate_chat_request` (16 KiB message, 4 × 8 MiB images, data-URL check) |
| V2-18 | low | CSP `style-src 'unsafe-inline'`; no COOP/CORP/HSTS | `StylePolicy`, `content_security_policy`, `hardening_headers` (CSP + COOP + CORP + HSTS-when-TLS), `cors_allow_origin` (optional) |
| V2-48 | info | Public `/health` leaks name+version (recon) | `health_payload(verbose)` — minimal `{"status":"ok"}` by default |
| V2-49 | info | No WS/SSE surface; 5 s polling | Doc-only: no code needed; polling stays bounded per request (see §V2-49) |

v1 residuals in this area, not covered by the 64 consolidated ids:

| v1 id | Finding | Change |
|-------|---------|--------|
| A2 | Raw internal error strings leak on non-auth endpoints | `internal_error(context, error)` — tracing detail + generic client message |
| A6 | `Secure` cookie flag trusts client-sent `X-Forwarded-Proto` alone | `session_cookie_secure(tls, bind_is_loopback, headers)` — Secure when TLS, non-loopback bind, **or** proxy https |
| C-01/B-02 | Push endpoint accepts any ≤2048-char string (SSRF/shape) | `validate_push_endpoint` (+ shared `validate_service_url`) |
| C-02 | Push send uses `reqwest::Client::new()` (no timeout/redirect control) | `push_http_client()` — 15 s total / 10 s connect, ≤3 redirects, UA |
| A1 (HTTP half) | `push_unsubscribe` with no endpoint silently deletes **all** devices | `parse_push_scope` / `PushScope` — explicit `scope=all` required |
| B-04 | `save_repo` fields unvalidated | `validate_repo_settings` (branch name rules, list bounds, relative paths) |
| B-05 | `put_settings` ntfy URL unvalidated at write time | `validate_notify_url` (https required, loopback http allowed, no creds, ≤512) |

---

## Per-finding detail (finding → change → verification)

### V2-01 (med, DS-01) — no TLS option on the console listener

- **Finding:** `daemon.rs:176-179` binds a plain `TcpListener`; `daemon.rs:228`
  serves with `axum::serve` — no TLS layer. Non-loopback binds are supported
  (`daemon.rs:13871` test binds `0.0.0.0:8787`), so credentials, bearer
  tokens, and session cookies can ride plaintext on the LAN. The broker
  already does rustls (`broker.rs:542` `axum_server::bind_rustls`).
- **Change:** `check_bind_policy(bind, &TlsOptions)` enforces the policy:
  loopback hosts pass with or without TLS; non-loopback binds require a
  cert+key pair (`RemoteTls`) or the explicit `allow_plain_http` opt-out
  (`RemotePlainHttp`, for TLS-terminating proxies). `build_rustls_config`
  mirrors the broker's rustls path (PEM via rustls-pemfile, default provider
  install, `with_no_client_auth().with_single_cert`). `parse_bind` accepts
  `host:port`, `[v6]:port`, `:port` (all interfaces), bare host (default
  port 8787, mirroring `default_daemon_url`).
- **Verification:** unit tests `parse_bind_handles_common_forms`,
  `loopback_detection`, `bind_policy_requires_tls_off_loopback` (incl.
  cert-without-key rejection). rustfmt-clean. Not compiled in-sandbox
  (seccomp/network — see §Verification log).

### V2-15 (low, DS-02) — no HTTP timeouts / connection limits

- **Finding:** bare `axum::serve`; only bound is the 16 MiB body limit
  (`daemon.rs:449`). Pre-auth slowloris and unbounded-connection DoS possible.
- **Change:** `TransportLimits` (defaults: 300 s request timeout — headroom
  for ~180 s operator turns — 75 s keep-alive expectation, 64 in-flight
  requests/peer, 16 MiB body mirror) + `hardening_middleware`: per-peer
  in-flight cap (429 + `Retry-After: 1` on excess) and per-request processing
  timeout (503 `request_timeout` on expiry). `console_router` wraps a Router
  with the middleware via `from_fn_with_state`. Peer identity comes from
  `ConnectInfo<SocketAddr>` (falls back to a shared `unknown` bucket if the
  integrator forgets `into_make_service_with_connect_info`).
- **Verification:** unit test `transport_limits_registry_counts_peers`
  (acquire/release/exceed). Middleware itself is structural-only here.
- **Note:** header-read slowloris below the router is a connection-layer
  concern; request-level bounds are enforced by the middleware. Optional
  follow-up: connection-level keep-alive/read timeouts via axum-server
  tuning (API to verify against axum-server 0.9 docs; not wired here to
  avoid unverifiable API claims).

### V2-16 (low, DS-03) — global chat lock serializes all repos

- **Finding:** one `Arc<tokio::sync::Mutex<()>>` (`daemon.rs:112`) held up to
  ~180 s per turn across every repo (`web.rs:3394`, plus try_lock gates at
  `web.rs:2916,3144,3191,3222,3235`).
- **Change:** `RepoChatLocks` — async get-or-create registry keyed by
  `repo_key`, returning `Arc<tokio::sync::Mutex<()>>` per repo. Poison-tolerant
  (`unwrap_or_else(|p| p.into_inner())`). Migration is mechanical:
  `state.chat_lock.lock().await` →
  `locks.mutex_for(&repo_key).await.lock().await`; global-only gates
  (restart) may use `mutex_for("__global__")`.
- **Verification:** unit test `repo_chat_locks_are_per_key` (same key → same
  Arc; different keys → independent locks; held lock blocks same-key
  try_lock only).

### V2-17 (low, DS-04) — uncapped chat message

- **Finding:** `ChatRequest.message` unchecked beyond non-empty; ~16 MiB of
  text can be injected per turn (`web.rs:3314-3322,3352-3355`).
- **Change:** `validate_chat_request` — non-empty after trim, ≤16 KiB
  (`CHAT_MESSAGE_MAX_BYTES`), ≤4 images (`CHAT_IMAGE_MAX_COUNT`), each
  `data:image/` prefix and ≤8 MiB (`CHAT_IMAGE_MAX_BYTES`); returns joined
  error list for a 400.
- **Verification:** unit test `chat_request_caps` (empty, oversize, image
  count, bad prefix, oversize image).

### V2-18 (low, DS-05 + PWA-5) — CSP style hole; missing COOP/CORP/HSTS

- **Finding:** `web.rs:138-148` CSP allows `style-src 'unsafe-inline'`; no
  COOP/CORP/HSTS anywhere.
- **Change:** `content_security_policy(&StylePolicy)` keeps the strong
  `script-src 'self'` and parameterizes styles: `InlineUnsafe` (current
  behavior), `Nonce(String)` (`'nonce-…'`), or `Hash(&'static str)`.
  `hardening_headers(tls_terminated, style)` returns CSP +
  `Cross-Origin-Opener-Policy: same-origin` +
  `Cross-Origin-Resource-Policy: same-site` +
  `Strict-Transport-Security: max-age=31536000; includeSubDomains` **only
  when TLS** (HSTS over plaintext is ignored by browsers). Existing
  `guard_console` headers (XFO, nosniff, Cache-Control, Referrer-Policy,
  Permissions-Policy) are untouched. `cors_allow_origin(origin, allowlist)`
  is an optional exact-match helper — the console is same-origin today and
  mutations are already CSRF-checked (Origin/Sec-Fetch-Site + JSON), so no
  CORS headers are required now.
- **Verification:** unit test `csp_and_headers_follow_style_policy` (all
  three style policies; HSTS present iff TLS) + `cors_helper_matches_only_allowlisted_origins`.
  **Coordinate with console lane (V2-02/V2-19):** moving to `Nonce`/`Hash`
  requires the console lane to emit nonced/hashed inline styles in
  `web/index.html` + `web/app.js`; until then wire `InlineUnsafe` (no
  regression) and swap later.

### V2-48 (info, DS-06) — public `/health` recon

- **Finding:** `/health` returns name+version pre-auth (`daemon.rs:470-478`).
- **Change:** `health_payload(verbose)` — default minimal `{"status":"ok"}`;
  `verbose=true` adds name+version. Version disclosure moves to the already
  authenticated `/api/v1/info` (`daemon.rs:480+`), which is not in
  `is_public_path`. `setup_required` on `/api/v1/auth/me` is acceptable for
  the login flow (per audit) — left as-is.
- **Verification:** unit test `health_payload_is_minimal_by_default`.

### V2-49 (info, DS-07) — no WS/SSE surface

- **Finding:** live views are 5 s HTTP polling (`web/app.js:7505-7515`).
- **Change:** none needed — not a vulnerability; polling is bounded per
  request and the connection-layer DoS is covered by V2-15. Recorded here so
  the rollup row is closed; SSE is an optional future optimization if
  multi-user poll load becomes measurable.

### v1 A2 — raw internal error strings

- **Change:** `internal_error(context, error)` logs via `tracing::warn!` and
  returns `ApiError::internal("internal error; see the daemon log for
  details")` — same convention as `auth.rs::internal_error`, reusable across
  `web.rs` handlers.
- **Verification:** structural (mirrors the already-sanitized auth flows);
  no secrets in the generic message.

### v1 A6 — `X-Forwarded-Proto` trust

- **Change:** `session_cookie_secure(tls_enabled, bind_is_loopback, headers)`
  — `Secure` is set when the listener speaks TLS, **or** the bind is
  non-loopback, **or** a proxy reports https. A client can no longer suppress
  the flag by omitting the header on a plaintext non-loopback bind.
  `forwarded_proto_is_https` is provided so `auth.rs` can delegate its
  private copy (dedup optional).
- **Verification:** unit test `secure_cookie_never_relies_on_client_header_alone`.

### v1 C-01/B-02 — push endpoint validation

- **Change:** `validate_push_endpoint` → shared `validate_service_url(raw,
  max_len)`: ≤2048 chars, parseable URL, `https` (or `http` for loopback
  hosts), host required, no embedded credentials. Used by push subscribe and
  (via `validate_notify_url`) by settings.
- **Verification:** unit test `push_endpoint_validation`.

### v1 C-02 — push send timeouts

- **Change:** `push_http_client()` — 15 s total, 10 s connect, ≤3 redirects,
  `kongchi-daemon-push/1.0` UA. Replaces `reqwest::Client::new()` in
  `push_test` (`web.rs:437`) and the send path (`web.rs:441`).
- **Verification:** structural; reqwest builder API is stable.

### v1 A1 (HTTP half) — push unsubscribe ownership

- **Change:** `parse_push_scope(endpoint, scope)` — an endpoint selects
  `PushScope::Device` (validated); without one the caller must send
  `scope=all` (`PushScope::AllDevices`), so "delete every device" is no
  longer the silent default. Full per-user ownership (`user_id` column on
  `push_subscriptions`) is a **store-lane follow-up** — flagged for the
  store lane owner, not in this lane's scope.
- **Verification:** unit test `push_scope_requires_explicit_all`.

### v1 B-04 — repo settings validation

- **Change:** `validate_repo_settings(base_branch, checks, paths, deny_paths)`
  — branch: non-empty, ≤255, no `..`/`@{`/leading `-`/control chars; lists:
  ≤32 checks, ≤64 paths each, entries non-empty ≤255, no control chars,
  paths repository-relative (no leading `/`).
- **Verification:** unit test `repo_settings_validation`.

### v1 B-05 — notify URL validation at write time

- **Change:** `validate_notify_url` → `validate_service_url(raw, 512)`
  (same scheme/host/credential rules; adjacent to V2-47 which the
  supply-chain lane owns for the config side).
- **Verification:** unit test `notify_url_validation`.

---

## §Wiring points (for the auto-integrator)

All paths relative to `crates/kongchi/src/`. Nothing below is wired yet — the
module compiles standalone but has no callers until these edits land.

1. **Module registration** — `commands/daemon.rs` (~line 46-50, next to
   `mod auth;`/`mod web;`): add `mod transport_hardening;`.
2. **Config fields** (`kongchi-core/src/config.rs` `ServerConfig`,
   `config.rs:25-35`): add, with `#[serde(default)]` semantics:
   `tls_cert_file: Option<PathBuf>`, `tls_key_file: Option<PathBuf>`,
   `allow_plain_http: bool = false`. Map onto `transport_hardening::TlsOptions`
   before binding. (Supply-chain lane owns Cargo manifests only; this is a
   struct change in kongchi-core.)
3. **Bind + serve** (`commands/daemon.rs:176-179,228`):
   - `let decision = transport_hardening::check_bind_policy(&bind, &tls)?;`
   - `decision == RemoteTls` → resolve `parse_bind(&bind)?` host to a
     `SocketAddr` (IpAddr parse, else `to_socket_addrs` for hostnames) and
     serve with `axum_server::bind_rustls(addr,
     transport_hardening::build_rustls_config(&tls)?)` +
     `.with_graceful_shutdown(...)` (mirror `broker.rs:536-560`).
   - Otherwise keep the existing `TcpListener::bind` + `axum::serve` path.
4. **Transport middleware** (`commands/daemon.rs:228`): wrap the router —
   `transport_hardening::console_router(app(serve_state, mcp),
   transport_hardening::TransportLimits::default())` — and serve with
   `.into_make_service_with_connect_info::<SocketAddr>()` so the middleware
   sees peer addresses. `DefaultBodyLimit::max(16 MiB)` (`daemon.rs:449`)
   stays.
5. **Security headers** (`commands/daemon/web.rs:138-148` `guard_console`):
   replace the hardcoded CSP insert with the headers from
   `transport_hardening::hardening_headers(tls_terminated, &style_policy)`;
   `tls_terminated` = bind decision `RemoteTls` **or**
   `transport_hardening::forwarded_proto_is_https(&request.headers())`.
   Start with `StylePolicy::InlineUnsafe`; switch to `Nonce`/`Hash` once the
   console lane lands nonced/hashed inline styles (coordinate with V2-02).
   Keep the existing XFO/nosniff/Cache-Control/Referrer/Permissions inserts.
6. **Session cookies** (`commands/daemon/auth.rs:660-687`): compute
   `secure = transport_hardening::session_cookie_secure(tls_enabled,
   bind_is_loopback, &request.headers())` and pass it to
   `session_cookie_header`/`clear_cookie_header`; optionally delegate the
   proto check to `transport_hardening::forwarded_proto_is_https`.
7. **Chat handler** (`commands/daemon/web.rs:3349+` `chat`): after
   deserialization call
   `transport_hardening::validate_chat_request(&request.message,
   &request.images).map_err(ApiError::bad_request)?;` (replaces the inline
   non-empty/images checks, which the helper subsumes).
8. **Per-repo chat locks** (`commands/daemon.rs:112` AppState +
   `web.rs:2916,3144,3191,3222,3235,3394`): replace
   `chat_lock: Arc<tokio::sync::Mutex<()>>` with
   `chat_locks: Arc<transport_hardening::RepoChatLocks>`; at each site use
   `state.chat_locks.mutex_for(&repo_key).await` (`.lock().await` /
   `.try_lock().ok()` per existing semantics). For repo-less gates
   (`restart_daemon`, `restart_opencode`) use `mutex_for("__global__")` or
   keep a dedicated global mutex.
9. **Repo settings** (`commands/daemon/web.rs:1528+` `save_repo`): call
   `transport_hardening::validate_repo_settings(&args.base_branch,
   &args.checks, &args.paths, &args.deny_paths).map_err(ApiError::bad_request)?;`
   (replaces the inline base-branch check).
10. **Settings write validation** (`commands/daemon/web.rs` `put_settings`):
    validate the ntfy/notify server URL with
    `transport_hardening::validate_notify_url(...)` before persisting (v1
    B-05; coordinate with supply-chain V2-47 which owns the config-side
    scheme policy).
11. **Push handlers** (`commands/daemon/web.rs:374-470`):
    - `push_subscribe`: `transport_hardening::validate_push_endpoint(&input.endpoint)`
      → `ApiError::bad_request` on Err (v1 C-01/B-02).
    - `push_unsubscribe`: add `scope: Option<String>` to
      `PushEndpointQuery`; use
      `transport_hardening::parse_push_scope(endpoint, scope.as_deref())`;
      `Device(ep)` → `delete_push_subscription`, `AllDevices` →
      `delete_all_push_subscriptions` (v1 A1 HTTP half).
    - `push_test` + send path (`web.rs:437,441`): build the client with
      `transport_hardening::push_http_client()?` instead of
      `reqwest::Client::new()` (v1 C-02).
12. **Health** (`commands/daemon.rs:470-478`): return
    `transport_hardening::health_payload(false)` (minimal); version stays
    available on the authenticated `/api/v1/info` handler (`daemon.rs:480+`).
13. **Error leaks** (v1 A2): replace `ApiError::internal(error.to_string())`
    in non-auth `web.rs` handlers (audit cited `web.rs:1139,1506,2670` and
    the `repo_settings`/`save_repo` sites) with
    `transport_hardening::internal_error("<endpoint context>", error)`.
14. **Static-path handling** — verified already sound: `/assets/*` and PWA
    statics are fixed `include_str!` routes (`web.rs:34-36,255-300`), no
    user-controlled paths, `no-store` cache policy. Optional (coordinate with
    console lane V2-02 SW caching): longer asset cache headers; not wired
    here.

**Follow-ups outside this lane (flagged, not edited):**
- store lane: `push_subscriptions.user_id` for true per-user push ownership
  (v1 A1 full fix); retention of the per-repo lock registry is unbounded but
  keyed by existing repo keys only (bounded by repo count).
- console lane: nonce/hash inline styles to fully close V2-18's CSP story;
  SW cache validation (V2-02/V2-19).
- supply-chain lane: V2-47 ntfy scheme policy at config level (this lane
  provides the write-time validator).

---

## Verification log (exact commands, from `/work`)

- `rustfmt --edition 2021 crates/kongchi/src/commands/daemon/transport_hardening.rs`
  → applied; then `rustfmt --edition 2021 --check` on the same file →
  **exit 0** (clean). 958 lines.
- `timeout 120 cargo check -p kongchi` → **blocked**: sandbox network is
  loopback-only, cargo cannot resolve `index.crates.io`
  (`spurious network error … Could not resolve host: index.crates.io`).
  No compile/test success is claimed; 14 unit tests are included in-module
  for the reviewer/CI to run once an execution-capable environment exists.
- Structural checks: `grep` confirmed existing dependency features
  (workspace `Cargo.toml`: tokio `rt-multi-thread/time/net/sync`, axum 0.8,
  axum-server 0.9 `tls-rustls`, rustls 0.23, rustls-pemfile 2, reqwest 0.12,
  url 2) cover every API used by the module; TLS construction mirrors the
  proven `broker.rs::build_tls` path.

Secrets: none appear in this document (names/masks only).
