# Security Hardening Guide

Durable controls guide for the kongchi workspace, synthesized from the
2026-12-19 red-team audit ([`REDTEAM.md`](../REDTEAM.md), SEC-001..005 +
Pass #2) and the web console auth audit
([`docs/security-web-audit.md`](security-web-audit.md), WEB-001..007).
Run context: plan note `plans/run_721735ead27d4d2db61668275d542b78`
(Kongchi notes).

## 1. Threat model

What we protect:

- **Secrets at rest** — broker admin tokens, Ntfy tokens, OpenCode
  passwords, MCP/control bearer tokens, state databases.
- **Sandbox boundaries** — task agents must not escape their workspace,
  consume unbounded resources, or persist outside `/work`.
- **Web auth surface** — the console serves login, sessions, and admin
  settings on a loopback-or-TLS bind; machine clients share it via the
  MCP bearer token.

Against whom: a local unprivileged user or task agent (sandbox escape,
resource exhaustion), a LAN peer reaching a non-loopback console bind
(credential stuffing, token brute force, CSRF), and a supply-chain
adversary (dependency CVEs). The audits found **no HIGH findings**;
controls below are what the fix run kept or wired.

## 2. Per-layer controls (where the code enforces them)

| Layer | Control | Enforcing code |
|---|---|---|
| Console auth | Argon2 password hashing; dummy-hash path so unknown names take the same verify path (WEB-002); per-name throttle (5/10 min) **and** a global failure budget (25/10 min → 5-min lock) so username rotation cannot run credential stuffing indefinitely | `crates/kongchi/src/commands/daemon/auth.rs` |
| Auth audit trail | Login success/failure, logout (attributed pre-delete, else `anonymous`), and first-admin setup ok/failed are recorded via the store's auth-event wrapper; failures keep `user_id` NULL; 429s are deliberately unaudited (spam guard) | `auth.rs::audit_auth_event` → `kongchi_store::Store::record_console_auth_event` |
| Secrets at rest | AES-256-GCM with a fresh `OsRng` nonce per encryption (SEC-004 behavior); atomic `0600` temp+rename writes for private files/dirs; load-path permission check catches loose files | `crates/kongchi/src/broker.rs`, `daemon/secrets_config.rs`, `kongchi-core/src/config.rs` |
| HTTP transport | rustls server auth for non-loopback binds (`build_rustls_config`); CSP + COOP/CORP/HSTS hardening headers; bind-policy check fails closed without TLS or an explicit proxy opt-in | `daemon/transport_hardening.rs` |
| CSRF | Canonical defense: SameSite=Strict session cookie + manual Origin/Sec-Fetch-Site check on mutations; MCP machine endpoints skip browser CSRF signals by design (bearer token is the boundary) | `daemon/web.rs::check_console_request`, `auth.rs` cookie helpers |
| MCP token strength | WEB-006: bearer tokens rejected at daemon startup below 32 chars or 3.0 bits/char Shannon entropy; the auto-generated token is validated against the same bar | `daemon.rs::validate_mcp_token_at_startup` → `kongchi_mcp::validate_mcp_token_strength` |
| Sandbox confinement | `unshare -Ur` user/mount/PID/net namespaces, disposable read-only system view, `pivot_root`, Landlock rules, seccomp deny list, `no_new_privs`, rlimits incl. `RLIMIT_NPROC` (SEC-001: default 1024, `KONGCHI_SANDBOX_NPROC` override, clamped; cgroup pids ceiling aligned), documented uid-mapping contract (SEC-005) | `crates/kongchi-sandbox/src/{lib,run}.rs` |
| Bounded inputs | MCP image attach caps at 4 MiB with two-layer enforcement (pre-read stat + bounded `read_bounded_image`, SEC-002); body limits, note/telemetry caps, tool write/list caps (`MAX_WRITE_BYTES`, `MAX_LIST_ENTRIES`) | `kongchi-mcp/src/lib.rs`, `daemon.rs`, `kongchi-tools/src/workspace.rs` |
| Supply chain | Pinned `Cargo.lock`; advisory gate `scripts/ci-security.sh` (cargo audit + cargo deny) wired into `.github/workflows/ci.yml` `supply-chain` job, warn-by-default with a strict mode | `scripts/ci-security.sh`, `.github/` |

**Gap (not an existing control):** console TLS uses `with_no_client_auth()`
— there is no mTLS/client-cert verification for the console listener
(`transport_hardening.rs::build_rustls_config`). The broker path optionally
verifies client certs against a CA (`broker.rs::build_tls`); the console
does not. Treat client-cert auth as a future layer, not a current one.

## 3. Invariants future changes must preserve

- No secret (token, password, key) in logs, audit `detail` fields, or
  error strings; `detail` is plaintext in the console audit list.
- All console routes stay behind the auth middleware; new public paths
  must be justified in `auth.rs::is_public_path`.
- Sandbox writes stay confined to `/work`; the launcher fails closed when
  Landlock/seccomp cannot be installed.
- All external inputs bounded (bytes/entries/chars) before they reach the
  store or a spawned process; caps are enforced at the boundary.
- Rate limiting stays per-name **and** global — never a single global
  lockout that one source can trigger (WEB-001 lesson); new per-source
  attribution must not trust `X-Forwarded-For` unless proxy mode
  (`allow_plain_http`) is configured.
- New MCP bearer tokens are issued via `kongchi_mcp::generate_mcp_token`
  (or pass `validate_mcp_token_strength`) at startup, not accepted raw.
- Auth lifecycle events keep flowing to the audit trail (WEB-003
  convention: unresolved identity → `user_id` NULL, default auth swatch).

## 4. Reviewer checklist (security-sensitive PRs)

- [ ] New/changed route: behind auth? CSRF signal required on mutations?
      Listed in `is_public_path`/`is_admin_only` intentionally?
- [ ] New persisted secret: written `0600`/private dir? Masked on
      settings-style GET responses? Never logged?
- [ ] New input surface: bounded (size/count/entropy) at the boundary?
      Regression test present?
- [ ] New sandbox surface: confined to `/work`? Fails closed?
- [ ] New dependency: advisory-checked (`scripts/ci-security.sh`)?
      License/scope justified?
- [ ] Auth/session change: audit events recorded? Throttle budgets still
      per-name + global? Session cookie flags intact (HttpOnly,
      SameSite=Strict, `Secure` follows transport)?

## 5. Known gaps / deferred items

Deferred by design or pending a follow-up lane (fix-web lane was
cancelled at wrap; designs remain in task handoff
`tasks/tsk_e661cec3e2b24d2f94e4cd0b1f1ea049/handoff`):

- **WEB-001 (MED)**: per-source (IP) failure attribution — the global +
  per-name budgets exist; per-source budgets are the refinement.
- **WEB-004 (LOW)**: session idle timeout — fixed 12 h TTL exists;
  idle-window enforcement is deferred.
- **WEB-005 (LOW)**: settings GET secret masking (`••••last4` pattern) —
  broker section already models it; settings response is deferred.
- **SEC-003 (LOW)**: `tower-http` `ValidateRequestLayer` as
  defense-in-depth on the console router — manual Origin/Sec-Fetch-Site
  check is the canonical control today; adding the layer needs the
  pending dependency-approval gate.
- **SEC-004 (LOW)**: product-side nonce-uniqueness regression test —
  runtime behavior (fresh `OsRng` nonce) is correct and verified; only
  the test is deferred.
- **Integration regression tests** (`tests/`): fixtures exist
  (`tests/fixtures/`), cross-crate test lane was cancelled at wrap.
- **IPv6 egress**: sandbox network policy treats IPv6 as unhandled;
  verify before non-loopback LAN deployments.
- Dependency CVE status of the pinned lockfile is only verifiable where
  the advisory DB is reachable (`scripts/ci-security.sh` degrades to
  warnings offline).
