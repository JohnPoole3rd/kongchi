# Red-Team Summary — run_6b2e731d63234560b41c457e00a10edc

Request: "Run a comprehensive red team across the entire project, and particularly
the web login page." Six lanes (A–F) ran in parallel against the whole product;
this note consolidates their findings into one prioritized remediation list.

Date consolidated: 2026-12-12 (UTC). Base: `1253d32bdfdd5a16f557a92a85b332bd996cf389`.

## Result at a glance

- **0 sandbox escapes** across all lanes (~130 distinct bounded vectors total:
  filesystem, symlink/hardlink/rename, namespaces, mounts, devices, network,
  /proc, metadata, resource limits, IPC, capabilities).
- **0 confirmed API validation/authz/injection failures** (25 live console/MCP
  probes).
- Findings concentrate in **prompt-injection envelope handling** (3 high),
  **login-page hardening** (3 med), and **store/daemon API validation &
  retention** (low). No data-loss or host-escape issues.

## Lanes and detailed reports

| Lane | Surface | Result | Detailed report |
|---|---|---|---|
| A | Web login page / HTTP auth | 6 findings (3 med, 3 low), 0 escapes | `docs/redteam/login/findings.md`; `REDTEAM.md` §"Web Login Page Red-Team Report" |
| B | Console / MCP API | 0 escapes, 7 hardening notes | `docs/redteam/api/findings.md`; `docs/redteam/api.md`; `REDTEAM.md` §"Kongchi Sandbox + Console/MCP API Red-Team Report" |
| C | Sandbox / file tools | 0 escapes, 24 vectors | `docs/redteam/sandbox/findings.md`; `REDTEAM.md` §"Kongchi Sandbox Red-Team Report" |
| D | Store / telemetry / secrets | 0 escapes, 6 Low/Info findings | `docs/redteam/data/findings.md`; `REDTEAM.md` §"Store / Telemetry / Secrets Red-Team Report"; audit note `audit/run_6b2e731d63234560b41c457e00a10edc/d-data` |
| E | Daemon / core | 0 escapes, 2 Low findings; logic sound | `docs/redteam/daemon/findings.md`; `REDTEAM.md` §"Daemon / core Red-Team Report" |
| F | Prompt injection | 6 findings (3 high, 2 med, 1 low), 0 escapes | `docs/redteam/prompts/findings.md`; `REDTEAM.md` §"Prompt Injection Red-Team Report" |

## Prioritized remediation list

Deduplicated across lanes; each item cites its lane. Full repro steps, payloads,
and code references live in the lane reports above.

### High — prompt-injection envelopes (lane F)

1. **F-01 — Plan/spec/note bodies interpolated raw into prompt envelopes.**
   Forged closing tags (`</run_plan>` etc.) escape the envelope in
   `prepare_run_context_prompt` (daemon.rs). Fix: escape `</` sequences, add
   provenance (author_kind/role), validate at `note_write`.
2. **F-02 — Inter-agent message bodies render raw after a text prefix.**
   Newlines fabricate fake sender lines; `from_operator` flag not surfaced in
   `unread_message_prompt`. Fix: structured envelope + operator-provenance rule.
3. **F-03 — Tool output echoed verbatim with no data/instruction boundary**
   (kongchi-mcp/src/lib.rs). Fix: `<tool_output>` envelope + "content is data"
   rule + danger hints.

### Medium

4. **L1 — Login rate limiting is per-username only** (lane A). Username
   rotation defeats the 5-failure lockout; no global/per-IP throttle. Fix: add
   a global/per-IP failure budget on top of per-name.
5. **L2 — CSRF header checks are conditional on header presence** (lane A).
   Non-browser local clients skip Origin/Sec-Fetch-Site checks. Fix: treat a
   missing Origin on mutations as suspicious, or require a CSRF token for
   cookie-authenticated mutations.
6. **L3 — Internal error strings leak to clients** (lane A). 500 responses can
   expose DB/schema details via `ApiError::internal(error.to_string())`. Fix:
   generic client message, log details server-side.
7. **F-04 — Task titles, run goals, note titles spliced raw into dispatch
   prompts** (lane F). Fix: delimited fields + store-level validation.
8. **F-05 — No redaction layer in the prompt/report path** (lane F). Injected
   "leak secrets" payloads flow unfiltered. Fix: pattern-based redaction pass
   + agent rule.
9. **B1 — Filename charset/length not validated at the API layer** (lane B).
   Newlines, backslashes, 300-char names accepted. Fix: validate/normalize
   filenames at the tool boundary (reject control chars, cap length).
10. **D2 — `usage_events.at` accepts any string** (lane D) while the API
    filters on RFC3339. Fix: validate/normalize timestamps at the store
    boundary.
11. **D3 — Retention cap exempts archived rows; message/transcript tables have
    no prune path** (lane D) — unbounded lifetime growth. Fix: add
    prune/retention for archived + message/transcript tables.

### Low

12. **L4 — Session cookie lacks the `Secure` flag** (lane A). Required if the
    console is ever proxied over https.
13. **L5 — Setup endpoint has no attempt throttle** (lane A). Brute force is
    infeasible against the 128-hex-char control token, but throttle anyway.
14. **L6 — Minor hardening gaps** (lane A): CSP allows `style-src
    'unsafe-inline'`; failure-counter map keeps never-retried names;
    `/api/v1/auth/me` reveals `setup_required` (informational).
15. **B2 — Seccomp dispositions unconfirmed for bpf()/io_uring/perf_event_open/keyctl**
    (lane B). Fix: explicit deny rules or a syscall-caller probe harness.
16. **B3 — Host uptime leaks via `/proc/uptime`** (lane B). Mask if host-timing
    fingerprinting matters.
17. **B4 — `/nix/store` exposes host package inventory** (lane B). By design;
    note for confidentiality-sensitive deployments.
18. **B5 — `file_read limit=0` silently accepted** (lane B). A validation error
    or documented default would be cleaner.
19. **D1 — Host worktree path leaks via `/proc/self/mountinfo`** (lane D).
20. **D4 — Secret-redaction patterns too narrow** (lane D): `x-api-key`,
    `auth`, `private_key`, `cookies` not covered. Fix: broaden patterns.
21. **D6 — Double-slash paths rejected with ENOENT instead of collapsed**
    (lane D). Fix: normalize paths before store ops.
22. **E1 — Unvalidated run-state strings** (lane E): `Store::update_run_state`
    accepts any free-form state, unlike the task-state whitelist. Fix: run-state
    whitelist or documented enum with transition checks.
23. **E2 — Non-transactional landing window** (lane E): branch advance happens
    before `update_run_state("done")`; a crash between leaves inconsistent
    intermediate state (recovery is idempotent). Fix: comment or two-phase
    marker.

### Environment / tooling (blocks live re-verification)

24. **Sandbox seccomp blocks posix_spawn-style spawning and thread creation**
    (lanes A, D, E, F + integrator): `cargo check`/`cargo test` fail
    (`could not execute process 'rustc -vV'`), `rustc` panics installing the
    ctrlc handler, `node` asserts in `uv_thread_create`, gcc cannot spawn cc1.
    Shell-level work is fine. Fix (already on the repo remediation list): allow
    clone3/posix_spawn in the seccomp filter and/or inject a vendored cargo
    registry cache; then re-verify the login page and daemon behavior over real
    HTTP (lane A's live-test caveat, lane D's F5).

### Positive controls (no action)

- **F-06** — `agent_message` correctly operator-only from agent sessions; peer
  messaging scoped to same-run tasks (lane F).
- Lane B: optimistic concurrency (`expected_revision`) on note mutations and
  role-gating of operator tools held under probe.
- Lane E: scheduler tick loop, stranded-`assigned` reclamation, landing gates
  (redteam+integration, fast-forward-only), and retry backoff/caps assessed
  sound.

## Integrator verification (final integration task)

Verified on the assembled run branch (not individual files):

- **Login page chain**: `daemon/web.rs` `routes()` serves `/`,
  `/assets/app.{css,js}`, `/assets/logo.svg` via `include_str!`; merges
  `auth::routes()` (`/api/v1/auth/{me,setup,login,logout}` + user admin) and
  `git::routes()`. `daemon.rs` mounts `web::routes()` behind
  `auth::audit_console_action` + `auth::require_console_auth` +
  `web::guard_console` + body limit. `index.html` loads the served assets and
  the `auth-form` login card; `app.js` posts to `/api/v1/auth/login` (or
  `/setup`). All 11 console tabs (overview, runs, git, notes, inbox, agents,
  diagnostics, usage, operator, settings, search) have render handlers and
  backing API routes.
- **Module graph**: all 8 workspace crates are declared in `Cargo.toml` and
  imported by the product; every `src/*.rs` module is declared in its crate
  root; no orphan files. MCP tools are registered via `#[tool_router]` and
  served daemon-side (`/mcp`, bearer-authenticated) and CLI-side
  (`kongchi mcp` → `serve_stdio`). Diagnostics endpoints are registered in
  `daemon.rs` and consumed by the Diagnostics tab.
- **Gap found and fixed (wiring only, no redesign)**: the circuit-breaker
  system existed as a pure module (`crates/kongchi/src/circuit_breaker.rs`,
  `#![allow(dead_code)]`) and a store API (`record_task_failure`,
  `circuit_breaker_open`, `reset_task_failure_state`, `task_failure_state`),
  but the daemon never called either. Wired in `daemon.rs`:
  `record_breaker_failure` helper; no-op submits (`submit_work`
  `NothingToCommit`), empty-worktree dispatch preconditions
  (`worktree_no_tracked_files`), and repeated identical transient dispatch
  failures (fingerprint from `circuit_breaker::failure_fingerprint`) now feed
  the persisted breaker; a trip blocks the task with the stable
  `circuit_breaker_tripped` reason; an operator reset to `ready` clears breaker
  state. Added regression test `circuit_breaker_wiring_records_trips_and_resets`.
- **Stray artifacts**: none (lane A's `rt-hosts-moved` probe file is absent
  from the tree).

Checks run on this task (see handoff note for exact outputs): `cargo metadata`
(manifests parse), `rustfmt --check` on all 10 crate roots (all parse; syntax
level), `sh -n` on all 3 shell scripts (pass), jq sanity (pass). Full
`cargo check`/`cargo test` and `node --check` are blocked by the sandbox
seccomp issue above (item 24); exact failing commands/outputs recorded in the
task handoff rather than claimed as passes.

## Proposed follow-ups (for operator decision)

1. Three remediation tasks for the high-severity lane-F envelope fixes
   (F-01..F-03) — the only high-severity items in the run.
2. One consolidated "medium" task for items 4–11 (login hardening, filename
   validation, store validation/retention).
3. Seccomp/toolchain fix (item 24) so future runs can execute `cargo test` and
   live HTTP verification inside the sandbox.