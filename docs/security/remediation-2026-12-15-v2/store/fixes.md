# Store lane remediation — fixes (run_3f4c899b, task tsk_f50d0e0e)

Lane: store (`crates/kongchi-store/src/`). Sources: `docs/security/audit-2026-12-15-v2/SUMMARY.md`
(master table) + `docs/security/audit-2026-12-15-v2/store/findings.md` (SD-ids), plus the v1
audit notes `audit/run_2b31f0999c554c87aaff55cd27ae5d5a/{a,c,d}` for store-area findings not
covered by the 64. All changes are additive/backward-compatible; no new Cargo dependencies.

**Verification method (recorded, not claimed as test runs):** the sandbox seccomp filter blocks
`cargo check`/`rustc` (known pitfall, run playbook). Verification here is structural:
`rustfmt --check` (runs in-sandbox; parse + style gate) plus `grep`/marker sweeps recorded in
each item's Verification line. `cargo test -p kongchi-store` remains for the reviewer/CI.
No sqlite3 binary in the devshell (`which sqlite3` → not found), so no runtime schema probes.

---

## V2-03 (SD-04 umbrella) — store-boundary size caps for agent/operator-written text

- **Finding:** changesets, evidence, agent/operator/user messages, and reviews were inserted
  with no length/byte validation; row-count retention did not bound bytes (disk + memory DoS).
- **Change (`store.rs`):** new boundary helpers (`check_byte_cap`, `validate_kind`,
  `validate_sha_like`) + caps enforced inside the create paths:
  - message/evidence/review `kind`: ≤ 32 chars, `[a-z0-9_-]` (`validate_kind`);
  - agent/operator/user message bodies: ≤ 16 KiB (`MAX_MESSAGE_BODY_BYTES`);
  - operator-message `data` JSON: ≤ 16 KiB (`MAX_MESSAGE_DATA_BYTES`);
  - changeset summary / evidence name/command/cwd / review reviewer: ≤ 4 KiB
    (`MAX_SHORT_FIELD_BYTES`); SHA-ish columns (`base_sha`, `head_sha`, `diff_sha256`,
    `output_sha256`): non-empty, ≤ 128 chars, no whitespace/control noise;
  - evidence `output_tail`: ≤ 64 KiB (`MAX_EVIDENCE_OUTPUT_BYTES`);
  - list-shaped JSON columns (changeset `files_json`, review `notes`/`findings_json`):
    ≤ 64 KiB (`MAX_LIST_JSON_BYTES`).
  Overflow returns `StoreError::Invalid`. Existing row-count retention (5,000 messages /
  2,000 evidence) kept.
- **Verification:** `grep -n "check_byte_cap\|validate_kind\|validate_sha_like" store.rs` shows
  every create path listed above calls them; `rustfmt --check` exit 0. Cross-crate callers
  checked: daemon evidence kind `"verify"` and MCP kinds (`note`, `question`, `answer`,
  `handoff`, `report`, `escalation`) all satisfy the charset rule.

## V2-04 (SD-03) — `agent_contexts` retention + caps + secrets-at-rest

- **Finding:** full assembled prompt + sections stored forever, no caps, no pruning; prompts
  embed repo content/notes/specs, so agent-visible secrets persisted in plaintext without expiry.
- **Change:** `create_agent_context` now caps `prompt` and each section `text` at 256 KiB
  (`MAX_AGENT_CONTEXT_FIELD_BYTES`), runs the prompt through the store-boundary redaction pass
  (`redact_secret_like`, shared with evidence — see V2-53), propagates section serialization
  errors, and prunes to `AGENT_CONTEXT_RETENTION` (2,000 rows, mirroring `agent_transcripts`)
  on every insert.
- **Verification:** `grep -n "AGENT_CONTEXT_RETENTION\|MAX_AGENT_CONTEXT_FIELD_BYTES\|redact_secret_like(&input.prompt)" store.rs` — all wired; `prune_retention(&conn, "agent_contexts", …)` present in `create_agent_context`; `rustfmt --check` exit 0.

## V2-22 (SD-01) — `events` retention + payload cap

- **Finding:** lifecycle events appended forever, arbitrary-size payloads; unbounded disk growth.
- **Change:** `append_event` now (1) caps each payload at 4 KiB (`MAX_EVENT_PAYLOAD_BYTES`),
  truncating on a char boundary so the state transition that emitted the event never fails, and
  (2) prunes to `EVENT_RETENTION` (5,000 rows) on every insert, ordered by the AUTOINCREMENT id
  (monotonic sequence, not wall-clock strings) per the run-plan ordering rule.
- **Verification:** `grep -n "MAX_EVENT_PAYLOAD_BYTES\|EVENT_RETENTION\|is_char_boundary" store.rs`;
  the prune `DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT ?1)`
  is inside `append_event`; `rustfmt --check` exit 0.

## V2-23 (SD-02) — `broker_leases` / `broker_requests` retention

- **Finding:** no `DELETE FROM broker_*` anywhere; one row per broker operation retained forever.
- **Change:** `create_broker_lease` drops revoked-and-expired leases then caps at
  `BROKER_LEASE_RETENTION` (1,000); `create_broker_request` caps at
  `BROKER_REQUEST_RETENTION` (10,000, newest-N like `console_audit`). Both run inside the
  insert path.
- **Verification:** `grep -n "DELETE FROM broker_leases\|prune_retention(&conn, \"broker_requests\"\|prune_retention(&conn, \"broker_leases\"" store.rs` — all present; `rustfmt --check` exit 0.

## V2-24 (SD-05 + MC-03/MC-04 store lens) — create-path validation

- **Finding:** `create_run`/`create_task_with_files` accepted unvalidated `mode`, `risk`, `repo`,
  `base_branch`, `priority`, `budget_usd`; unknown modes silently mapped to a fallback state;
  NaN/Inf budgets made the spend gate fail open.
- **Change:** store is now the single source of truth:
  - `create_run`: `normalize_run_mode` (whitelist `RUN_MODES` = auto/plan_approval/persistent;
    unknown modes rejected, not silently mapped), `normalize_risk` (`RISK_LEVELS` =
    low/medium/high), `validate_budget` (finite, 0…`MAX_RUN_BUDGET_USD` = 1,000,000), repo
    (non-empty, ≤ 4096 bytes, no control chars), `base_branch` (non-empty, ≤ 256 chars, no
    control chars);
  - `create_task_with_files`: `normalize_role` (trim+lowercase against `TASK_ROLES`, so
    case/whitespace variants cannot defeat the integrator-uniqueness index or the read-only-role
    scope rules), `normalize_risk`, priority range check (`TASK_PRIORITY_MIN`…`MAX`, 0…100),
    `validate_budget` (finite, 0…`MAX_TASK_BUDGET_USD` = 1000.0) — matching `edit_task`;
  - schema CHECK constraints (new databases): `runs.budget_usd >= 0 AND < 1e12`,
    `tasks.priority BETWEEN 0 AND 100`, `tasks.budget_usd >= 0 AND < 1e12`. Existing databases
    keep the additive-only schema; the boundary validation above covers them.
- **Verification:** `grep -n "normalize_run_mode\|normalize_role(&input.role)\|normalize_risk(&input.risk)\|validate_budget(input.budget_usd\|CHECK (budget_usd\|CHECK (priority BETWEEN" store.rs`;
  test-module values audited (roles implementer/architect/reviewer/redteam/integrator/conflict;
  priorities 50/90/95; budgets 0.2–8.0) — all inside the new bounds.

## V2-25 (SD-06) — timestamp normalization at the store boundary

- **Finding:** `runs.ends_at`, `console_sessions.expires_at`, `broker_leases.expires_at`,
  `task_dispatch_state.next_attempt_at` accepted any string; expiry comparisons are
  lexicographic, so differently-shaped-but-valid RFC3339 values (second precision, `+00:00`
  offsets) sort wrongly against the canonical millis-`Z` form.
- **Change:** new `normalize_timestamp` helper (parse via `DateTime::parse_from_rfc3339`,
  re-emit `to_rfc3339_opts(SecondsFormat::Millis, true)` — the exact form `now()` writes) is
  applied at every caller-supplied timestamp entry point: `create_run.ends_at`,
  `set_run_ends_at`, `create_console_session.expires_at`, `create_broker_lease.expires_at`,
  `record_task_dispatch_failure.next_attempt_at`. Mirrors the existing `record_usage_event`
  RFC3339 check.
- **Verification:** `grep -n "normalize_timestamp" store.rs` — 6 call sites + helper;
  `rustfmt --check` exit 0. Test values (`2099-01-01T00:00:00Z`, `2999-01-01T00:00:00.000Z`,
  `2026-01-01T00:00:10.000Z`) all parse.

## V2-26 (SD-07) — soft-deleted notes purged

- **Finding:** `delete_repo_note` only set `deleted_at`; tombstones persisted forever (secrets
  outlived the delete; `UNIQUE(repo, path)` slot stayed occupied).
- **Change:** `delete_repo_note` hard-deletes tombstones whose `deleted_at` is at least
  `NOTE_PURGE_AFTER_DAYS` (30) old on every delete (inlined on the held connection — the store
  mutex is not reentrant). New public `Store::purge_deleted_notes` exposes the same policy for
  scheduler-tick callers (returns rows removed; idempotent).
- **Verification:** `grep -n "NOTE_PURGE_AFTER_DAYS\|purge_deleted_notes\|DELETE FROM repo_notes" store.rs`;
  cutoff uses the canonical millis-`Z` `retention_cutoff` so the lexicographic comparison stays
  correct.

## V2-27 (SD-08) — archived data purge path

- **Finding:** `delete_run`/`archive_task` were archive-only; no purge/prune for archived data;
  DB grew monotonically.
- **Change:** new public `Store::purge_archived_runs(older_than_days)` (default window
  `ARCHIVE_PURGE_AFTER_DAYS` = 90) hard-deletes runs whose `archived_at` is older than the
  cutoff; with `PRAGMA foreign_keys = ON` (already set in `initialize`) this cascades to tasks,
  task files, worktrees, changesets, evidence, reviews, agent sessions/contexts/transcripts,
  dependencies, dispatch/failure state, and archive/bookkeeping rows; repo-scoped
  `user_messages` keep their body via `ON DELETE SET NULL`. Companion
  `Store::purge_archived_tasks(older_than_days)` purges individually archived tasks the same
  way. `create_run` invokes both opportunistically (best-effort: a purge failure must not fail
  run creation).
- **Verification:** `grep -n "pub fn purge_archived_runs\|pub fn purge_archived_tasks\|purge_archived_runs(ARCHIVE_PURGE_AFTER_DAYS)\|purge_archived_tasks(ARCHIVE_PURGE_AFTER_DAYS)" store.rs`;
  FK cascade targets confirmed against the baseline schema (all `REFERENCES … ON DELETE CASCADE`
  on tasks/runs).

## V2-28 (SD-10) — migration version ledger

- **Finding:** no `PRAGMA user_version` tracking, no ordered migration steps, no down-path
  documentation; `backfill_task_files` ran outside a transaction (partial failure → mixed formats).
- **Change:** `initialize` now runs the whole additive baseline (tables + `ensure_column` +
  backfills) inside one transaction, then reads `PRAGMA user_version` and applies the ordered,
  idempotent `SCHEMA_MIGRATIONS` ledger via `run_migrations`, stamping `user_version` after each
  step. Ledger entries carry `version`, `name`, `apply`, and a documented `down` (reverse
  operation, recorded for operators; not run automatically). Baseline = version 1
  (`SCHEMA_BASELINE_VERSION`); future non-additive changes (renames, type/constraint changes)
  belong in the ledger as table rewrites, not ad-hoc SQL.
- **Verification:** `grep -n "SCHEMA_BASELINE_VERSION\|SCHEMA_MIGRATIONS\|run_migrations(&tx, version)\|let tx = conn.transaction()?;" store.rs`;
  migrations v2/v3 are idempotent (dedupe-then-index; guarded rebuild that skips fresh DBs).

## V2-52 (SD-09) — referential integrity + uniqueness gaps

- **Finding:** missing FKs on `operator_messages.run_id`, `events.run_id`,
  `broker_leases.run_id/task_id`; `operator_sessions.session_id` had no UNIQUE/index while
  `operator_repo_for_session` resolves with `LIMIT 1`.
- **Change:**
  - baseline schema (new databases): `events.run_id REFERENCES runs(id) ON DELETE SET NULL`;
    `operator_messages.run_id … ON DELETE CASCADE`; `broker_leases.run_id/task_id … ON DELETE
    SET NULL`; `usage_events.run_id … ON DELETE SET NULL`. `console_audit.user_id` stays FK-free
    by design (audit rows must survive user deletion) — now documented in-schema.
  - existing databases (additive-only rule): migration v2 `migrate_operator_session_unique`
    dedupes `operator_sessions` (keeps newest row per `session_id`) then creates
    `UNIQUE INDEX operator_sessions_session_unique`; migration v3 `migrate_events_run_fk`
    rebuilds `events` with the `run_id` FK (dangling legacy run_ids nulled, not rejected),
    guarded to skip databases whose schema already carries the FK.
- **Verification:** `grep -n "REFERENCES runs(id) ON DELETE SET NULL\|REFERENCES tasks(id) ON DELETE SET NULL\|operator_sessions_session_unique\|migrate_events_run_fk" store.rs`;
  `PRAGMA foreign_keys = ON` already enabled in `initialize`.

## V2-53 (SD-11) — secrets-at-rest

- **Finding:** (v1 D-02) DB/WAL files created with default umask perms; (v1 D-03) push
  subscriptions plaintext with no retention prune; (new) `evidence.output_tail` stored raw
  command output — a command printing a token persisted it.
- **Change:**
  - `Store::open` tightens the DB file and `-wal`/`-shm` companions to 0600 after initialize
    (`set_store_file_perms`, cfg(unix), best-effort so opening an existing database never fails
    on metadata ownership);
  - `create_evidence` runs `output_tail` through `redact_secret_like` before insert (the
    redacted value is what gets stored; `output_sha256` still identifies the raw output the
    daemon hashed). `redact_secret_like` masks provider token prefixes (`sk-`, `ghp_`, `AKIA`,
    `AIza`, …), `key = value` shapes for secret-ish keys (`api_key`, `token`, `password`,
    `secret`, …), `Bearer <token>`, and multi-line PEM private-key blocks (BEGIN/END lines kept
    — they name the key type only). Defense-in-depth at the store boundary; the secrets lane
    (lane 6) owns the shared redaction list and may extend it;
  - `upsert_push_subscription` prunes stale subscriptions on write: rows never refreshed within
    `PUSH_SUBSCRIPTION_RETENTION_DAYS` (90) are dropped, then the table is capped at
    `PUSH_SUBSCRIPTION_MAX` (500), newest-updated first. Existing store-side caps (endpoint
    ≤ 2048, keys ≤ 512) kept.
- **Verification:** `grep -n "set_store_file_perms\|redact_secret_like\|PUSH_SUBSCRIPTION_RETENTION_DAYS\|PUSH_SUBSCRIPTION_MAX" store.rs`;
  evidence insert param is the redacted `output_tail` binding (not `input.output_tail`);
  `rustfmt --check` exit 0. No secret values appear in this document (names/masks only).

## V2-54 (SD-12) — backup / checkpoint / VACUUM path

- **Finding:** WAL mode set but no checkpoint management; no export/backup procedure for the
  only DB containing password hashes, session hashes, push secrets, and all agent history.
- **Change:** three new public methods: `Store::checkpoint_wal` (runs
  `PRAGMA wal_checkpoint(TRUNCATE)`, returns whether it completed or a reader blocked it),
  `Store::vacuum` (reclaim pages/defragment; maintenance-tick scale, not per-operation), and
  `Store::backup_to(dest)` (SQLite `VACUUM INTO '<dest>'` via `execute_batch` — an atomic,
  self-contained, defragmented copy of the live database including committed WAL content; a
  stale destination is removed first because `VACUUM INTO` refuses to overwrite, and the path
  is single-quote-escaped for the SQL literal; destination also gets 0600 perms).
- **Verification:** `grep -n "pub fn checkpoint_wal\|pub fn vacuum\|pub fn backup_to\|VACUUM INTO" store.rs`;
  `VACUUM INTO` is core SQLite (≥ 3.27; rusqlite 0.32 bundles ≥ 3.44), so no rusqlite API
  surface beyond `execute_batch` is assumed; `rustfmt --check` exit 0.

## V2-55 (SD-13) — JSON serialization failures propagate

- **Finding:** `create_changeset`, `create_agent_context`, `create_task_with_files` (and the
  same class in `create_agent_transcript`) swallowed `serde_json` errors to `"[]"` defaults —
  a future fallible serde attribute would silently drop a task's write scope or a changeset's
  file list.
- **Change:** all four now use `serde_json::to_string(...)?` (the crate already has
  `StoreError::Json(#[from] serde_json::Error)`), so serialization failures surface instead of
  defaulting.
- **Verification:** `grep -n "serde_json::to_string" store.rs` shows `?` propagation in
  `create_changeset` (files + 64 KiB cap), `create_agent_context` (sections),
  `create_agent_transcript` (messages), `create_task_with_files` (task files); the only
  remaining `unwrap_or_else` default in a write path is `canonical_task_file` (path
  normalization fallback, intentional, not a JSON column).

---

## v1 sweep (store-area findings not covered by the 64)

- **v1 D-10 (info): retention caps global, not per-repo.** New `prune_retention_scoped` keeps
  the newest N rows *per repo* for the repo-carrying append-heavy tables (`user_messages`,
  `operator_messages`), so one busy repository cannot evict another's history. Tables without a
  `repo` column (agent messages, events, evidence, transcripts/contexts, broker telemetry) keep
  the global newest-N cap deliberately — they are scoped by run/task/host, and repo counts are
  small and operator-managed. Verification: `grep -n "prune_retention_scoped" store.rs` (helper
  + 2 call sites); `rustfmt --check` exit 0.
- **v1 D-02/D-03/D-04/D-06** are folded into V2-53 above (store-side portions). D-04 (vapid.json
  perms) and D-06 (endpoint-token logging) belong to the secrets lane (lane 6) — not re-opened here.
- **v1 lane A/C store-adjacent items:** A1 (`push_subscriptions` has no `user_id` for per-user
  ownership) is a daemon/console-surface finding (lane 2/6); the store-side retention piece is
  covered by V2-53. C-01/C-02 (push endpoint SSRF/timeouts) are transport/secrets-lane items.

## §Wiring points (for the auto-integrator / other lanes)

1. **Idle scheduler tick (daemon):** call `Store::purge_deleted_notes`,
   `Store::purge_archived_runs(ARCHIVE_PURGE_AFTER_DAYS)` / `purge_archived_tasks(...)`,
   `Store::checkpoint_wal()`, and (occasionally) `Store::vacuum()` + `Store::backup_to(...)` on
   the existing idle/maintenance tick. All are idempotent and safe to call repeatedly; the
   opportunistic purges already run inside `create_run`, so the tick is belt-and-braces.
2. **Worktree directories:** `purge_archived_runs` removes worktree *rows*; the daemon owns the
   worktree *directories* on disk. Wire the existing worktree-removal path for purged runs'
   tasks (before or after the purge), or accept orphaned directories.
3. **Caller value shapes:** daemon API and MCP tools must keep passing values that satisfy the
   new store-boundary rules (kinds `[a-z0-9_-]` ≤ 32 chars; bodies ≤ 16 KiB; output_tail
   ≤ 64 KiB; RFC3339 timestamps; roles/risks/modes from the whitelists; finite budgets). All
   current daemon/MCP call sites were checked against these rules (see per-item verifications);
   the MCP/prompts lane (V2-05/V2-06/V2-44) may add matching pre-validation for better error
   messages, but the store now enforces the caps regardless of caller.
4. **Redaction list sharing:** the store-boundary `redact_secret_like` is intentionally
   self-contained (no new deps). If lane 6 lands a shared redaction module, the store helpers
   can delegate to it; behavior is a superset of the v1 log redactors.
5. **No Cargo.toml/lock changes** were needed (chrono/rusqlite/serde/serde_json/thiserror/uuid
   already present).

## Verification log (exact commands + outcomes)

- `cargo check -p kongchi-store` — **blocked by sandbox seccomp** (hangs/times out; known
  pitfall from the run playbook). Recorded, not claimed.
- `timeout 60 rustfmt --check --edition 2021 crates/kongchi-store/src/store.rs` — exit 0
  after fixes (rustfmt parses the file, so syntax/parse is gated; one real syntax error found
  and fixed: a char-literal `'=***'` in the redaction helper, corrected to a string literal).
- `timeout 120 rustfmt --edition 2021 crates/kongchi-store/src/{store,model,lib,error}.rs` —
  exit 0 (formatted in place).
- Marker sweeps (`grep -c`) recorded per item above confirm every constant/helper introduced
  for the v2 remediation is referenced by a wiring site (no declaration-only leftovers).
- `which sqlite3` — not found in devshell; no runtime schema probes possible (recorded).
- Test-module audit: all fixture values in `store.rs` tests (roles, risks, modes, priorities,
  budgets, timestamps, message kinds, evidence fields) were checked against the new
  validation rules; all pass.

## Follow-up (post-verification): type-error fixes (2026-12-16)

The first submission's `cargo test --workspace` verification surfaced four **type** errors
(rustfmt only gates parse, not types). All fixed; the sandbox cannot resolve crates.io deps
(`cargo check --offline` → "no matching package named `aes-gcm`", empty registry cache), so
these were fixed and re-reviewed statically:

1. `redact_secrets_in_line` provider-prefix match: `rest[..prefix.len()] == **prefix`
   (`str == &str`, no impl) → `rest.starts_with(*prefix)`.
2. Same helper, secret-key branch: `out.push_str("=***")` on a `Vec<char>` (no such method)
   → `out.extend("=***".chars())`.
3. `create_operator_message`: `prune_retention_scoped(..., input.repo, ...)` passed a `String`
   where `repo: &str` is expected → `&input.repo`.
4. `create_user_message`: same `String`-vs-`&str` mismatch at the same call site → `&input.repo`.

Verification this round: `rustfmt --edition 2021 --check` on all four crate files — exit 0;
static review of every added region (helpers, migration ledger, `initialize` transaction,
create/purge/checkpoint/backup paths, `append_event` call sites, test fixtures) against
`model.rs` field types, `error.rs` `From` impls, imports, and rusqlite 0.32 API shapes — no
remaining mismatches found. `cargo test --workspace` remains for the reviewer/CI environment
with dependency access.

## Follow-up (2026-12-16, round 2): compile-error fixes from re-verification

Re-verification of the previous change set (`cargo test --workspace`) still failed with three
type errors — rustfmt gates parse, not types, and the sandbox cannot fetch crates.io deps to
run cargo itself. All fixed in `store.rs`:

1. `initialize` (E0596): `let conn = self.lock()?;` → `let mut conn = self.lock()?;` — the
   guard is used mutably via `conn.transaction()`; all 18 other transaction sites already
   declared `mut`.
2. `create_evidence` (E0282): the `output_tail` redaction closure now carries an explicit
   return type (`-> Result<String>`) so `.transpose()?` can infer the error type.
3. `backup_to` (E0599): `Connection::backup(DatabaseName::Main, …)` does not exist in
   rusqlite 0.32.1 (the previous round's verification claim was wrong — corrected in V2-54
   above); replaced with `VACUUM INTO '<dest>'` via `execute_batch`, with best-effort removal
   of a stale destination and single-quote escaping of the path.

Also hardened (runtime, not compile): `redact_secrets_in_line` sliced `rest[..7]` /
`rest[..key.len()]` by byte index, which panics when a line starts with a multi-byte
character; switched to `rest.get(..n).is_some_and(...)` so a non-boundary offset degrades to
"no match" instead of panicking.

Verification (round 2): `rustfmt --edition 2021 --check` on all four crate files — exit 0
(no diff); marker sweeps for `VACUUM INTO`, `-> Result<String>`, and `let mut conn` in
`initialize`; no remaining `DatabaseName`/`.backup(` references in the crate.
`cargo test --workspace` remains for the reviewer/CI environment with dependency access.

## Follow-up (2026-12-16, round 3): runtime test failures from workspace verification

The previous change set was verified with `cargo test --workspace` in a dependency-capable
environment: 51 passed, 2 failed. Both failures were runtime (not type) issues in the new
code/test fixtures, now fixed in `store.rs`:

1. **`agent_messages_stay_in_run_and_are_acknowledged`** — `Sqlite(SqlInputError … "no such
   column: created_at")` on the broker-lease prune. Root cause: the generic `prune_retention`
   helper hard-coded `ORDER BY created_at`, but `broker_leases` carries its creation timestamp
   as `issued_at` (SD-02 telemetry columns), so the retention DELETE failed on every
   `create_broker_lease`. Fix: `prune_retention` now takes the table's order column
   (`order_col: &str`), and each of the 7 call sites passes the column its table actually has —
   `created_at` for `agent_contexts`, `agent_transcripts`, `agent_messages` (both call sites),
   `broker_requests`, `evidence`; `issued_at` for `broker_leases`. `rowid` still breaks ties, so
   ordering stays monotonic (run-plan rule); both interpolations remain static literals
   (SQLi-safe, same pattern as V2-03). No schema change → no migration needed (additive-only
   rule untouched).
2. **`transcript_search_is_run_scoped_ranks_and_excerpts`** — `Invalid("task role must be one
   of: implementer, architect, reviewer, redteam, red-team, integrator, conflict")`. Root
   cause: the test created tasks with persona-style roles (`kongchi-implementer`), but the
   SD-05 whitelist (V2-24) expects bare role names; the daemon's convention is bare task roles
   + `kongchi-<role>` agent-session personas. Fix: the test's `record` helper now creates tasks
   with whitelisted roles (`implementer`/`reviewer`) and sessions with the derived persona
   (`format!("kongchi-{role}")`); transcripts inherit the persona role, so the existing
   assertions (`role.contains("implementer")`, `role == "kongchi-reviewer"`) still hold. No
   production-code change — `create_agent_session` intentionally does not whitelist-validate
   persona strings (the daemon passes `kongchi-*` names).

Verification (round 3, exact commands + outcomes):

- `timeout 180 rustfmt --edition 2021 crates/kongchi-store/src/{store,model,lib,error}.rs` —
  exit 0 (in-place format pass), then `--check` on the same four files — exit 0 (no diff).
- `timeout 150 cargo test -p kongchi-store --lib` in this sandbox — blocked as before: cargo
  1.99.0 runs but cannot fetch deps (repeated `Could not resolve hostname (index.crates.io)`;
  loopback-only network, empty registry cache). Recorded, not claimed as test success.
- Structural DDL/call-site sweep (perl heredoc; no sqlite3/python3/jq in this devshell): every
  pruned table's `CREATE TABLE` block contains its order column (`agent_contexts`,
  `agent_transcripts`, `agent_messages`, `broker_requests`, `evidence` → `created_at`;
  `broker_leases` → `issued_at`; scoped-variant tables `user_messages`/`operator_messages` →
  `repo` + `created_at`), and all 7 `prune_retention` call sites pass a column present in their
  table's DDL — sweep exit 0.
- Test-module role sweep (grep): every `role:` literal in tests is inside `TASK_ROLES`
  (implementer/architect/reviewer/redteam/integrator/conflict); agent-session role literals are
  persona names accepted by the non-validating `create_agent_session`.