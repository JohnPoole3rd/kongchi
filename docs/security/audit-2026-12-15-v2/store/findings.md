# Store/DB audit — v2 (lane 3: store-db)

Run `run_05a98dab67d94aaa80a1e8434101f551`, task `tsk_78bb5f727a1948a1a0758caed351c6c4`.
Base: `02cfb91` (worktree snapshot of run branch). Scope: `crates/kongchi-store/src/`
(store.rs 11,458 lines, model.rs, lib.rs, error.rs) + embedded schema/migration logic.
Docs-only lane; no product code changed.

**Dedup basis:** v1 notes `audit/run_2b31f0999c554c87aaff55cd27ae5d5a/{a,b,c,d}` and
`docs/security/2026-12-15/SUMMARY.md`. The run plan's `docs/security/remediation-2026-12-15/`
directory does **not exist** in this worktree (verified: `find /work -type d -name
"*migration*"` and grep for "remediation-2026-12-15" both empty), so in-flight remediation
could not be cross-checked; items below were verified against the current code instead and
are marked where they overlap v1 findings that may already be fixed in flight.

**Method:** structural analysis per run playbook (seccomp blocks cargo/rustc/nix/node):
grep/awk/sed over store.rs + schema reads + cross-references into `crates/kongchi/src/commands/daemon*`
and `crates/kongchi-mcp/src/`. Key commands recorded in the verification log at the end.
No SQLite CLI probing was possible (no sqlite3 binary in devshell; `Store::open_in_memory`
tests are the only runtime path and they are compile-blocked here).

---

## Findings

### SD-01 — `events` table: no retention cap, no payload size cap (low)

- **Evidence:** schema `store.rs:682-690` (`events(id, run_id, event_type, payload, created_at)`,
  no indexes beyond `events_run_idx`); writer `append_event` `store.rs:7406-7421` —
  `payload` is arbitrary `serde_json::Value` serialized with no length check; call sites
  `store.rs:2193` (task edit) and `store.rs:5761` (state transitions). Contrast:
  `usage_events` is pruned to 2,000 rows with a 4 KiB payload cap (`store.rs:56`,
  `MAX_TELEMETRY_EVENT_BYTES`, enforced at `store.rs:4786-4790` and pruned at
  `store.rs:4823-4840`).
- **Attack scenario:** every run/task lifecycle event appends a row forever; agents that
  drive many state transitions (retries, edits, reviews) accumulate unbounded rows and
  unbounded payload bytes. On a long-lived persistent deployment this exhausts disk
  (DoS) and slows every `events_run_idx` scan.
- **Recommended fix:** prune `events` count-based on insert (same `prune_retention` helper
  pattern, `store.rs:4117-4129`) and cap `payload` bytes at the `append_event` boundary
  (e.g. 4 KiB, mirroring telemetry).

### SD-02 — `broker_leases` / `broker_requests`: no retention pruning (low)

- **Evidence:** schema `store.rs:632-654`; writers `create_broker_lease` `store.rs:4638-4656`
  and `create_broker_request` `store.rs:4694-4712`. No `DELETE FROM broker_*` anywhere in
  store.rs (grep-verified). Note: `create_broker_lease` currently has no non-test callers
  (grep across `crates/`), so growth depends on which surfaces start using them.
- **Attack scenario:** one row per broker operation, retained forever; a busy broker or a
  caller in a hot loop grows the DB without bound. Same disk-exhaustion class as SD-01.
- **Recommended fix:** count-based prune on insert (leases: also drop expired-and-revoked
  rows; requests: newest-N like `console_audit`'s 10,000 cap, `store.rs:3925-3931`).

### SD-03 — `agent_contexts` keeps full prompt text forever; no size caps (medium)

- **Evidence:** schema `store.rs:442-456` (`prompt TEXT NOT NULL`, `sections_json TEXT NOT NULL`);
  writer `create_agent_context` `store.rs:2535-2572` — no `prune_retention` call, no byte cap
  on `prompt`/`sections` (only `bytes`/`estimated_tokens` metadata clamped at `min(i64::MAX)`).
  Contrast: `agent_transcripts` — same lifecycle data — is pruned to 2,000 rows
  (`store.rs:2641`, `AGENT_TRANSCRIPT_RETENTION` `store.rs:64`).
- **Attack scenario:** two compounding problems. (1) Retention/DoS: every dispatch (and every
  retry) stores the full assembled prompt — the largest text column in the schema — with no
  cap and no pruning; repeated dispatches of large repos grow the DB without bound.
  (2) Secrets-at-rest: prompts embed repo content, notes, and task specs, so any secret an
  agent has seen is persisted in plaintext in the DB with no expiry, unlike transcripts which
  at least age out.
- **Recommended fix:** prune `agent_contexts` alongside transcripts (or cap total prompt
  bytes per task), and apply the redaction pass used for logs before storing `prompt`
  (or document the accepted risk). Cross-lane: redaction list gaps are lane 6 (secrets) /
  v1 D-05.

### SD-04 — Agent/operator-written text has no store-boundary size caps (medium)

- **Evidence (all in store.rs, no length/byte validation at insert):**
  - `create_changeset` `store.rs:5300-5358`: `summary`, `base_sha`, `head_sha`,
    `diff_sha256` inserted as given.
  - `create_evidence` `store.rs:5416-5456`: `name`, `command`, `cwd`, `output_tail` as given
    (daemon API handler `daemon.rs:3270-3283` also passes `input.output_tail` through; only
    image-evidence data URLs get an 8 MiB check, `daemon.rs:3267-3269`).
  - `create_agent_message` `store.rs:4130-4163`: `kind`, `body` uncapped.
  - `create_operator_message` `store.rs:4220-4246`: `kind`, `body`, `data` uncapped.
  - `create_user_message` `store.rs:4351-4374`: `title`, `body` uncapped.
  - `record_review` `store.rs:5490-5530`: `notes`, `findings_json` uncapped.
  Contrast with the caps that do exist: notes 8 KiB (`store.rs:25`), playbook 16 KiB
  (`store.rs:31`), telemetry 4 KiB (`store.rs:56`), task scope 8 KiB (`store.rs:49`).
- **Attack scenario:** a runaway or adversarial agent/tool writes multi-megabyte bodies
  (`output_tail`, message bodies, review notes). Row-count retention (5,000 messages /
  2,000 evidence rows) does not bound bytes, so the DB and the read-back path
  (`list_*` load whole rows into memory) grow without bound — disk and memory DoS.
  v1 B-06 flagged the MCP `agent_message` tool caps; this is the same class at the store
  write boundary, which is the last line of defense for every caller (daemon API, MCP,
  tests).
- **Recommended fix:** enforce length caps at the store insert boundary (kind ≤ 32 chars
  `[a-z0-9_-]`, body ≤ 16 KiB matching `Messaging::send`, summary/name/command ≤ 4 KiB,
  output_tail ≤ 64 KiB) returning `StoreError::Invalid` on overflow.

### SD-05 — Create-path validation is weaker than edit-path; role/risk/budget unvalidated (low)

- **Evidence:**
  - `create_run` `store.rs:886-964`: validates `goal` (≤600 chars, control chars) and
    `base_sha`, but `risk`, `budget_usd`, `repo`, `base_branch` are inserted unvalidated
    (SQLite REAL accepts NaN/Inf; no CHECK constraints on `runs.state/mode/risk`).
    Unknown `mode` silently maps to state `plan_review` (`store.rs:903-908`) instead of
    erroring.
  - `create_task_with_files` `store.rs:1476-1556`: validates title/run-state only; `role`,
    `risk`, `priority`, `budget_usd` inserted as given (contrast `edit_task`
    `store.rs:2013-2064`, which validates budget finiteness/range and priority bounds).
  - Logic keyed on exact role strings: unique index `tasks_integrator_unique … WHERE role =
    'integrator'` (`store.rs:320-321`) and read-only-role scope exemption
    `matches!(role, "architect"|"reviewer"|"redteam"|"red-team")` (`store.rs:1516-1523`).
- **Attack scenario:** callers that bypass the daemon API (MCP `run_create`/`task_create`
  validate some fields but not task `risk`, and never priority ranges — `kongchi-mcp/
  src/lib.rs:2336-2360`) can store case/whitespace variants (`"Integrator "`, `"REVIEWER"`)
  that silently defeat the integrator-uniqueness index and the read-only scope rules, and
  NaN/Inf budgets that make the spend gate (`spent_usd >= budget_usd`, `daemon.rs:1347`)
  fail open (NaN comparisons are always false → budget enforcement never trips).
- **Recommended fix:** normalize + whitelist `role`/`risk` and range-check `priority`/
  `budget_usd` inside the store (single source of truth, not per-caller); add CHECK
  constraints (`budget_usd >= 0`, `priority BETWEEN 0 AND 100`) to the schema.

### SD-06 — Timestamp formats accepted as arbitrary strings; expiry comparisons are lexicographic (low)

- **Evidence:** `now()` is RFC3339 UTC with millis and `Z` (`store.rs:6923-6942`), but these
  store entry points accept any string from callers: `runs.ends_at` (`store.rs:929-934`),
  `console_sessions.expires_at` (`create_console_session` `store.rs:3847-3866`),
  `broker_leases.expires_at` (`store.rs:4638-4656`), `task_dispatch_state.next_attempt_at`
  (`record_task_dispatch_failure` `store.rs:1822-1864`). Comparisons are plain string
  ordering: `store.rs:3856` (`expires_at <= now`), `store.rs:3875` (`expires_at > now`),
  `task_dispatch_due` `store.rs:1904-1916` (`next <= at`). Contrast `record_usage_event`,
  which *does* enforce `parse_from_rfc3339` (`store.rs:4762-4768`).
- **Attack scenario:** a caller writing a valid-but-differently-shaped RFC3339 value
  (second precision `"…T21:00:00Z"`, or offset form `"…T21:00:00+00:00"`) compares wrongly
  against millis-`Z` values: `'Z' (0x5A)` and `'+' (0x2B)` vs `'.' (0x2E)` — a second-
  precision deadline sorts *after* a millis deadline in the same second (session/lease can
  live ~0.5 s past intended expiry), and an offset-form value sorts *before* it (premature
  expiry). Today's daemon callers happen to use the millis-`Z` form (`auth.rs:650-653`,
  `daemon.rs:5846-5848`), so this is a latent drift bug for any new caller (e.g. an MCP or
  future surface), not a live exploit.
- **Recommended fix:** normalize/validate all caller-supplied timestamps at the store
  boundary (`parse_from_rfc3339` + re-emit via `to_rfc3339_opts(SecondsFormat::Millis, true)`),
  mirroring the usage-event check.

### SD-07 — Soft-deleted notes are never purged (low)

- **Evidence:** `delete_repo_note` `store.rs:6363-6397` only sets `deleted_at`
  (`UPDATE repo_notes SET deleted_at = …`); the only hard delete is on path reuse in
  `move_repo_note` (`store.rs:6343`, `DELETE FROM repo_notes … deleted_at IS NOT NULL`).
  No TTL purge exists (grep-verified).
- **Attack scenario:** deleted notes — which may contain secrets (notes are a known
  secret-carrier surface, v1 D-03/D-05) — persist in the DB file indefinitely and keep
  occupying the `UNIQUE(repo, path)` slot (`store.rs:724`), so a later note at the same
  path resurrects rather than replaces. Forensic/privacy exposure outlives the delete;
  disk usage grows with note churn.
- **Recommended fix:** add a purge step (hard-delete or tombstone-strip rows with
  `deleted_at` older than N days) on write or on a scheduled tick; document retention.

### SD-08 — Archived data is never purged; no hard-delete path at all (low)

- **Evidence:** `delete_run` `store.rs:1129-1137` only calls `archive_run` (inserts into
  `archived_runs`, keeps the run row); `archive_task` `store.rs:1266-1324` likewise. No
  purge/prune function for archived runs/tasks exists (grep-verified). `usage_events`
  pruning explicitly exempts rows of archived runs (`store.rs:4823-4840`), freezing their
  history beyond the retention cap.
- **Attack scenario:** over months, every run's tasks, changesets (with `files_json`),
  reviews (with `notes`/`findings_json`), notes, worktrees, and merge conflicts accumulate
  forever — the DB grows monotonically regardless of activity, compounding SD-01/02/04.
  There is also no operator-facing way to actually shrink the store.
- **Recommended fix:** add a purge policy for archived runs older than N days (cascade via
  existing FKs, or an explicit `purge_archived_run`), or document unbounded retention as
  intended. Related to v1 D-10 (global-not-per-repo caps) but distinct: that item is about
  cap *scope*; this is the absence of any purge for archived data.

### SD-09 — Referential-integrity and uniqueness gaps in the schema (info)

- **Evidence (schema, store.rs):** no FK constraints on several reference columns:
  `operator_messages.run_id` (`store.rs:538`), `user_messages.run_id`/`task_id`
  (`store.rs:555-557`), `events.run_id` (`store.rs:684`), `broker_leases.run_id`/`task_id`
  (`store.rs:634-635`), `merge_conflicts.run_id`/`resolution_task_id` (`store.rs:618-619`),
  `console_audit.user_id` (`store.rs:602`, plausibly deliberate for audit survival).
  Also `operator_sessions.session_id` (`store.rs:768`) has no UNIQUE constraint and no
  index, while `operator_repo_for_session` (`store.rs:6800-6806`) resolves sessions with
  `LIMIT 1` — duplicate ids across repos would resolve arbitrarily.
- **Impact:** low today because runs/tasks are archive-only (SD-08), so orphans cannot
  actually be created; but nothing in the schema enforces integrity if a hard-delete path
  is added later, and the session-id gap is a live (if unlikely) ambiguity.
- **Recommended fix:** add FKs (or a comment documenting deliberate exemptions), and
  `UNIQUE` + index on `operator_sessions.session_id`.

### SD-10 — Migration strategy has no version ledger or down-path (low)

- **Evidence:** `initialize` `store.rs:831-880` relies on `CREATE TABLE IF NOT EXISTS` +
  `ensure_column` (`store.rs:6945-6957`, additive `ALTER TABLE … ADD COLUMN` only) +
  `backfill_task_files` (`store.rs:7579-7604`). No `PRAGMA user_version` tracking, no
  ordered migration steps, no down-paths, and no mechanism for *non-additive* changes
  (renames, type changes, constraint adds/drops) — those would require ad-hoc table
  rewrites with no recorded state. `backfill_task_files` also runs outside a transaction
  (idempotent by design, but a partial failure leaves mixed formats).
- **Impact:** schema drift risk across long-lived deployments; a future destructive change
  (e.g. tightening a column) has no tracked migration path. This is the "migration safety"
  lens item that is *not* covered by v1 (v1 D-03 touched retention, not migrations).
- **Recommended fix:** introduce `PRAGMA user_version` + an ordered, idempotent migration
  list; wrap the backfill in the same transaction as the column additions.

### SD-11 — Secrets-at-rest verification (info; dedup vs v1 D-02/D-03/D-04/D-06)

- **Still present at base (verified in current code, not just v1 claims):**
  - `push_subscriptions.p256dh`/`auth` stored plaintext (`store.rs:772-778`,
    `upsert_push_subscription` `store.rs:6823-6874`) — v1 D-03 (plaintext + no retention
    prune); store-side caps do exist (endpoint ≤ 2048, keys ≤ 512, `store.rs:6829-6848`).
  - `Store::open` (`store.rs:810-821`) creates the DB/WAL files with default umask perms —
    v1 D-02 (0600/0700 recommended); unchanged at base.
  - **New angle (not in v1):** `evidence.output_tail` (`store.rs:5439`) stores raw command
    output plaintext — redaction is applied to logs, not to DB rows; a command that prints
    a token persists it in the store (retention-limited to 2,000 rows, `store.rs:5451`,
    but plaintext until then).
- **Recommended fix:** fold into the v1 store-hardening bundle (SUMMARY item 6): 0600 DB
  creation, push-secret handling, and optionally a redaction pass before `output_tail`
  insert. Do not re-open as separate items if the in-flight remediation covers them.

### SD-12 — No backup / checkpoint / VACUUM path (info)

- **Evidence:** grep for `VACUUM|wal_checkpoint|backup` across `crates/kongchi-store/src/`
  and `crates/kongchi/src/commands/daemon.rs` returns nothing. WAL mode is set
  (`store.rs:834-838`) but no checkpoint management exists; no export/backup procedure.
- **Impact:** WAL can grow under sustained write load; no recovery/audit export path for
  the store (the only DB containing passwords hashes, session hashes, push secrets, and
  all agent history).
- **Recommended fix:** periodic `PRAGMA wal_checkpoint(TRUNCATE)` (e.g. on idle tick) and a
  documented backup procedure (SQLite online-backup API or consistent file copy with WAL).

### SD-13 — JSON serialization failures silently swallowed to empty defaults (info)

- **Evidence:** `create_changeset` `store.rs:5311` (`serde_json::to_string(files)
  .unwrap_or_else(|_| "[]")`), `create_agent_context` `store.rs:2552` (same for sections),
  `create_task_with_files` `store.rs:1544` (same for task files).
- **Impact:** effectively unreachable for `Vec<String>`/section structs today, but the
  pattern hides real failures: a future serde attribute that can fail would silently drop
  a task's write scope or a changeset's file list (scope-loss integrity bug).
- **Recommended fix:** propagate the serialization error (`?`) instead of defaulting.

---

## Checked and clean (no finding)

- **SQLi:** all queries use `?N` placeholders; the only `format!`-built SQL interpolates
  internal literals (`prune_retention` table names `store.rs:4117-4129`, `ensure_column`
  `store.rs:6945-6957`, `list_user_messages` column list `store.rs:4398-4417`). Search
  paths use `instr()` with bound needles (no LIKE-wildcard injection), `store.rs:2755+`.
- **Cycle safety:** `add_task_dependency`/`set_task_dependencies` both run a recursive-CTE
  cycle check inside a transaction (`store.rs:1646-1662`, `1780-1796`).
- **State whitelists:** `update_run_state`/`update_task_state` validate against
  `RUN_STATES`/`TASK_STATES` (`store.rs:5805-5850`, constants `store.rs:68-95`).
- **Password/session crypto at store boundary:** `console_users.password_hash` is an
  argon2 PHC string produced by the daemon (`auth.rs:592-600`); session tokens are two
  UUIDv4s (122 bits) hashed with SHA-256 before storage (`auth.rs:550`, `534-538`, `712-715`)
  — appropriate for high-entropy bearer secrets.
- **Note/task-scope validation:** `normalize_note_path` (`store.rs:113-176`),
  `normalize_task_files`/`canonical_task_file` (`store.rs:7471-7530+`) enforce charset,
  depth, count, and byte caps; per-repo note cap 200 (`store.rs:29`, `6148-6152`).
- **Telemetry validation:** `record_usage_event` enforces RFC3339 `at`, known kinds,
  4 KiB cap, run/task consistency (`store.rs:4741-4800`).

## Verification log (exact commands, per playbook)

- `wc -l crates/kongchi-store/src/*.rs` → store.rs 11458, model.rs 982, lib.rs 18, error.rs 27.
- `grep -n "format!(" crates/kongchi-store/src/store.rs | grep -iE "select|insert|update|delete|create|alter|order by|where|from|set "` → only error-message `format!`s, no SQL built from user input.
- `grep -n "prune_retention(&conn\|RETENTION" crates/kongchi-store/src/store.rs` → retention covers agent_transcripts/agent_messages/operator_messages/user_messages/evidence/usage_events only; `events`, `broker_*`, `agent_contexts`, `nix_envs` absent.
- `grep -n "DELETE FROM nix_envs\|DELETE FROM events\|DELETE FROM broker" crates/kongchi-store/src/store.rs` → no matches.
- `grep -rn "VACUUM\|wal_checkpoint\|backup" crates/kongchi-store/src/ crates/kongchi/src/commands/daemon.rs` → no matches.
- `grep -rn "create_broker_lease\|broker_lease" crates/ --include="*.rs" | grep -v kongchi-store | grep -v test` → no non-store callers (write-only surface today).
- `find /work -type d -name "*migration*"` → none; `grep -rn "remediation-2026-12-15" /work` → none (remediation dir absent from worktree).
- `cargo check` not attempted — seccomp blocks rustc spawn per run playbook (same as v1 integration log).

## Severity rollup

0 crit · 0 high · 2 med (SD-03, SD-04) · 7 low (SD-01, SD-02, SD-05, SD-06, SD-07, SD-08, SD-10) ·
4 info (SD-09, SD-11, SD-12, SD-13).

Theme: the store is injection-safe and well-indexed, but its **growth controls are
incomplete** — several append-heavy tables (events, broker_*, agent_contexts) and several
write paths (message/evidence/review bodies) lack the byte/count caps that notes and
telemetry already have, and archived/soft-deleted data is never purged. Fixing SD-03/SD-04
(caps) plus SD-01/02/07/08 (purge) would bound DB growth end-to-end.