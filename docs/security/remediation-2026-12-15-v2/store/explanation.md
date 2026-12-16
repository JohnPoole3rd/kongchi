# Store lane — plain-English explanations (run_3f4c899b)

John asked for a plain-English explanation of every finding: what it is, why it matters, and
how it was fixed. This covers the store/DB items from the v2 audit (V2-ids), with the v1
items that weren't covered by the 64 noted at the end. Technical detail per fix lives in
`fixes.md` in this directory.

A quick analogy for the whole area: the store is Kongchi's filing cabinet — every run, task,
message, review, and event is a folder in it. The findings below are about folders that were
never thinned out, labels that could say anything, and sensitive papers left readable on the
desk.

---

## V2-03 — Text written by agents and operators had no size limits

**What it is:** when an agent saves a changeset, evidence, or a message, the store accepted
bodies of essentially any length — a multi-megabyte message body would be stored just the same
as a short one.

**Why it matters:** a runaway or adversarial agent could fill the database (and the memory used
to read it back) with huge texts. The database is on disk on your server; unbounded growth is a
denial-of-service risk and makes everything slower.

**How it was fixed:** the store now enforces size limits at the moment of writing — the last
line of defense, so it applies no matter which surface (daemon API, MCP tool, tests) writes:
message kinds must be short lowercase tags (≤ 32 characters), message bodies ≤ 16 KiB, evidence
output ≤ 64 KiB, summary/name/command fields ≤ 4 KiB, and so on. Anything over the limit is
rejected with a clear "invalid input" error instead of being silently stored.

## V2-04 — Agent prompts were kept forever, with no limits

**What it is:** every time an agent is dispatched, the full assembled prompt (task spec, repo
content, notes) was saved into the `agent_contexts` table — the largest text in the whole
schema — with no size cap and no deletion policy.

**Why it matters:** two problems compound. (1) Disk: every dispatch and retry adds another
full prompt; over months the database grows without bound. (2) Privacy: prompts quote whatever
the agent has seen — including secrets — so they persisted in plaintext indefinitely, unlike
transcripts which at least age out.

**How it was fixed:** prompts and each prompt section are now capped at 256 KiB, run through a
secret-masking pass before storage (see V2-53), and the table is trimmed to the 2,000 most
recent contexts on every insert — the same policy already used for transcripts.

## V2-22 — Lifecycle events grew forever

**What it is:** every task/run state change appends a row to the `events` table. Nothing ever
deleted them, and the event payload could be any size.

**Why it matters:** agents drive many state transitions (retries, edits, reviews); on a
long-lived deployment this exhausts disk and slows every query that scans events.

**How it was fixed:** each event payload is capped at 4 KiB (oversized payloads are trimmed at
a character boundary rather than failing the state change that produced them), and the table is
pruned to the 5,000 newest events on every insert. Ordering uses the database's own monotonic
row sequence rather than wall-clock timestamps, so pruning is deterministic even when many
events land in the same millisecond.

## V2-23 — Broker telemetry was never cleaned up

**What it is:** lease grants and broker requests each wrote a row per operation, and no code
path ever deleted them.

**Why it matters:** a busy broker (or a caller in a hot loop) grows the database without bound —
same disk-exhaustion class as the events table.

**How it was fixed:** leases are pruned to the 1,000 newest (expired-and-revoked leases are
dropped first), and requests to the 10,000 newest — both on every insert, mirroring the cap
already used for console audit rows.

## V2-24 — Creating runs and tasks accepted almost anything

**What it is:** the "create" paths didn't validate the fields the "edit" paths checked: an
unknown mode silently became a fallback state, and `risk`, `role`, `priority`, and
`budget_usd` were stored exactly as given — including values like `NaN`, `Inf`, or
`"REVIEWER "` with stray case/spaces.

**Why it matters:** logic keys on exact strings (a unique index for the integrator role, scope
rules for read-only roles) — case or whitespace variants silently defeat them. And a NaN
budget makes the spend check (`spent >= budget`) always false, so budget enforcement never
trips: the run spends without limit.

**How it was fixed:** the store is now the single source of truth — modes, risks, and roles are
normalized (trimmed + lowercased) and checked against whitelists; priorities must be 0–100;
budgets must be finite and within sane bounds (task ≤ $1,000, run ≤ $1,000,000). New databases
also get database-level CHECK constraints so bad values can't slip in even below the API layer.
Callers that bypass the daemon (e.g. MCP tools) are covered by the same rules.

## V2-25 — Timestamps were stored as whatever string the caller gave

**What it is:** expiry/deadline columns were compared as plain text, but callers could write
valid timestamps in different shapes — `"…T21:00:00Z"` (second precision) or
`"…T21:00:00+00:00"` (offset) — which sort differently than the canonical
`"…T21:00:00.000Z"` (millisecond + Z) the store itself writes.

**Why it matters:** a session or lease could live ~0.5 s past its intended expiry (second
precision sorts after milliseconds in the same second), or expire prematurely (offset form
sorts before). Today's callers happen to use the right shape, so this is a latent trap for any
new caller — not a live exploit.

**How it was fixed:** every caller-supplied timestamp entering the store (run deadlines, console
session expiry, broker lease expiry, retry backoff) is parsed as RFC3339 and re-emitted in the
canonical millisecond-Z form, so text comparisons are always correct.

## V2-26 — Deleted notes were never really gone

**What it is:** deleting a note only stamped it "deleted" — the row (with its full body) stayed
in the database file forever.

**Why it matters:** notes are a known place where secrets end up. A "deleted" secret that still
sits in the DB file outlives the delete — a forensic/privacy exposure — and the note's path slot
stays occupied, so a later note at the same path resurrects instead of replacing.

**How it was fixed:** on every delete, tombstones older than 30 days are hard-removed. A public
`purge_deleted_notes` also exists so the daemon can run the same cleanup on a schedule.

## V2-27 — Archived data was never purged

**What it is:** "deleting" a run or archiving a task only moved it to an archive list; the
original rows (tasks, changesets, reviews, notes, worktrees) stayed forever. There was no way
to actually shrink the store.

**Why it matters:** over months the database grows monotonically no matter what — compounding
the growth problems above — and operators have no reclaim path.

**How it was fixed:** new purge methods hard-delete archived runs/tasks older than 90 days.
Because the database enforces foreign keys, deleting a run cleanly cascades to its tasks and
all their children; repo-scoped user messages keep their body. Run creation also triggers this
housekeeping opportunistically (best-effort — a purge failure never fails a create). One note
for the integrator: the purge removes database rows; the worktree *folders* on disk are the
daemon's responsibility and should be removed alongside.

## V2-28 — No migration ledger

**What it is:** the schema evolved via "create table if not exists" plus ad-hoc "add column"
steps, with no version number recorded and no ordered list of migration steps.

**Why it matters:** across long-lived deployments, schema drift is hard to track, and a future
*non-additive* change (a rename, a type change, tightening a column) would have no recorded
path — you couldn't tell which version a given database was at.

**How it was fixed:** initialization now (1) runs the whole baseline inside one transaction (so
a partial failure can't leave half-migrated state), (2) records the schema version via SQLite's
built-in `user_version` pragma, and (3) applies an ordered, idempotent migration ledger — each
step has a name, an apply function, and a documented reverse ("down") operation for operators.
New schema changes go into the ledger instead of ad-hoc SQL.

## V2-52 — Missing foreign keys and a uniqueness gap

**What it is:** several tables referenced runs/tasks by id without database-level foreign keys
(e.g. events, operator messages, broker leases), and `operator_sessions.session_id` had no
uniqueness constraint even though code resolves a session to a repo with "take the first match".

**Why it matters:** today the impact is low because runs are archive-only (orphans can't happen
yet), but the moment a hard-delete path exists (V2-27 adds one), nothing in the schema would
prevent orphaned rows. Duplicate session ids would resolve to the wrong repo arbitrarily.

**How it was fixed:** new databases get the foreign keys directly (with sensible delete
behaviour: cascade or set-null per table); `console_audit.user_id` deliberately stays
FK-free so audit rows survive user deletion — now documented in the schema itself. Existing
databases are handled by the new migration ledger: one migration dedupes session ids and adds a
unique index, another rebuilds the events table with its foreign key (guarding against running
twice, and nulling dangling legacy ids rather than rejecting them).

## V2-53 — Secrets at rest

**What it is:** three related gaps: (1) the database file was created with default permissions
(anyone with filesystem access could read it); (2) push-subscription secrets (plaintext keys)
accumulated forever as devices rotated; (3) evidence stored raw command output, so a command
that prints a token persisted that token.

**Why it matters:** the store is the one database containing password hashes, session hashes,
push secrets, and all agent history. Plaintext secrets with no retention are a standing leak.

**How it was fixed:** (1) the store now tightens the database file (and its WAL/SHM companions)
to owner-only (0600) on open — best-effort, so opening an existing database never fails on
permissions. (2) Push subscriptions stale for 90 days are dropped on write, and the table is
capped at 500 newest-updated rows. (3) Evidence output runs through a masking pass before
storage: common provider token prefixes (`sk-…`, `ghp_…`, `AKIA…`, …), `key = value` shapes for
secret-ish keys, `Bearer <token>`, and PEM private-key blocks are masked; the SHA256 of the raw
output is still recorded for integrity. This is defense-in-depth at the store boundary — the
secrets lane owns the shared redaction list and can extend it. (No real secret values appear in
any of the remediation documents — names and masks only.)

## V2-54 — No backup or checkpoint path

**What it is:** WAL mode was on, but nothing ever checkpointed or compacted the database, and
there was no export/backup procedure.

**Why it matters:** under sustained write load the WAL companion file can grow without bound,
and there was no recovery/audit export path for the most sensitive database in the system.

**How it was fixed:** three new store methods: `checkpoint_wal` (truncates the WAL; tells you
if a reader blocked it so you can retry), `vacuum` (reclaims free pages — for maintenance
ticks, not per-operation), and `backup_to(path)` (SQLite's `VACUUM INTO`: a consistent,
self-contained, defragmented copy of the whole database — including anything committed to the
write-ahead log — also written owner-only; an existing file at the destination is replaced).
Intended wiring: the daemon's idle scheduler tick.

## V2-55 — JSON errors were swallowed silently

**What it is:** when serializing structured fields (changeset file lists, context sections,
task scopes, transcript messages) to JSON failed, the code fell back to an empty `"[]"`
instead of reporting the error.

**Why it matters:** effectively unreachable for today's simple list types, but the pattern hides
real failures: a future field that *can* fail to serialize would silently drop a task's write
scope or a changeset's file list — a scope-loss integrity bug that would be invisible.

**How it was fixed:** all four serialization sites now propagate the error (`?`), so a failure
surfaces as a clear store error instead of a silent empty default.

---

## v1 items not covered by the 64 (store area)

- **v1 D-10 — retention caps were global, not per-repo.** One very busy repository could evict
  another repository's message history, because the "keep the newest N" rule counted rows across
  all repos. Fixed for the repo-carrying tables (`user_messages`, `operator_messages`): the cap
  now applies *per repo*. Tables scoped by run/task/host instead of repo (events, evidence,
  transcripts, broker telemetry) deliberately keep the global cap — repo counts are small and
  operator-managed.
- **v1 D-02/D-03** are folded into V2-53 above. **v1 D-04/D-06** (vapid.json permissions,
  endpoint-token logging) belong to the secrets lane and were not re-opened here.
- **v1 A1** (push subscriptions lack a per-user `user_id`) is a daemon/console-surface finding
  owned by lanes 2/6; the store-side retention piece is covered by V2-53.

## Round 3 — caught by the workspace test run (2026-12-16)

The automated `cargo test --workspace` verification caught two real bugs in the fixes above —
exactly what the test suite is for — both now fixed:

1. The new retention-prune SQL (V2-23) assumed every table keeps its creation timestamp in a
   column called `created_at`, but the broker-lease table calls that column `issued_at` — so
   the "trim the oldest leases" step would have failed every time a lease was created. The
   prune now takes the table's own timestamp column as a parameter; the behaviour (keep the
   newest N, oldest deleted) is unchanged, and no schema migration was needed.
2. One store test created tasks with persona-style role names (`kongchi-implementer`), which
   the new role whitelist (V2-24) rejects — it expects bare role names (`implementer`). The
   test now follows the product convention: bare task roles on tasks, `kongchi-<role>` persona
   names on agent sessions.

## What a reviewer should check

- `cargo test -p kongchi-store` in a non-seccomp environment (the sandbox blocks cargo;
  verification here was structural: rustfmt parse gate + marker sweeps, all recorded in
  `fixes.md`).
- The new CHECK constraints and FKs apply to *new* databases; existing databases keep the
  additive-only schema plus the two ledger migrations (v2: session-id unique index; v3: events
  FK rebuild) — both idempotent.
- The purge methods are idempotent and safe on a schedule; the daemon idle-tick wiring is
  documented in `fixes.md` §Wiring points for the auto-integrator.