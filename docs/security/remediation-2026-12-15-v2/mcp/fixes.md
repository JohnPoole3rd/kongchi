# Lane: mcp — fixes (run_3f4c899b, task tsk_715afd40)

Scope: `crates/kongchi-mcp/src/` (lib.rs, messaging.rs, validation.rs).
Source findings: `docs/security/audit-2026-12-15-v2/mcp/findings.md` (MC-01..MC-08)
mapped to consolidated V2-ids, plus V2-11 (PA-04, note ownership — code lives in
`kongchi-mcp/src/`, owned by this lane; the prompts lane owns the daemon-side
prompt framing PA-05).

All fixes enforce caps/allowlists **at the MCP boundary**, before arguments reach
the store or a spawned process. No new Cargo dependencies (validation.rs uses
only `serde_json` + `std`; the SHA-256 helper is a pure-`std` implementation).

## V2-05 (MC-01, med) — `operator_message` unbounded body + arbitrary JSON `data`

- **Finding:** handler required non-empty body + kind allowlist + 20/hour rate
  limit, but no length cap; `data: Option<Value>` accepted arbitrary JSON of any
  size, stored verbatim and interpolated into the operator-waker prompt.
- **Change:** `validation::validate_operator_body` (≤4000 chars, parity with
  `user_message`) and `validation::validate_operator_data` (≤8 KiB serialized,
  mirroring `NOTE_BODY_MAX_BYTES`, plus a recursive non-finite-number rejection
  so `1e400`-style overflow literals cannot be stored) are called in the
  `operator_message` handler (`lib.rs:1766-1772`) before any store write.
  `OperatorMessageArgs` doc comments (fed into the JSON schema) state the caps.
- **Verification:** structural — handler code read back post-edit;
  `validation.rs` unit tests `operator_data_caps_and_rejects_non_finite_numbers`
  and `body_and_command_caps` cover the caps (not executed in sandbox, see
  §Verification method).

## V2-06 (MC-06, med) — `agent_message` no body/kind caps (v1 B-06 residual)

- **Finding:** operator-bridge `agent_message` only checked non-empty body;
  `kind` free-form; megabyte bodies / exotic kinds flood recipient context.
  Dedup: v1 lane B (B-06) flagged this; fix absent from base, closed here.
- **Change:** body ≤16 KiB (`validation::check_max_bytes` with
  `MAX_AGENT_BODY_BYTES`, parity with `Messaging::send`) and `kind` allowlisted
  via `validation::validate_message_kind` (`note|question|answer|handoff`,
  default `note`) in the `agent_message` handler (`lib.rs:2072-2077`). Tool
  description updated to state caps. Store-side mirror guard is the store
  lane's concern (V2-03/SD-04 umbrella).
- **Verification:** structural — handler code read back post-edit.

## V2-07 (MC-02, med) — `request_redteam` no rate limit/dedup, uncapped `reason`

- **Finding:** every call unconditionally spawned a distinct $0.50
  priority-80 task; `reason` appended unbounded.
- **Change (messaging.rs):** `focus` capped at 200 chars and `reason` at 4000
  chars; requests **dedup** against an open red-team task in the caller's run
  (`open_redteam_task`, states draft|ready|blocked|submitted|reviewing|running —
  a repeat request reuses the open task and queues the new focus/reason as a
  `handoff` message instead of spawning); new red-team tasks rate-limited to
  **2 per run per hour** (`MAX_REDTEAM_PER_HOUR`, `messaging.rs:104-170`).
- **Verification:** structural — unit tests `redteam_requests_dedup_against_open_task_and_rate_limit`
  and `redteam_reason_is_capped` in `messaging.rs` (not executed in sandbox).

## V2-24 (MC-03 + MC-04, low) — create-path validation weaker than edit

- **Finding:** MCP `run_create`/`task_create` did not reject non-finite
  `budget_usd` (`f64::max` passes `inf` through; serde_json parses overflow
  numerics as infinity → budget cap silently disabled), did not validate
  `task_create.risk`, and accepted unbounded `priority`. The daemon HTTP path
  already validated these; MCP diverged.
- **Change:** `validation::validate_budget_usd` (finite, ≥0, ≤$10,000 ceiling;
  0 disables the cap) called in both `run_create` (`lib.rs:2299-2304`) and
  `task_create` (`lib.rs:2383-2390`); `validation::validate_risk` allowlist
  (`low|medium|high`, matching `run_create` + daemon HTTP); `priority` clamped
  to `0..=1000` via `validation::validate_priority` (default 50). Store-side
  mirror guards remain the store lane's (V2-24 spans store+mcp).
- **Verification:** structural — handler code read back; unit tests
  `budget_rejects_non_finite_and_absurd_values`, `risk_and_kind_allowlists`,
  `priority_is_clamped` in `validation.rs`.

## V2-44 (MC-05, low) — `task_attach_image` unbounded `name`, oversized evidence rows

- **Finding:** image bytes capped at 4 MiB and mime sniffed (good), but `name`
  had no length cap/sanitization and `output_tail` received the full
  `data:<mime>;base64,...` string (~5.3 MiB for a 4 MiB image).
- **Change:** `validation::sanitize_evidence_name` caps the display name at 200
  chars, strips control characters, trims, and falls back to `image`
  (`lib.rs:1850-1855`); `validation::sha256_hex` fills `output_sha256` so the
  payload has an integrity anchor (`lib.rs:1867`). The data-URL row is bounded
  by the pre-existing 4 MiB image cap (~5.33 MiB worst case); out-of-line
  payload storage is the store lane's (V2-03 umbrella) — documented deviation:
  truncating `output_tail` would destroy the image, which is the tool's point.
- **Verification:** structural — handler code read back; unit test
  `evidence_name_is_sanitized` + `sha256_matches_known_vectors` in
  `validation.rs` (KAT vectors: empty string, "abc", 1 MB multi-block).

## V2-56 (MC-07, info) — `message_send` `kind` free-form despite documented vocabulary

- **Finding:** tool docs said "note, question, answer, handoff" but any
  trimmed string ≤32 chars was accepted; inconsistent with `operator_message`.
- **Change:** allowlist-with-default enforced in `Messaging::send`
  (`messaging.rs:82-90`): non-empty kinds must be one of the four documented
  values; empty/whitespace falls back to `note`. `MessageSendArgs` doc comment
  updated ("defaults to note").
- **Verification:** structural — unit test `message_kind_must_be_in_vocabulary`
  in `messaging.rs` (rejects `bug`, accepts `handoff`, default `note`,
  whitespace-only → default).

## V2-57 (MC-08, info) — `shell_run` command length uncapped

- **Finding:** `command: String` had no length bound; multi-megabyte commands
  failed only at spawn time with an opaque OS-level error.
- **Change:** `validation::validate_shell_command` (≤64 KiB,
  `MAX_SHELL_COMMAND_BYTES`) called at the top of the `shell_run` handler
  (`lib.rs:1177-1179`) with an explicit `invalid_params` message; existing
  timeout clamp (1..900 s) and 100 KB output truncation kept. `ShellArgs` doc
  comment updated.
- **Verification:** structural — handler code read back; unit test
  `body_and_command_caps` in `validation.rs`.

## V2-11 (PA-04, med) — no note-path ownership namespace (handoff spoofing)

- **Finding:** `note_write`/`note_move`/`note_delete` accepted any free-form
  path; `can_modify_note` gated only on pinned/author_kind. Any agent could
  forge or overwrite another task's `handoff`/`spec`/`plan` notes, which the
  integrator/reviewer consume as context.
- **Change:** `validation::validate_note_path_namespace` (`validation.rs:110-141`)
  reserves the `tasks/` and `plans/` namespaces per owner: an agent session may
  write `tasks/<own-task-id>/...` and `plans/<own-run-id>/...` (covers each
  task's own `handoff`/`spec`); every other prefix is shared knowledge
  (`build/`, `design/`, `notes/`, …) and stays open. Operator/human sessions
  keep full freedom. Wired via `note_path_within_scope` (`lib.rs:2702-2716`)
  into `note_write` (`lib.rs:1456-1458`), `note_move` — both `from` and `to`
  (`lib.rs:1528-1531`), and `note_delete` (`lib.rs:1590-1592`). Tool
  descriptions updated to state the namespace rule. The daemon-side trust
  framing for handoffs (PA-05) belongs to the prompts lane
  (`daemon/prompt_hardening.rs`); this lane owns the authz code in
  `kongchi-mcp/src/`.
- **Verification:** structural — handler code read back; unit tests
  `note_path_namespace_reserves_tasks_and_plans_per_owner` (`validation.rs`)
  and `agent_note_scope_reserves_task_and_run_namespaces` (`lib.rs` tests).

## v1 cross-check

Checked v1 notes `audit/run_2b31f0999c554c87aaff55cd27ae5d5a/{a,c,d}`: lanes
a/c/d findings are auth/push/crypto/sandbox/secrets (owned by other lanes).
The only v1 MCP-surface residual, B-06 (agent-message caps), is closed by
V2-06 above. No additional v1 MCP findings found.

## §Wiring points (for the auto-integrator)

1. **Module declaration:** `mod validation;` added at `lib.rs:9` (crate-internal
   module; `messaging.rs` imports it via `use crate::validation;`). Without it
   the crate does not compile — the validation helpers were present but
   previously orphaned; this is the critical wiring fix of this lane.
2. **Handler wiring (all in `crates/kongchi-mcp/src/`):**
   - `shell_run` → `validate_shell_command` (V2-57)
   - `task_attach_image` → `sanitize_evidence_name` + `sha256_hex` (V2-44)
   - `agent_message` → `check_max_bytes` + `validate_message_kind` (V2-06)
   - `operator_message` → `validate_operator_body` + `validate_operator_data` (V2-05)
   - `run_create`/`task_create` → `validate_budget_usd`, `validate_risk`,
     `validate_priority` (V2-24)
   - `note_write`/`note_move`/`note_delete` → `note_path_within_scope` →
     `validate_note_path_namespace` (V2-11)
   - `messaging.rs` `send`/`request_redteam` → kind allowlist, dedup, rate
     limit, reason cap (V2-56, V2-07)
3. **Schema/doc wiring:** tool `description` strings and arg-struct doc
   comments (which feed the rmcp JSON schema) updated so callers see the caps
   and namespace rule.
4. **No new Cargo dependencies.** `validation.rs` uses only `serde_json` +
   `std`. If the integrator prefers a vetted hash crate, `sha256_hex` can be
   swapped 1:1 (supply-chain lane owns Cargo.toml).
5. **Cross-lane hand-offs:** store-side mirror guards for the same caps are
   the store lane's (V2-03/SD-04, V2-24 store half); daemon-side handoff trust
   framing is the prompts lane's (PA-05/V2-40).

## Verification method (structural — cargo/rustc blocked by sandbox)

Recorded exact commands + outputs (no runtime tests claimed):

- `rustfmt --edition 2021 --check crates/kongchi-mcp/src/lib.rs
  crates/kongchi-mcp/src/messaging.rs crates/kongchi-mcp/src/validation.rs`
  → first run reported 3 formatting diffs; applied `rustfmt --edition 2021`
  in place; re-check **exit 0 (clean)**. (Workspace edition 2021 per
  `Cargo.toml:18`.)
- `grep -oh "validation::[a-zA-Z_0-9]*" lib.rs messaging.rs | sort -u` → 12
  distinct references (`MAX_AGENT_BODY_BYTES`, `check_max_bytes`,
  `sanitize_evidence_name`, `sha256_hex`, `validate_budget_usd`,
  `validate_message_kind`, `validate_note_path_namespace`,
  `validate_operator_body`, `validate_operator_data`, `validate_priority`,
  `validate_risk`, `validate_shell_command`); every one resolves to a `pub`
  definition in `validation.rs` (12 refs ↔ 12 defs checked by hand).
- `perl` brace/paren balance over all three files → `BALANCED`
  (lib.rs 415/415 braces, 1962/1962 parens; messaging.rs 58/58, 321/321;
  validation.rs 70/70, 331/331).
- Store-API existence check (`grep -n "pub fn create_task\|..."
  crates/kongchi-store/src/store.rs`) → all functions referenced by the new/
  existing MCP code exist (`create_task`, `create_task_with_files`,
  `update_task_state`, `list_tasks`, `find_agent_session`,
  `create_agent_message`, `list_agent_messages`, `mark_agent_message_read`,
  `create_operator_message`, `recent_operator_message_count`,
  `create_evidence`, `create_user_message`, `recent_user_message_count`);
  model structs verified in `crates/kongchi-store/src/model.rs:431-575`
  (`NewAgentMessage`, `NewOperatorMessage`, `NewUserMessage`, `NewEvidence`
  field-for-field).
- `timeout 120 cargo check -p kongchi-mcp` → network-blocked: repeated
  `spurious network error ... Could not resolve host: index.crates.io`
  (loopback-only sandbox). `cargo check -p kongchi-mcp --offline` → exit 101:
  `error: no matching package named 'aes-gcm' found / location searched:
  crates.io index`. Consistent with the playbook note (seccomp blocks
  cargo/rustc spawn + no vendored registry); unit tests added in this lane are
  **not** claimed as executed.
- Line counts post-change: `lib.rs` 3035, `messaging.rs` 464, `validation.rs`
  394 (`wc -l crates/kongchi-mcp/src/*.rs`).