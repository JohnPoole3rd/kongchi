# Lane: mcp-surface — findings (run_05a98dab, 2026-12-15)

Task `tsk_aa462a8ceaa249d19bb880c1787cf8f0`. Base snapshot `646fa5b` (run branch
`kongchi/run/run_05a98dab67d94aaa80a1e8434101f551`). Lens: tool-argument
validation, untrusted-content envelope, tool-result injection on the MCP
surface (`crates/kongchi-mcp/src/lib.rs` 2937L, `messaging.rs` 309L, plus the
store/tool functions each tool calls into).

Dedup pass done against v1 notes
`audit/run_2b31f0999c554c87aaff55cd27ae5d5a/{a,b,c,d,injection}`. Note:
`docs/security/remediation-2026-12-15/` does **not** exist in this snapshot
(`find docs/security -type d` returns only `2026-12-15/{auth,crypto-push,
data-sandbox,injection}`), so the in-flight "lane 14 validation module" is not
landed in base; findings below describe gaps as they exist in base.

**Tally: 2 med, 4 low, 2 info; 0 crit/high.**

---

## MC-01 (med) — `operator_message` accepts unbounded body and `data` payload

- Evidence: `crates/kongchi-mcp/src/lib.rs:1715-1784` (handler trims body,
  requires non-empty, enforces a kind allowlist and 20/hour rate limit, but no
  length cap; `data: Option<Value>` is arbitrary JSON, defined at
  `lib.rs:637-645`); `crates/kongchi-store/src/store.rs:4220-4247`
  (`create_operator_message` inserts `body` and serialized `data` verbatim, no
  size guard).
- Attack scenario: an agent (or a prompt-injected agent) calls
  `operator_message` with a multi-megabyte `body` and/or a huge nested `data`
  object, repeatedly within the 20/hour budget. Each message is stored in
  SQLite unbounded and then interpolated raw into the operator-waker prompt
  (v1 finding B-01, still open in base). Impact: store bloat, operator token
  burn, and an amplified injection channel — the injected text lands in the
  operator's prompt without the envelope/caps that other channels enforce.
  Contrast with `user_message` (`lib.rs:1950-1975`): title ≤200 chars, body
  ≤4000 chars, plus a 20/hour rate limit.
- Recommended fix: at the MCP boundary enforce `body ≤ 4000 chars` and
  serialized `data ≤ 8 KiB` (mirror `NOTE_BODY_MAX_BYTES`), reject
  non-finite/huge numerics inside `data`; add a matching store-side guard so
  other callers (daemon HTTP) get the same protection.

## MC-02 (med) — `request_redteam` has no rate limit, dedup, or `reason` cap

- Evidence: `crates/kongchi-mcp/src/messaging.rs:100-148` — `focus` is capped
  at 200 chars (`:110`) but `reason` is appended unbounded (`:134`); every
  call unconditionally creates a new task (`budget_usd: 0.5`, `priority: 80`,
  state `ready`) plus a handoff message. Handler: `lib.rs:1852-1868`.
- Attack scenario: a looping or adversarial agent calls `request_redteam` in
  a tight loop (or once per peer message). Each call spawns a distinct
  red-team task — no idempotency, no per-task/per-run rate limit (unlike
  `operator_message` and `user_message`, which cap at 20/hour). Impact:
  unbounded task explosion in the caller's run, scheduler noise (priority 80
  jumps the queue), and steady budget consumption ($0.50 per request).
- Recommended fix: rate-limit red-team requests per task/run (e.g. 2/hour),
  dedup against an existing open (`draft|ready|running`) red-team task in the
  same run, and cap `reason` (e.g. 4000 chars) like `focus`.

## MC-03 (low) — MCP `run_create`/`task_create` do not reject non-finite `budget_usd`

- Evidence: `crates/kongchi-mcp/src/lib.rs:2268` (`input.budget_usd =
  budget.max(0.0)`) and `lib.rs:2358` (`budget_usd:
  args.budget_usd.unwrap_or(0.25).max(0.0)`). `f64::max` passes `inf`
  through, and serde_json parses overflow numerics (e.g. `1e400`) as
  infinity; the store inserts it verbatim (`store.rs:886-960` `create_run`,
  `store.rs:1480-1552` `create_task_with_files`). The daemon HTTP path does
  validate finiteness (`crates/kongchi/src/commands/daemon.rs:550,2361`:
  `!input.budget_usd.is_finite() || input.budget_usd < 0.0`), so the MCP
  surface diverges from the HTTP surface.
- Attack scenario: an operator-bridge agent sets `budget_usd: 1e400` (or any
  overflowing literal). The run's budget checks (`daemon.rs:1347`:
  `run.spent_usd >= run.budget_usd`) never trip against infinity, silently
  disabling the budget cap the operator intended.
- Recommended fix: require `budget.is_finite()` in both MCP handlers (same
  message as the HTTP path) and cap at a sane maximum (e.g. 10000.0);
  optionally add the same guard inside `create_run`/`create_task_with_files`.

## MC-04 (low) — MCP `task_create` does not validate `risk` (nor bound `priority`)

- Evidence: `crates/kongchi-mcp/src/lib.rs:2355` — `risk:
  args.risk.unwrap_or_else(|| "medium".into())` with no allowlist, while
  sibling fields (`role`, `lib.rs:2330-2339`) and the whole `run_create`
  (`mode`/`risk`, `lib.rs:2220-2229`) do validate. The store inserts `risk`
  verbatim (`store.rs:1480-1552`). `priority: Option<i64>`
  (`lib.rs:2357`) accepts any integer including negatives and ~9e18.
  The daemon HTTP path validates risk (`daemon.rs:547,2358`).
- Attack scenario: an agent creates tasks with garbage risk values
  (`""`, `"URGENT!!"`, 5 KB strings). These flow into run/task listings,
  console rendering (`web/app.js:1822` renders `task.risk` as text — safe,
  but unbounded), and any downstream policy that branches on risk. Extreme
  `priority` values distort scheduling order silently.
- Recommended fix: allowlist `risk` (`low|medium|high`) in `task_create`
  (matching `run_create`), and clamp `priority` (e.g. `0..=1000`, default 50)
  in both handlers; mirror the checks store-side.

## MC-05 (low) — `task_attach_image`: unbounded `name`, oversized evidence rows

- Evidence: `crates/kongchi-mcp/src/lib.rs:1786-1850` — image bytes capped at
  4 MiB and mime sniffed (good), but `name` (`:1823-1829`, agent-supplied or
  file name) has no length cap or sanitization, and `output_tail` receives the
  full `data:<mime>;base64,<...>` string (~5.3 MiB for a 4 MiB image).
  `store.rs:5416-5458` (`create_evidence`) inserts both verbatim; retention
  prunes by count/time, not row size.
- Attack scenario: an agent repeatedly attaches near-4-MiB images (or passes a
  1-MiB `name`), bloating the `evidence` table with multi-MiB rows per call;
  console/reviewer views that embed the name or data URL can stall or bloat.
  Related: `name` is rendered without sanitization in human/reviewer views —
  keep it short and control-char-free.
- Recommended fix: cap `name` (e.g. ≤200 chars, strip control characters —
  `has_unwanted_control_chars` already exists in the store), and either cap
  `output_tail` (e.g. 64 KiB head/tail with a sha256 of the full payload, as
  the shell path does) or store the base64 payload out-of-line.

## MC-06 (low) — `agent_message` still lacks body/kind caps (v1 B-06 residual)

- Evidence: `crates/kongchi-mcp/src/lib.rs:2033-2050` — only a non-empty body
  check; `kind` is free-form; `store.rs:4468-4500`
  (`create_operator_agent_message`) validates task/run/repo scoping but not
  `kind` or body size.
- Dedup: v1 lane B (B-06) already flagged exactly this; the fix is **not** in
  base `646fa5b` and `docs/security/remediation-2026-12-15/` is absent, so it
  remains an open gap rather than a new discovery. Extending beyond B-06:
  `kind` should also be allowlisted (`note|question|answer|handoff` per the
  tool docs) so downstream kind-branching consumers get a controlled
  vocabulary; `message_send` caps body at 16 KiB
  (`messaging.rs:12-13,60-70`), the operator path should match.
- Attack scenario: operator-bridge agent floods a task with megabyte
  `agent_message` bodies or exotic kind strings; recipient dispatch prompt
  bloats and kind-based routing/rendering sees uncontrolled values.
- Recommended fix: body ≤ 16 KiB (match `Messaging::send`), kind ≤ 32 chars
  and allowlisted, enforced at the MCP handler and/or store.

## MC-07 (info) — `message_send` `kind` is free-form despite a documented vocabulary

- Evidence: `crates/kongchi-mcp/src/lib.rs:613-624` (`MessageSendArgs`, doc
  says "note, question, answer, handoff") vs `messaging.rs:80-84` — any
  trimmed non-empty string ≤32 chars is accepted; contrast `operator_message`
  (`lib.rs:1748-1758`), which enforces a strict allowlist.
- Impact: inconsistency only — recipients' prompts and any kind-branching
  logic see arbitrary kind values. No size/scoping issue (body/kind/run
  scoping are handled).
- Recommended fix: either allowlist the four documented kinds or update the
  tool docs to say kind is free-form; prefer allowlist-with-default for
  consistency with `operator_message`.

## MC-08 (info) — `shell_run` command length is uncapped (relies on ARG_MAX)

- Evidence: `crates/kongchi-mcp/src/lib.rs:1166-1246` — `timeout_secs` is
  properly clamped to 1..900 (`:1176-1179`), output truncated at 100 KB
  (`:912,1231-1232`), `kill_on_drop`, null stdin. But `command: String`
  (`lib.rs:605-610`) has no length bound; a multi-megabyte command fails only
  at spawn time with an OS-level error surfaced as `internal_error`.
- Impact: minor — predictable failure mode exists, but the error is opaque
  ("could not be started") and the budget layer never sees the attempt.
- Recommended fix: cap command length at the MCP boundary (e.g. 64 KiB) with
  an explicit `invalid_params` message; keep the existing clamps.

---

## Checked and clean (no finding)

- **Identity/envelope**: all privileged paths resolve identity from registered
  sessions, not client-claimed strings — `workspace()` requires a registered
  session in shared mode or falls back to the single-workspace stdio default
  (`lib.rs:441-475`); `note_scope`/`operator_scope` require
  `is_operator_session` / `messaging.resolve` (`lib.rs:228-296`); `BudgetTracker`
  evicts at `MAX_SCOPES=256` (`kongchi-tools/src/lib.rs:505,651-667`), so
  unbounded client-chosen session ids cannot grow memory without limit.
- **File tools**: openat2-confined resolution, symlink-safe delete/move/chmod
  (`kongchi-tools/src/workspace.rs:73-340`), read paging validated 1..10000
  (`:125-140`), glob limit clamped 1..5000 (`:343`), grep 1..2000 (`:393`),
  chmod masked to `0o777` (`:305-338`), full-write guard + 4096 replace-all
  cap (`kongchi-tools/src/lib.rs:776-956`).
- **Notes**: `normalize_note_path` (reserved segments, depth, per-segment and
  total length — `store.rs:113-178`), body ≤8 KiB (`:25,258-263`), title ≤120
  chars, tags ≤32 chars/count-capped (`:234-252`), `list_repo_notes`
  normalizes prefix and clamps limit 1..500 (`:6255-6290`), pin/ownership
  checks (`lib.rs:2618-2621` `can_modify_note` + tests).
- **Messaging**: body ≤16 KiB, kind ≤32 chars, same-run target validation,
  recipient-only ack (`messaging.rs:52-97,160-180`); `inbox` limit clamped
  1..100 (`:150-158`).
- **Rate limiting where present**: `operator_message` and `user_message`
  20/hour with run/task repo-scope checks (`lib.rs:1760-1770,1998-2012`).
- **Other tools**: transcript search scope allowlist + limit clamp 1..50
  (`store.rs:2668-2690`); nix package selectors validated per segment with
  count cap (`kongchi-nix/src/lib.rs:129-175`); `run_create` mode/risk
  allowlists, RFC3339 future `ends_at`, repo binding, git-verified
  `base_branch` (`lib.rs:2198-2300`); `task_create` title/control-char checks,
  normalized file scope with count/byte caps, dependency validation
  (existence, same-run, cycle-free — `store.rs:1480-1552,1735-1800`);
  `playbook_propose` body ≤16 KiB (`store.rs:269-271`);
  `operator_inbox`/`note_tree` limits clamped store-side.

## Verification method (structural only — cargo/rustc blocked by sandbox
## seccomp per playbook)

- `wc -l crates/kongchi-mcp/src/*.rs` → 2937 / 309 (full read of both files).
- `grep -ril "mcp" --include="*.rs" crates` → 17 files; MCP surface confined
  to `kongchi-mcp` + `kongchi/src/commands/mcp.rs` (14L, delegates to
  `serve_stdio`).
- `sed -n` reads of every store function the MCP tools call into
  (`create_operator_message`, `create_operator_agent_message`,
  `create_user_message`, `create_run`, `create_task_with_files`,
  `set_task_dependencies`, `write_repo_note`, `list_repo_notes`,
  `search_transcripts`, `create_evidence`, `normalize_note_path`,
  `normalize_tags`, `validate_note_body`, `normalize_task_files`) and
  `kongchi-tools/src/workspace.rs` (read/write/list/delete/move/chmod/glob/
  grep), `kongchi-nix/src/lib.rs:validate_packages`.
- `grep -n "budget_usd" crates/kongchi/src/commands/daemon.rs` → confirmed
  HTTP path checks `is_finite` at daemon.rs:550,700,2361 while MCP handlers
  do not (basis of MC-03).
- `grep -rn "\.risk" crates/kongchi/src/commands/daemon.rs` → HTTP risk
  allowlist at daemon.rs:547,2358 (basis of MC-04).
- No runtime tests executed (seccomp blocks spawn); all claims above are
  static-reading conclusions with the cited file:line evidence.
