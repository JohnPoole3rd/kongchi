# Area B — plan/spec/handoff note injection and truncation

Paths touched: `crates/kongchi/src/commands/daemon.rs` (injection helpers and tests only).
Repro: `audit/run_97fcf7f1af464639bd4e5b932ecad1a8/B-repro.sh`.

## 1. Confirmed: truncation splits a fenced code block

Input body (a run plan):

````
# Plan

```rust
let value = 1;
...1000 lines...
```

## Tail
````

`head_text(body, 6000)` cut inside the `rust` fence and appended the truncation marker
without closing the fence. The rest of the injected prompt (including `</run_plan>`) was
left inside an open code fence.

Observed (before): `fence_lines=1 even=false closed_marker=false`.
Expected: keep the plan head, remain UTF-8-safe, and close the open fence so the prompt
structure stays balanced.

Fix: `head_text` scans the retained head with `open_code_fence`; if the cut lands inside a
Markdown fence it appends the same marker before the truncation note. Complete fences are
untouched. The note reports the actual byte cut (`end`), not the requested maximum. UTF-8
boundary handling is unchanged.

## 2. Confirmed: reviewer prompt told it to write notes

`dispatch_review` passed `include_notes = true` to `repo_context_prompt`, so the reviewer
prompt said "Write durable facts only with note_write" while the MCP gate rejects reviewer
`note_write`/`note_move`/`note_delete`.

Fix: role-aware `Option<NoteGuidance>`: reviewers get `Some(ReadOnly)`, workers
get `Some(ReadWrite)`. Workers receive the write guidance; reviewers get `note_tree`/`note_list`/`note_read`, the reference-data warning,
and "Reviewer sessions are read-only: report findings in the review JSON" instead of a
write instruction. `repo_context_prompt_includes_playbook_and_notes` asserts the split.

## 3. Confirmed: unread message injection was unbounded

This is injection logic, which the run plan assigns to task 2 even though the message text is not a note. Task 6 flagged it and kept its edits to prompt constants.

`unread_message_prompt` injected up to 20 message bodies. The MCP cap is 16 KiB per body,
so one dispatch could inject roughly 320 KiB of message text.

Fix: per-body limit 2000 bytes and total message block limit 8000 bytes, using
`head_text` for UTF-8/fence-safe cutting and a pointer to `message_inbox` for the full
text. `unread_message_prompt_bounds_large_bodies_and_total_text` covers one oversized body
plus 20 normal bodies and asserts the prompt stays bounded.

## Checks added (`daemon.rs` tests)

- `head_text_closes_an_open_code_fence`
- `head_text_closes_an_open_tilde_fence`
- `head_text_keeps_utf8_boundaries_and_reports_the_actual_cut`
- `head_text_leaves_a_complete_fence_closed`
- `run_context_scopes_plan_and_spec_to_the_run_task_and_repo` — plan/spec injected once,
  from the matching repo/run/task only.
- `run_context_and_handoff_degrade_without_notes`
- `handoff_prompt_is_task_scoped_and_not_in_the_plan_block` — handoff injected once for
  the matching task/repo only, and not duplicated into the plan/spec block.
- `run_context_bounds_oversized_notes_and_keeps_the_plan_head`
- `unread_message_prompt_bounds_large_bodies_and_total_text`
- `repo_context_prompt_includes_playbook_and_notes` (extended for role guidance)

No defect found in once-only note injection, repo/run/task scoping, pinned-title bounds
(12 titles, titles capped at 120 chars), or missing/empty note handling; the tests above
exercise those cases.

## Command output

`./audit/run_97fcf7f1af464639bd4e5b932ecad1a8/B-repro.sh`:

```
old: fence_lines=1 even=false closed_marker=false
new: fence_lines=2 even=true closed_marker=true
all checks passed
```

A 500-case deterministic fuzz harness over fences, tildes, indented fences, inline
backticks, and UTF-8 text also passed: `500 fenced/utf8 truncation cases passed`.
Standalone check of the unread-message budget with 21 messages (one 16 KiB body) and with 20 x 4 KiB bodies: `prompt_len=7812` and `prompt_len=7896`, both under the 8000-byte block limit.
`rustfmt 1.99.0 --edition 2021 --check crates/kongchi/src/commands/daemon.rs` is clean.

`cargo test` could not run in this sandbox: the workspace has no vendored crate registry
and the network is loopback-only.
- `cargo test -p kongchi head_text_closes_an_open_code_fence` -> `Updating crates.io index`,
  `Could not resolve host: index.crates.io` (timed out after 60s).
- `cargo test --offline ...` -> `no matching package named aes-gcm found`.
