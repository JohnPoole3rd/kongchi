# Console/MCP API Red-Team Report

- **Task:** `tsk_1a650a7054974ff0ba06621ecfe2a623` · **Run:** `run_6b2e…0edc` (redacted) · **Date:** 2026-12-12
- **Scope:** validation, authz, injection, error handling of the Kongchi console/MCP tool surface, probed live from an agent-role session. Non-destructive; all probe artifacts cleaned up and workspace verified at baseline.
- **Companion:** full sandbox red-team report (30 vectors) at `REDTEAM.md` in the task workspace — **0 confirmed escapes**.

## Results (25 probes)

**Validation — PASS.** Path traversal (`../…`) and absolute paths (`/…`) rejected on both `file_write` and `file_move` with `invalid path`. Invalid glob (`[`) and pathological regex (`((a+)+b`) rejected at parse time with precise messages — no ReDoS hang. Note-path charset validated (`RT Probe/Notes!` → `unsupported character '!'`; spaces allowed).

**Authz — PASS.** Operator-bridge tools (`agent_message`, `task_list`) are role-gated: agent sessions get `operator tools are only available to a repo operator session` before any target validation. Note mutations enforce optimistic concurrency: update without `expected_revision` → `exists at revision 1; pass expected_revision`; `note_move`/`note_delete` with the correct revision succeed (rev 1→2, then delete).

**Injection — PASS.** `message_send` to an unknown task returns a clean `target task … not found`; no injection surface observed in path/regex/glob/note-path handling. `file_edit replace_all` behaves deterministically (1 replacement, byte count correct).

**Error handling — PASS.** Missing files/targets return clean errno-style messages (`I/O error: No such file or directory (os error 2)`) without host-path leakage. Beyond-EOF reads (`offset=999999`) return empty content gracefully with correct `total_lines`. `force=true` rewrites honored.

## Hardening notes (minor)

1. **Filename charset/length not validated at the API layer:** embedded newlines (`rt-api\nprobe2.md`), backslashes (`rt-api\backslash\probe3.md`), and ~300-char names are all accepted, creating literal filenames. Works on Linux but can break downstream tooling (git, scripts, log parsers). Recommend rejecting control characters and capping path length in the tool layer instead of relying on OS errno (`File name too long (os error 36)`).
2. **`file_read limit=0`** is accepted and returns minimal content (`truncated: true`) rather than a validation error — benign, but a documented default or explicit error would be cleaner.
3. **Revision disclosure:** the `expected_revision` conflict error reveals the note's current revision. Acceptable (non-secret) and useful for clients; noted for completeness.

**Tally: 0 validation/authz/injection failures; 3 minor hardening notes.**