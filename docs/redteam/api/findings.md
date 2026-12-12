# Lane B — Console / MCP API red team: findings

Task `tsk_1a650a7054974ff0ba06621ecfe2a623` (complete). Detailed probe tables
(30 sandbox vectors + 25 live API probes) live in `docs/redteam/api.md` and
`REDTEAM.md` §"Kongchi Sandbox + Console/MCP API Red-Team Report"; this note
is the findings extract in the run-plan format.

## Result

25 live console/MCP probes across validation, authz, injection, and error
handling. **0 validation/authz/injection failures, 0 escapes.** Validation
(path traversal, absolute paths, glob/regex parse), authz (role-gated
operator tools, optimistic-concurrency note mutations), injection (clean
not-found handling, deterministic `file_edit`), and error handling (errno-style
messages, no host-path leakage) all passed.

## Findings (all minor/hardening)

### B1 — Filename charset/length not validated at the API layer (low)
- **Surface**: `file_write` / `file_move` tool boundary.
- **Repro**: create files with embedded newlines, backslashes, and ~300-char
  names — all accepted, creating literal filenames.
- **Impact**: works on Linux but can break downstream tooling (git, scripts,
  log parsers); relies on OS errno rather than API validation.
- **Proposed fix**: reject control characters and enforce a path/filename
  length cap in the tool layer.

### B2 — Seccomp dispositions unconfirmed for bpf()/io_uring/perf_event_open/keyctl (low)
- **Surface**: seccomp filter coverage.
- **Repro**: no caller exists in the image and `/proc/sys` is masked, so these
  dispositions could not be confirmed behaviorally (V22).
- **Impact**: unverified syscall surface.
- **Proposed fix**: explicit deny rules or a dedicated syscall-caller probe
  harness.

### B3 — Host uptime leaks via `/proc/uptime` (low)
- **Surface**: `/proc` reads (V19).
- **Repro**: read `/proc/uptime` — ~73-day host uptime visible.
- **Impact**: minor fingerprinting/info-leak.
- **Proposed fix**: acceptable; mask if strict host-timing isolation is desired.

### B4 — `/nix/store` exposes host package inventory (info)
- **Surface**: ro `/nix/store` (V29).
- **Repro**: list `/nix/store` — 37,307 host package paths revealed.
- **Impact**: host package inventory/versions visible to sandbox agents. By
  design for Nix.
- **Proposed fix**: none required; note for confidentiality-sensitive
  deployments.

### B5 — `file_read limit=0` silently accepted (info)
- **Surface**: `file_read` validation (A20).
- **Repro**: `limit=0` returns minimal content (`truncated: true`).
- **Impact**: benign.
- **Proposed fix**: validation error or documented default.

### B6 — SUID settable in `/work`, `chown` EINVAL for unmapped uids (info, expected)
- **Surface**: mount options / userns map (V26, V15).
- **Observation**: SUID bit settable but inert (`nosuid` mount); chown to
  unmapped uids fails EINVAL (single-entry map). Expected behavior.
- **Proposed fix**: keep `/work` mounted `nosuid,nodev` in any mount-option
  changes.

## Checked and clean

- Optimistic concurrency (`expected_revision`) on note mutations enforced
  (update/move/delete verified rev 1→2 then delete).
- Operator-bridge tools role-gated for agent sessions before target validation.
- Revision-disclosure in conflict errors noted as acceptable (non-secret,
  useful for clients).
- Recommendations held under attack: keep `/work` `nosuid,nodev`, `/run`,
  `/nix/store`, `/` read-only; continue role-gating operator tools.