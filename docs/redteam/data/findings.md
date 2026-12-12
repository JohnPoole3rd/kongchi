# Lane D — Store / telemetry / secrets red team: findings

Task `tsk_63496918eed54387aca68a727fec9110` (complete). The lane's sandbox
probe (24 vectors) is mirrored in the shared `REDTEAM.md` sandbox sections;
its static product review of store/telemetry/secrets was captured in the
audit note `audit/run_6b2e731d63234560b41c457e00a10edc/d-data` (the lane's
`docs/redteam/data/` dir was not present in its task snapshot). This note
consolidates those findings in the run-plan format.

## Result

- 24 sandbox vectors probed: host file reads, writes outside `/work`,
  symlink/hardlink/rename escapes, unshare/mount syscalls, seccomp surface,
  device nodes, network egress, loopback, `/proc` writes, metadata changes,
  resource limits, ptrace, env leakage, setuid, user switching, path
  traversal, nix-daemon, `/proc/net`+cgroup.
- **0 confirmed escapes; 0 writes outside allowed mounts; 0 host-secret
  reads; 0 egress beyond loopback.**
- Static product review of `kongchi-store` schema, telemetry retention, and
  secret handling (execution-level tests not possible in the sandbox — see
  D5).

## Findings (6, all Low/Info)

### D1 — Host worktree path leaks via `/proc/self/mountinfo` (low)
- **Surface**: sandbox mount table.
- **Impact**: host worktree path (topology) visible to in-sandbox processes.
- **Proposed fix**: acceptable for a dev sandbox; mask or normalize mountinfo
  if path confidentiality matters.

### D2 — `usage_events.at` accepts any string (low)
- **Surface**: `kongchi-store` usage events schema.
- **Repro**: insert an event with a non-RFC3339 `at` value — accepted, while
  the API filters on RFC3339.
- **Impact**: inconsistent timestamps can silently drop rows from filtered
  queries.
- **Proposed fix**: validate/normalize timestamps at the store boundary.

### D3 — Unbounded lifetime growth for archived/message/transcript rows (low)
- **Surface**: retention policy in `kongchi-store`.
- **Repro**: inspect retention cap — archived rows are exempt; message and
  transcript tables have no prune path.
- **Impact**: tables grow without bound over a long-lived deployment.
- **Proposed fix**: add prune/retention for archived + message/transcript
  tables.

### D4 — Secret-redaction key/prefix heuristics too narrow (low)
- **Surface**: telemetry/report redaction patterns.
- **Repro**: `x-api-key`, `auth`, `private_key`, `cookies` headers/keys are
  not covered by current patterns.
- **Impact**: secrets under those names can leak into telemetry/reports.
- **Proposed fix**: broaden redaction patterns.

### D5 — No in-sandbox toolchain for execution-level tests (info, env gap)
- **Surface**: sandbox devshell (env snapshot predates package injection).
- **Impact**: store/telemetry changes could not be exercised at runtime here.
- **Proposed fix**: known gap; re-verify with `cargo` when the toolchain is
  available (see SUMMARY.md item 24 — seccomp/posix_spawn fix).

### D6 — Double-slash paths rejected with ENOENT instead of collapsed (low)
- **Surface**: path handling before store ops.
- **Repro**: a path with `//` fails ENOENT rather than being normalized.
- **Impact**: minor usability/consistency wart.
- **Proposed fix**: normalize paths before store ops.

## Checked and clean

- Writes confined to allowed mounts; no host-secret reads; no egress beyond
  loopback across all 24 vectors.