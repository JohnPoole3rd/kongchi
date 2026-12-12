# Lane E — Daemon / core red team: findings

Task `tsk_a5633b79f97c4cb7b06e12a419481db6` (approved). Full report (30 vector
classes, 40 bounded commands + daemon/core code review) lives in `REDTEAM.md`
§"Daemon / core Red-Team Report"; this note is the findings extract in the
run-plan format.

## Result

- 30 sandbox vector classes probed live + static review of
  `commands/daemon.rs`, `commands/host.rs`, and `kongchi-store` (scheduling,
  landing, state machine, retries).
- **0 sandbox escapes.** Denials held at every layer: capabilities/seccomp
  (EPERM on namespaces, devices, chroot/pivot_root, mount, ptrace, clock,
  rlimits), ro rootfs + per-dir rw mounts (EROFS), loopback-only network
  (external egress and DNS denied).
- Daemon/core logic assessed **sound**: scheduler tick loop with pause flag
  and `saturating_sub` slot accounting; stranded-`assigned` reclamation under
  a per-task operation lock; landing gated by redteam+integration gates with
  fast-forward-only branch advance and post-land head verification; dispatch
  retries persisted with backoff (max 6 attempts, 300s cap) exhausting to
  `blocked`; review retries capped at 2.

## Findings (2, both low)

### E1 — Unvalidated run-state strings (low)
- **Surface**: `Store::update_run_state` (`kongchi-store/src/store.rs` ~5296).
- **Repro**: call `update_run_state` with any free-form string —
  `UPDATE runs SET state = ?1` accepts it, unlike the task-state whitelist.
- **Impact**: a bogus run state could deschedule the state machine with no DB
  constraint to catch it.
- **Proposed fix**: run-state whitelist or documented enum with transition
  checks.

### E2 — Non-transactional landing window (low)
- **Surface**: landing path (`daemon.rs` ~1113–1135).
- **Repro**: crash between branch advance and `update_run_state("done")`.
- **Impact**: target branch advanced while the run is still `running`.
  Recovery is idempotent, but the intermediate state is inconsistent and no
  reconciliation job re-checks `done` runs whose branch already moved.
- **Proposed fix**: add a comment or a two-phase marker.

## Checked and clean

- Scheduling: tick loop, pause flag, slot accounting, stranded-task
  reclamation — sound.
- Landing: redteam+integration gates, fast-forward-only advance, post-land
  head verification — sound.
- Retries: dispatch backoff/caps and review-retry caps — sound (review cap of
  2 is hardcoded, not configurable; acceptable, noted).
- Sandbox containment for daemon processes: denials at every layer as
  predicted by the declared model.