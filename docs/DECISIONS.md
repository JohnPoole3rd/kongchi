# Decisions

Status of the product and architecture decisions discussed for Kongchi.

## Confirmed

| # | Decision | Notes |
| --- | --- | --- |
| 1 | **NixOS-only sandbox** | The launcher keeps the `/nix/store` system view and rejects non-NixOS hosts. The generic-rootfs item is deferred, not abandoned; see `docs/FUTURE.md`. |
| 2 | **Local credential broker inside Kongchi** | The broker is part of Kongchi, not a separate service. v1 token vending is implemented; an API proxy remains a future option. See below. |
| 3 | **Auto-merge into the run branch, manual land** | Approved tasks are merged into the run branch by the scheduler. Landing the run branch onto the target branch stays an explicit human/operator action. |
| 4 | **Budget is a hard block** | A task or run that exceeds its budget is stopped and marked blocked. No automatic override. |
| 5 | **Red-team cadence** | Reviewing agents can request a red-team run when they see fit; landing also requires a completed red-team task by default, queuing one if missing. |
| 6 | **Denylist is the seccomp default** | The denylist remains the chosen default. The allowlist stays opt-in/experimental and is not on the path to becoming the default without a new decision. |
| 7 | **Resource limits** | Best-effort rlimits and cgroups are accepted for now. Disk quota and cgroup delegation are not blocking. |
| 8 | **Remove unused verifier/integrator agents** | Verification stays controller-run (the `kongchi` daemon, not an agent); landing stays explicit. The verifier and integrator agents were removed from the generated host config. |
| 9 | **Concurrency** | Measure actual usage before raising the default above 4. Scale per host after measurement. |
| 10 | **License** | GPL-3.0-or-later. Already set in `Cargo.toml` and `LICENSE`. |
| 11 | **Data retention** | Keep local run/task/evidence/review/message records and landing records indefinitely by default. Do not auto-delete. Add an explicit `kongchi prune` later if privacy requirements demand it. Secrets are never stored by Kongchi; auth exports are deleted after import. |

## Landing and controller notes

### 3. Landing (confirmed: auto-merge, manual land)

**What landing means:** Kongchi has three git levels:

1. **Task branch** — one agent's worktree (`kongchi/run_<run>/<task>`).
2. **Run branch** — the integration branch for the whole run
   (`kongchi/run/<run>`). Approved task branches are merged here.
3. **Target branch** — the project branch, usually `main`.

Landing is the final promotion of the **run branch** onto the **target branch**.
It is not the same as merging a task into the run branch; that happens earlier.
It is closest to pressing the merge button on a pull request, except it is local
and explicit. Kongchi performs a compare-and-swap update: if the target branch
has moved since the run started, landing fails rather than overwriting newer
commits, and writes a `0600` landing record with the previous and new heads.

**Current:** approved tasks merge into the run branch; landing is an explicit
`POST /runs/{id}/land` or `kongchi land`.

**Decision:** auto-merge into the run branch, manual land. The scheduler
merges approved tasks into `kongchi/run/<run>` automatically
(`scheduler.auto_merge = true`). Landing to the target branch remains an
explicit `POST /runs/{id}/land` or `kongchi land`.

Auto-land is not enabled. It would need a policy engine for risk/approval/
red-team gates, rebase-and-reverify when the target branch moves, a rollback
plan, and an audit trail of who/what approved the landing.

### 8. Controller verification (confirmed)

**What "controller" means:** the `kongchi` daemon process, not an agent. It owns
the state machine, schedules tasks, runs checks through `kongchi-sandbox`,
records evidence, dispatches OpenCode sessions, merges approved tasks, and
exposes landing. Agents are OpenCode sessions with roles (implementer, reviewer,
red-team, architect).

Verification is deterministic and controller-run. The unused verifier and
integrator agents were removed from the generated host config. If flaky checks
become a real problem, a verifier adjudicator can be added later; it would not
own the check execution.

## Broker design details still to decide

The broker is confirmed as a local part of Kongchi.

**Implemented (v1):**

- **Token vending.** The daemon serves `POST /v1/lease`; `kongchi host config
  --broker-url ... --broker-token ...` fetches a credential bundle and imports
  it into the host profile.
- **Per-host bearer tokens** from `broker-hosts.json`.
- **Audit and revocation records** in `broker_leases`: host, optional run/task,
  issued/expires timestamps, and revocation.
- **Offline behavior:** host generation fails if the broker is unreachable.
- Credential and host files must be `0600`.

**Still open:**

1. **API proxy mode.** For static-key providers the keys are still materialized
   in a host profile. An API proxy would keep keys inside the broker; it needs
   provider-specific base URLs, streaming, auth, and TLS work.
2. **OAuth refresh in the broker.** The v1 broker hands out the stored
   credential bundle; it does not yet own OAuth refresh cycles.
3. **Transport hardening.** v1 listens on loopback TCP with bearer tokens. A
   Unix socket or mTLS is the next step if hosts move to other machines.
4. **Lease enforcement.** The lease is audit metadata; revoking it records the
   revocation but cannot claw back a static key already imported into a host.
   The API proxy is what makes revocation effective.

**Recommendation:** use v1 for the current single-host setup; build the API proxy
before multi-machine or untrusted-host deployment.
