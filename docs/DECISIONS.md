# Decisions

Status of the product and architecture decisions discussed for Kongchi.

## Confirmed

| # | Decision | Notes |
| --- | --- | --- |
| 1 | **NixOS-only sandbox** | The launcher keeps the `/nix/store` system view and rejects non-NixOS hosts. The generic-rootfs item is deferred, not abandoned; see `docs/FUTURE.md`. |
| 2 | **Local credential broker inside Kongchi** | The broker is part of Kongchi, not a separate service. OpenCode instances ask Kongchi for credentials. The remaining design choice is token vending versus an API proxy; see below. |
| 4 | **Budget is a hard block** | A task or run that exceeds its budget is stopped and marked blocked. No automatic override. |
| 5 | **Red-team cadence** | Reviewing agents can request a red-team run when they see fit; additionally, run a red-team check per release. |
| 6 | **Denylist is the seccomp default** | The denylist remains the chosen default. The allowlist stays opt-in/experimental and is not on the path to becoming the default without a new decision. |
| 7 | **Resource limits** | Best-effort rlimits and cgroups are accepted for now. Disk quota and cgroup delegation are not blocking. |
| 9 | **Concurrency** | Measure actual usage before raising the default above 4. Scale per host after measurement. |
| 10 | **License** | GPL-3.0-or-later. Already set in `Cargo.toml` and `LICENSE`. |
| 11 | **Data retention** | Keep local run/task/evidence/review/message records and landing records indefinitely by default. Do not auto-delete. Add an explicit `kongchi prune` later if privacy requirements demand it. Secrets are never stored by Kongchi; auth exports are deleted after import. |

## Open

### 3. Landing authority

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

**Options:**

- **Manual land (current).** Final human control. Simple.
- **Auto-merge, manual land.** Integrate approved tasks into the run branch
  automatically; a human still promotes the run branch to the target.
- **Auto-land low-risk runs.** Land automatically when risk is low, checks are
  green, review approved, budget is within limits, and no red-team high finding
  exists.

**What auto-land needs:** a policy engine for risk/approval/red-team gates,
rebase-and-reverify when the target branch moves (the CAS protects against
overwriting, but it does not rebase), a rollback plan, and an audit trail of
who/what approved the landing.

**Recommendation:** manual land now; auto-merge/manual land next; auto-land only
after the policy engine and rollback story exist.

### 8. Verifier and integrator roles

**What "controller" means:** the `kongchi` daemon process, not an agent. It owns
the state machine, schedules tasks, runs checks through `kongchi-sandbox`,
records evidence, dispatches OpenCode sessions, merges approved tasks, and
exposes landing. Agents are OpenCode sessions with roles (implementer, reviewer,
red-team, architect, verifier, integrator).

**Current:** verification is deterministic and controller-run. The
`kongchi-verifier` and `kongchi-integrator` agents exist in the host config but
are not dispatched by the scheduler. Implementer, reviewer, red-team, and
architect have workflows.

**Options:**

- **Keep controller verification + explicit landing; remove the unused agents.**
  Simplest and most trustworthy.
- **Keep them as manual/experimental agents.** Useful for special cases, but
  they need documentation so they are not mistaken for automatic stages.
- **Build workflows:**
  - Verifier adjudicates ambiguous/flaky failures, but the controller still
    runs the checks and owns the evidence.
  - Integrator reviews the combined run diff for conflicts/API drift before an
    automatic merge, but does not own landing.

**Recommendation:** keep controller verification and explicit landing. Either
remove the unused agents or mark them manual. If verification becomes flaky,
add a verifier adjudicator; if auto-merge is added, add an integrator review
before merge, not landing authority.

## Broker design details still to decide

The broker is confirmed as a local part of Kongchi. Remaining choices:

1. **Token vending or API proxy.**
   - *Token vending:* the broker issues short-lived provider tokens; OpenCode
     hosts import them. Simpler, but tokens exist on hosts.
   - *API proxy:* OpenCode points its provider base URL at the broker; keys
     never leave the broker. Stronger isolation, more provider-specific work
     (streaming, auth, TLS).
2. **Host authentication.** Per-host bearer token over a Unix socket is the
   simplest; mTLS is stronger if hosts run on other machines.
3. **OAuth refresh.** The broker owns refresh tokens and refreshes access
   tokens; hosts never see refresh tokens.
4. **Audit and revocation.** Record host/run/task identity per issuance; revoke
   a host without re-keying providers.
5. **Offline behavior.** A host that cannot reach the broker should fail closed
   rather than use stale credentials.

**Recommendation:** start with token vending over a local Unix socket and
per-host bearer tokens; move to an API proxy only if keys-on-host is
unacceptable.
