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

## Broker

The broker is a local part of Kongchi and is a **provider API proxy**. All
OpenCode providers point at `/proxy/<provider>`; the real provider credentials
stay in the broker.

**Implemented:**

- Proxy routes for bearer, `x-api-key`, and generic OAuth2 providers.
- Per-host policy: enabled/disabled, provider allowlist, model allowlist.
- Per-host bearer tokens; admin token or `admin: true` hosts.
- `GET /v1/hosts`, disable/enable/rotate, provider-allowlist updates, and
  `GET /v1/providers`.
- OAuth2 refresh-token exchange with an in-memory access-token cache.
- `kongchi host config --broker-url` writes provider `baseURL` overrides and
  uses the host token as the OpenCode API key; provider keys are not imported.
- Request/response streaming, including SSE; request bodies capped at 32 MB.
- Legacy lease endpoints (`/v1/lease`, `/v1/leases`) remain for
  `--broker-lease`.
- Loopback-only bind by default; `allow_remote` requires a public URL and TLS
  in front.

**Still open:**

1. **Provider-specific OAuth adapters.** Generic OAuth2 refresh covers standard
   providers; GitHub Copilot and other token-exchange flows may need adapters.
2. **Credential storage.** Provider secrets live in a `0600` JSON file. Add
   OS-keyring or encrypted-at-rest storage and memory hygiene.
3. **Admin CLI.** Host token creation/rotation, provider policy, and lease
   inspection are currently HTTP/JSON-file operations.
4. **Transport hardening.** Unix socket or mTLS for multi-machine use; TLS
   termination is not built in.
5. **Rate limits and abuse controls.** Per-host request/rate limits and
   per-provider quotas.
6. **Broker red-team.** Token brute force, policy bypass, header smuggling,
   SSRF/path handling, and OAuth refresh abuse.
7. **Audit coverage.** Lease records exist; proxy requests are not yet recorded
   with host/provider/model identity.

**Decision:** proxy mode is the direction. Use the legacy lease mode only as a
compatibility fallback.
