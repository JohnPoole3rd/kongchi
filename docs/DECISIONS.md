# Decisions

Status of the product and architecture decisions discussed for Kongchi.

## Confirmed

| # | Decision | Notes |
| --- | --- | --- |
| 1 | **NixOS-only sandbox** | The launcher keeps the `/nix/store` system view and rejects non-NixOS hosts. The generic-rootfs item is deferred, not abandoned; see `docs/FUTURE.md`. |
| 2 | **Local credential broker inside Kongchi is mandatory** | The broker is part of Kongchi, not a separate service. It always runs with the daemon and is a provider API proxy; hosts cannot reach a model provider any other way. The only exception is the developer-only `--auth-from-default` fallback. See below. |
| 3 | **Auto-merge into the run branch, manual land** | Approved tasks are merged into the run branch by the scheduler. Landing the run branch onto the target branch stays an explicit human/operator action, and is refused while any task is not `merged` or `cancelled`. |
| 3a | **Merge conflicts become resolver tasks** | A conflict is treated as a separate repair step, not a failed task. Kongchi persists the conflict, creates a worktree that already contains the conflict markers, and dispatches a `conflict` task. The original task stays approved. See below. |
| 4 | **Budget is a hard block** | A task or run that exceeds its budget is stopped and marked blocked. No automatic override. |
| 5 | **Red-team cadence** | Reviewing agents can request a red-team run when they see fit; landing also requires a completed red-team task by default, queuing one if missing. |
| 6 | **Denylist is the seccomp default** | The denylist remains the chosen default. The allowlist stays opt-in/experimental and is not on the path to becoming the default without a new decision. |
| 7 | **Resource limits** | Best-effort rlimits and cgroups are accepted for now. Cgroup v2 memory/pids/CPU limits, `memory.oom.group`, and `cgroup.kill` are implemented but optional: they degrade to rlimits when controllers are not delegated, and Kongchi never runs as root. Disk quota and cgroup delegation are not blocking. |
| 8 | **Remove unused verifier agent** | Verification stays controller-run (the `kongchi` daemon, not an agent); landing stays explicit. The standalone verifier agent was removed. The final integration task is an implementer task with a dedicated prompt, not a separate host agent. |
| 9 | **Concurrency** | The scheduler default stays 8. A 60-task run against the Orbit Dodge clone reached **60 concurrent agent sessions** (held ~50 s), all 60 submitted in 163 s with 0 errors, ~$0.075 model spend, and ~1.45 GB host RSS on a 24 GB machine. That measurement predated parallel dispatch; `ready` tasks are now dispatched in parallel, and a post-change 60-task burst peaked at **59 concurrent** with all 60 submitted in 105 s. Raise `max_concurrent` per host after measuring that host. See `docs/CONCURRENCY.md`. |
| 10 | **License** | GPL-3.0-or-later. Already set in `Cargo.toml` and `LICENSE`. |
| 11 | **Data retention** | Keep local run/task/evidence/review/message records and landing records indefinitely by default. Do not auto-delete. Add an explicit `kongchi prune` later if privacy requirements demand it. Secrets are never stored by Kongchi; auth exports are deleted after import. |
| 12 | **Single machine for now** | No multi-machine deployment is planned. The broker defaults to loopback HTTP; TLS, mTLS, and Unix-socket transport stay built in but unused. Revisiting this needs a new decision. |
| 13 | **Restart recovery** | On startup the daemon reconciles `starting`/`running` agent sessions: reattach to live implementer and reviewer sessions, stop orphaned sessions for tasks that moved on, and mark tasks blocked when the host session is gone. |
| 14 | **Review recovery** | A reviewer reply that is not valid JSON or has an unsupported verdict gets one corrective turn in the same session; if it is still unusable, the task moves to `review_error` for human action and is not retried in a fresh reviewer session. A `request_changes` verdict re-dispatches the implementer only when at least one finding names a concrete file inside the task's owned scope, and only for the initial attempt plus one retry; otherwise the task moves to `awaiting_human_merge`. Severity labels are not used for retry decisions. `block` is reserved for security, data loss, or host escape; other defects use `request_changes`. |
| 15 | **Operator console is loopback-only** | The daemon serves the web console and its API only when bound to a loopback address. It exposes settings, provider secrets management, and operator chat, so remote exposure requires a separate authenticated proxy and a new decision. |
| 16 | **Operator bridge is per repo** | Each repository gets its own `kongchi-operator` session, chat history, and workspace. The gated MCP toolset (`operator_context`, `run_*`, `task_*`, `review_inbox`, and the note/playbook tools) is bound to that repository and cannot read or change runs/tasks in another repo. File and shell tools are denied to operator sessions; the agent plans, delegates, messages, and curates knowledge instead of editing code. It ends its turn after acting and is woken by agent messages instead of sleeping or polling. |
| 17 | **Broker is always on** | `BrokerConfig.enabled` was removed. The daemon starts the broker on every boot, creates an empty `broker-hosts.json` on first run, and allows empty hosts/providers. `kongchi host config` requires `--broker-url`/`--broker-token`; `--broker-lease` was removed. |
| 18 | **Live broker management** | Providers and hosts are mutable at runtime from the console (`Settings → Providers` and `Settings → Broker clients`). Changes are validated, persisted atomically, and applied to the running broker without a restart. |
| 19 | **Control-plane request guard** | The whole daemon API requires a loopback `Host`, a matching loopback `Origin` when present, same-origin/none fetch metadata, and JSON content type on mutations. MCP session workspaces must match the task worktree or an operator workspace. This blocks DNS-rebinding and cross-site simple requests on top of the loopback bind. |
| 20 | **Managed OpenCode host** | The daemon starts and supervises a dedicated `opencode serve` process by default, with a broker-backed profile and an automatically enabled MCP server. The console exposes status and restart, not a server URL/password. External hosts remain available with `[opencode] external = true`. |
| 21 | **MCP is always on** | The daemon mounts its MCP server unconditionally, like the broker. Managed hosts receive a generated token in their profile; no `--mcp-root`/`--mcp-token` is needed. External hosts can set a fixed token with `--mcp-token`. |
| 38 | **Multi-user console and repository access** | The loopback console requires a password session. The first administrator is created with a setup code from the daemon's `0600` control token. Users have a name, display color, Argon2id password hash, and an optional `is_admin` tag. Administrators manage users, grant repos, change global settings, and approve devshells; regular users see only granted repositories. Every console route is authenticated, administrator routes are checked separately, run/task/session IDs are resolved to their repository before access, and all mutations are attributed in a bounded audit log. Operator chat messages are prefixed with the authenticated user's name. The local CLI uses the control token instead of a browser session. |
| 37 | **Operator Nix environments and approved devshells** | The operator may select nixpkgs attribute paths for a run; Kongchi builds a read-only `buildEnv` profile from pinned nixpkgs on the host and injects its allowlisted environment into task sandboxes. A repository devshell is optional: Kongchi hashes the base commit ID plus tracked Nix files and `flake.lock` (the lock is required; limits fail closed), stores each revision, and uses it only after a human approves that exact hash. Every new base commit is a new pending revision, because Nix can read any tracked file. Capture uses a clean base worktree and a `nix develop --profile` GC root with the Nix build sandbox required. Captured search paths are filtered to immutable store/system roots; task-writable `/work`, `/tmp`, and `/home/agent` entries are dropped. Unapproved, rejected, or failed devshells fall back to selected packages, then the baseline. Nix is a hard daemon dependency. The sandbox never runs Nix or sees network access; it receives only an env file pointing at read-only store paths. |
| 36 | **Nix-backed verification** | Checks using `nix build` or `nix flake check` run on the host through the Nix daemon so the repository's flake `checks` derivation can build and test the submitted tree in Nix's build sandbox. `nix run`, `nix shell`, `nix develop`, `--impure`, `--no-sandbox`, and `--option` are rejected on this path; all other checks continue to run through `kongchi-sandbox`. Nix is a hard dependency for this path; a missing or failing Nix check is failed/unverified, never silently passed. The check runs in the task worktree; stdout/stderr are captured and a timeout is a check failure, never a hang. Host Nix checks get a separate `scheduler.nix_timeout_secs` (default 1800 s) because cold Nix builds can exceed the 300 s sandbox shell timeout. |
| 35 | **Parallel planning by file ownership** | Operators and architects plan for parallelism by assigning each central file (`daemon.rs`, `web.rs`, `app.js`, `store.rs`) to one owner, preferably a dedicated wiring/integration task, and putting independent features in new module files. The plan note includes a lane table (lane, task, files, depends on). Scope serialization is a safety net, not the plan; many tasks claiming one central file is a planning failure. Section/function names in specs are advisory, not locks. |
| 34 | **Fail-closed verification** | Configured checks win. If a repo has no configured checks, the controller autodetects from tracked project markers (`Cargo.toml`, `package.json`, `pyproject.toml`, `setup.py`, `go.mod`, `Gemfile`). If none are found, or the command is unavailable, the changeset is `unverified`: review may continue, automatic merging is skipped, and a human must merge it or configure checks. “No checks” is never treated as a pass. |
| 33 | **Task file scopes and scope dependencies** | Tasks can declare relative file or directory paths in `task_files`. Overlapping tasks in the same run are serialized automatically: among ready tasks the earlier one runs, and the later one stays ready but is not dispatched until the owner merges or is cancelled. Active tasks (assigned/running/submitted/reviewing/changes_requested/approved) block; draft and blocked tasks do not. Exact paths, directory prefixes, and glob prefixes overlap; empty scope means no claim; read-only roles claim nothing; `.git`, `.kongchi`, `.env`, control characters, absolute paths, and `..` are denied. Section/function names in specs are advisory, not locks. The controller injects `<task_scope>` into worker and reviewer prompts, shows owned paths in the console, and shows `waiting on …` in the Runs blocker list. |
| 32 | **Integration gate** | A run with two or more code tasks gets one final `integrator` task once every code task is `merged` or `cancelled` and at least one has merged. Single-task runs and all-cancelled runs get none; the gate keys off the number of code tasks, not the merged count. The integrator starts from the current run branch, checks assembled behaviour and user-facing entry points, fixes missing wiring, and writes a handoff note. Landing refuses to proceed until that task merges, unless the integration gate is disabled or the integrator was explicitly cancelled. The gate creates the integrator itself, so no separate wiring task is needed. |
| 31 | **Read-only planning** | Architect sessions can read files and write notes, but cannot edit repository files or run shell. Reviewers can read files and grep to verify code, but cannot write or run shell. The plan is the note `plans/<run-id>`, not a committed PLAN.md. An architect task that finishes without repository changes is marked merged; its plan note is the deliverable. |
| 30 | **Context discipline** | Hard validation caps are 600 characters for a run goal and 200 for a task title. The operator system prompt and MCP tool descriptions ask for 300 and 120 so detail lands in notes. The controller injects bounded slices, not whole notes. Every non-red-team worker prompt and every reviewer prompt gets the approved playbook, the run plan (head 6000 bytes), the task spec (head 4000 bytes), and a pinned-note index (12 paths); worker prompts also get unread agent messages (2000 bytes each, 8000 total). Reviewer prompts add the task's own handoff (head 3000 bytes); integrator prompts add sibling handoffs (3000 bytes each, 8000 total). Truncation is marked with a byte count, and an open code fence is closed first. Red-team prompts get none of these. Detailed specs belong in notes, not in titles; this keeps every re-dispatch from re-sending a multi-kilobyte title. |
| 29 | **Review retry** | A blocked or cancelled task with a change set can be requeued for review without rerunning the implementer. Retry discards only abstain reviews for the current head, then sets the task to submitted. It refuses when a decisive review already exists. Available to the operator as `task_retry_review` and to the human from the inbox. |
| 28 | **Run deletion** | The Runs tab exposes a remove action. Deleting a run first moves it out of the scheduler, removes its branches/worktrees, then deletes the run row; tasks and dependent records cascade. It removes the landing bundle too. Deletion is refused while any agent for that run is active. |
| 27 | **Task state authority** | Only `ready` and `changes_requested` tasks dispatch. Dispatch claims the task atomically, rechecks state before sandbox creation and before the session prompt, and only then moves it to `running`. `cancelled` is terminal for automation: cancel is atomic, signals running sessions, stops the monitor, and rejects later submissions. Explicit `ready` from the operator/human is the only revive path. |
| 26 | **Task worktrees follow the run branch** | A newly dispatched task starts from the current `kongchi/run/<run>` head, not the run's original base commit. This lets later tasks see merged modules. If a task has an untouched worktree on an older base and no change set, Kongchi removes and recreates it from the current run head; worktrees with changes are preserved. |
| 25 | **Blocked-task operator wake** | The operator waker queues one `blocked` operator message per task that enters `blocked`, with the task id, title, role, run, and repository. It wakes the operator once to inspect and either retry, cancel, or adjust the plan. The notification is not repeated while the task remains blocked. |
| 24 | **Run-scoped peer directory** | Worker agents get `peer_list`, which returns the task id, title, role, state, priority, and active-session status for tasks in the caller's run. It excludes merged/cancelled tasks unless `include_done` is set. Cross-run and cross-repository peers are never returned. This lets implementers and reviewers find each other directly for handoffs and conflict coordination instead of relying on the operator to introduce them. |
| 22 | **Operator delegation loop** | Agents send structured reports/escalations to the repo operator with `operator_message`; the daemon wakes the operator session for that repo. The operator can read/ack and message agents but cannot edit code. Messages persist in `operator_messages`, with a 20/hour per-task limit. |
| 23 | **Repo notes and approved playbook** | Agents share repo-scoped notes stored in SQLite, organized by implicit folder paths; no note files are written to the repository. Notes are reference data, never instructions: the controller injects bounded slices of the run plan (`plans/<run-id>`), task spec, pinned-note index, unread messages (worker prompts), the task handoff (reviewer prompts), and sibling handoffs (integrator prompts), but no other note bodies (see decision 30). A separate approved playbook is injected into every non-red-team worker and reviewer prompt; the operator can only propose changes and a human must approve them. Notes/playbook survive repo removal from the sidebar. |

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
If the target branch is checked out in a worktree, Kongchi fast-forwards that
worktree as well so its index and files match the new head. Tracked local
changes in that worktree block landing instead of being overwritten.

**Current:** approved tasks merge into the run branch; landing is an explicit
`POST /runs/{id}/land` or `kongchi land`.

**Decision:** auto-merge into the run branch, manual land. The scheduler
merges approved tasks into `kongchi/run/<run>` automatically
(`scheduler.auto_merge = true`). Landing to the target branch remains an
explicit `POST /runs/{id}/land` or `kongchi land`.

After a successful landing, Kongchi deletes the run’s task branches, the run
branch, and the run’s worktrees. The landed commits are already on the target
branch and the landing bundle records the previous and new heads, so the
deleted branches are only clutter. A landed run exposes
`POST /runs/{id}/cleanup` (and **Clean up branches** in the console) to retry
cleanup if a worktree could not be removed.

The console’s **Runs** tab shows each run’s target branch, landing readiness,
and the exact tasks blocking landing. Approve and merge in the Inbox until the
blocker list is empty, then land from Runs. Draft tasks block landing and
appear in the Inbox with **Queue task** and **Cancel** actions.

Auto-land is not enabled. It would need a policy engine for risk/approval/
red-team gates, rebase-and-reverify when the target branch moves, a rollback
plan, and an audit trail of who/what approved the landing.

### 3a. Merge conflicts (confirmed)

A merge conflict is a repair step, not an implementation failure. Kongchi does
not rerun the original implementer: the approved commits are already valid and
a retry would usually reproduce the same conflict.

When `merge_task_inner` fails with a conflict:

1. The half-finished merge in the integration worktree is aborted. The run
   branch is unchanged.
2. Kongchi records a `merge_conflicts` row with the run head, the task head,
   and the conflicted files.
3. It creates a dedicated worktree and branch from the current run head, merges
   the approved task branch into it, and leaves the conflict markers in place.
4. It creates a task with role `conflict` and only that task is dispatched. The
   task text lists the conflicted files, says to combine both sides and remove
   every marker, and repeats that agents must not run git or commit. The
   original task remains `approved`.
5. The resolver edits files like any other task. Kongchi commits its worktree,
   reviews/verifies it through the normal path, and merges the resolver branch
   into the run branch.
6. When that merge succeeds, the original task becomes `merged` and the
   conflict becomes `resolved`.

If the resolver is blocked or cancelled, the conflict becomes `manual` and the
original task becomes `blocked`. Retrying the resolver task from the inbox is
the manual recovery path; the same conflict worktree and markers are reused.
While a conflict is active or manual, the original task is skipped by
auto-merge and its inbox card offers no approve/merge action.

A resolver that conflicts again does not spawn another resolver: the conflict
becomes `manual` immediately, so automatic resolution is limited to one attempt.

### 8. Controller verification (confirmed)

**What "controller" means:** the `kongchi` daemon process, not an agent. It owns
the state machine, schedules tasks, runs checks through `kongchi-sandbox`,
records evidence, dispatches OpenCode sessions, merges approved tasks, and
exposes landing. Agents are OpenCode sessions with roles (implementer, reviewer,
red-team, architect).

Verification is deterministic and controller-run. Reviewers may use read-only
file tools to inspect a truncated diff, but they cannot edit files or run shell.
The controller also queues a final integration task for multi-task runs; that
task is an implementer agent with a dedicated prompt, not a separate host agent.
Its job is to start from the assembled run branch, find code that was merged but
never wired into the product, and fix only the missing glue before landing.

## Broker

The broker is a local part of Kongchi and is a **provider API proxy**. It always
runs with the daemon. All OpenCode providers point at `/proxy/<provider>`; the
real provider credentials stay in the broker. Hosts created through the console
can be enabled, disabled, rotated, and deleted live; providers can be added,
edited, and removed live.

**Implemented:**

- Proxy routes for bearer, `x-api-key`, generic OAuth2, and OpenAI OAuth.
- OpenAI OAuth: Codex client ID/token endpoint, JSON refresh with form fallback,
  rotated refresh-token persistence, `chatgpt_account_id` JWT extraction, and
  the required `chatgpt-account-id`, `OpenAI-Beta`, `originator`, and
  `session_id` headers.
- Per-host policy: enabled/disabled, provider allowlist, model allowlist.
- Per-host bearer tokens; admin token or `admin: true` hosts.
- Admin endpoints and `kongchi broker` CLI: hosts, providers, requests,
  disable/enable/rotate, provider allowlist, encrypt.
- `GET /v1/requests` audit records with host/provider/model/status/latency.
- Per-host and per-provider rate limits.
- Fail-closed model policy: ambiguous, duplicate, non-string, or missing
  `model` bodies are rejected when an allowlist is configured.
- Header, method, and path hardening: `Connection`-named and `x-kongchi-*`
  headers stripped, method allowlist, encoded traversal and control characters
  rejected.
- Single-flight OAuth refresh per provider with clamped expiry.
- Optional AES-256-GCM encryption for broker JSON, with `kongchi broker
  encrypt` and an `encryption_key_file`; secret writes use a random
  `create_new` temp file.
- Built-in TLS and optional client-certificate mTLS (`tls_client_ca_file`);
  the admin CLI supports client certs and a private CA.
- Unix-socket transport via `bind = "unix:/path"` (mode 0600).
- `kongchi host config --broker-url` writes provider `baseURL` overrides and
  model entries; provider keys are not imported.
- Request/response streaming, including SSE; request bodies capped at 32 MB.
- Loopback-only bind by default; `allow_remote` requires a public URL and TLS
  in front.

**Out of scope by decision:**

- GitHub Copilot OAuth.
- OS-keyring-backed key storage; AES-GCM file encryption is the chosen
  at-rest mechanism.
- Provider-specific OAuth adapters other than OpenAI.

**Still open:**

1. **OpenCode host mTLS.** The broker verifies client certificates, but the
   OpenCode provider transport does not carry client certs. Host runtime mTLS
   needs a local TLS proxy; the admin CLI and host config fetch work directly.
2. **Real-credential OpenAI OAuth test.** The wire format is covered by a mock
   test; a live ChatGPT login test remains for later.
3. **Ongoing broker fuzzing.** The adversarial matrix in `docs/BROKER.md` now
   covers policy bypass, header smuggling, method restrictions, encoded paths,
   live host/provider mutation, OAuth refresh races, and secret-file writes. A
   continuous fuzz target for request headers and JSON bodies is still useful.

**Decision:** the broker proxy is the only supported path. The old token-vending
lease flow is removed; the developer-only `--auth-from-default` fallback remains
for local debugging.
