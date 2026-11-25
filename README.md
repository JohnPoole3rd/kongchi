# Kongchi

Kongchi is a Rust orchestrator for many OpenCode coding agents. It plans work into a task DAG, gives every task a role, worktree, scope, budget, and acceptance criteria, mediates file/shell/git/communication through MCP, runs evidence-first reviews, and integrates approved work.

This repository is at the start of implementation. The authoritative design is in `/home/john/.opencode/plan/kongchi/FINAL-PLAN.md`.

## Current milestone

A working Rust workspace and the first operational slice:

- `kongchi doctor` — checks the host, sandbox prerequisites, OpenCode service discovery, authentication, and version.
- `kongchi info` — reads `/api/info` from the running OpenCode service.
- `kongchi config` — reads the ordered effective OpenCode config documents for a location, with secret redaction in JSON output.
- `kongchi probe` — creates a disposable OpenCode session, prompts it, waits for completion, reads the reply, and deletes it.
- `kongchi mcp --root <dir>` — serves task-scoped file tools over MCP stdio.
- `kongchi daemon` — runs the HTTP daemon (`/health`, runs, tasks, worktrees) and optionally mounts MCP over Streamable HTTP.
- `kongchi init` — creates user config and a repository-local `.kongchi/repo.toml`.
- `kongchi status` — reports local state, the run count, and configuration.
- `kongchi tasks <run>` / `kongchi task <id>` — inspect task records.
- `kongchi changeset <task>` — inspect the latest submitted change set.
- `kongchi packet <task>` — inspect the change set, evidence, reviews, and agent messages together.
- `kongchi land <run>` — ask the daemon to land a run's branch on its target branch.
- `kongchi host config` — generate a strict-mode OpenCode host config and role agents.

The SQLite store holds runs and tasks. The daemon can create and list runs and tasks:

```sh
curl -s -X POST http://127.0.0.1:8787/api/v1/runs \
  -H 'content-type: application/json' \
  -d '{"goal":"add rate limiting","repo":"/path/to/repo"}'

curl -s -X POST http://127.0.0.1:8787/api/v1/runs/<run-id>/tasks \
  -H 'content-type: application/json' \
  -d '{"title":"add task API"}'

curl -s -X POST http://127.0.0.1:8787/api/v1/tasks/<task-id>/worktree

# After editing the worktree:
curl -s -X POST http://127.0.0.1:8787/api/v1/tasks/<task-id>/submit \
  -H 'content-type: application/json' \
  -d '{"summary":"add rate limiter"}'
```

Worktrees are real git branches under `~/.local/share/kongchi/worktrees/<run>/<task>`, created from the run's repo and base ref. Submit commits the worktree with `Kongchi-Task`/`Kongchi-Run` trailers, records a change set with the head SHA, diff hash, and changed files, and moves the task to `submitted`.

Evidence and reviews bind to the submitted SHA. An `approve` review moves the task to `approved`; `request_changes` moves it to `changes_requested`; a review with a different head SHA is rejected.

MCP file tools are available over stdio and Streamable HTTP:

```sh
cargo run -- mcp --root /path/to/task-worktree

# HTTP (bearer auth)
cargo run -- daemon --mcp-root /path/to/default-worktree --mcp-token secret
```

HTTP MCP is session-aware. Register an OpenCode session's worktree, then the agent's MCP calls are routed by `_meta["ai.opencode/sessionID"]`:

```sh
curl -s -X POST http://127.0.0.1:8787/api/v1/mcp/sessions \
  -H 'Authorization: Bearer secret' \
  -H 'content-type: application/json' \
  -d '{"session_id":"ses_...","root":"/path/to/task-worktree"}'
```

The server exposes `file_read`, `file_list`, `file_write`, `file_delete`, `file_move`, `file_chmod`, `glob`, and `grep`, all scoped with `openat2` and symlink/traversal rejection, plus `shell_run`, which executes a command inside the task sandbox and returns exit code, stdout, stderr, timeout state, and sandbox attestation.

Agents can also message each other across tasks in the same run with `agent_whoami`, `message_send`, `message_inbox`, and `message_ack`. Messages are stored in SQLite, bound to the sender's session and task, rejected across runs, and injected into the recipient's next implementer or reviewer prompt. Registering a session can bind it to a task for messaging:

```sh
curl -s -X POST http://127.0.0.1:8787/api/v1/mcp/sessions \
  -H 'Authorization: Bearer secret' \
  -H 'content-type: application/json' \
  -d '{"session_id":"ses_...","root":"/path/to/worktree","task_id":"tsk_...","role":"implementer"}'
```

Demo target: `/home/john/kongchi-demo` contains **Orbit Dodge**, a small browser arcade game with Node logic tests, used for Kongchi dogfooding.

Generate a dedicated host for strict-mode agents:

```sh
cargo run -- host config --dir /tmp/kongchi-host \
  --mcp-url http://127.0.0.1:8787/mcp --mcp-token secret \
  --broker-url http://127.0.0.1:8788 \
  --broker-token "$KONGCHI_BROKER_TOKEN" \
  --model-implementer deepseek/deepseek-flash \
  --model-reviewer deepseek/deepseek-flash
```

That writes an isolated OpenCode config, role agents, an empty location, and a state directory, fetches a credential lease from the local Kongchi broker, imports it into the host profile, and prints the exact `opencode serve` command.

Enable the broker in the daemon config:

```toml
[broker]
enabled = true
bind = "127.0.0.1:8788"
credentials_file = "/home/john/.config/kongchi/broker-credentials.json"
hosts_file = "/home/john/.config/kongchi/broker-hosts.json"
lease_secs = 3600
```

`broker-credentials.json` is the `opencode auth export` array; `broker-hosts.json` maps host tokens to names:

```json
{"hosts":[{"name":"host-a","token":"..."}]}
```

Both files must be mode `0600`. Hosts request `POST /v1/lease` with their token, list their leases with `GET /v1/leases`, and revoke with `DELETE /v1/leases/{id}`. This is token vending: the broker is the central source and audit point, but provider keys are still materialized in a host profile for static-key providers. An API-proxy mode that keeps keys inside the broker is the next broker step.

`--auth-from-default` remains a development fallback that copies credentials from the trusted default profile.

Dispatch a task to a running host:

```sh
curl -s -X POST http://127.0.0.1:8787/api/v1/tasks/<task-id>/dispatch \
  -H 'content-type: application/json' \
  -d '{
    "server":"http://127.0.0.1:4100",
    "password":"<host password>",
    "model":"deepseek/deepseek-flash"
  }'
```

Kongchi creates the worktree if needed, creates the OpenCode session, registers the session's MCP workspace, and prompts the agent. When the implementer session goes idle, Kongchi commits the worktree and submits the change set automatically; the scheduler then verifies and reviews it. Verified end-to-end: a DeepSeek implementer used `kongchi_file_write` through MCP, the task auto-submitted, a repository check passed in the sandbox, the reviewer retried one malformed verdict and approved, and the run landed on `main`.

## Scheduler modes

Runs have two modes:

- `auto` — ready tasks dispatch immediately.
- `plan_approval` — tasks stay `draft` until `POST /api/v1/runs/{id}/plan/approve`, which moves them to `ready` and starts the run.

Enable the scheduler in `~/.config/kongchi/kongchi.toml`:

```toml
[scheduler]
enabled = true
interval_secs = 2
max_concurrent = 4
auto_review = true
auto_merge = true
require_redteam_for_landing = true

[opencode]
server = "http://127.0.0.1:4100"
# Prefer KONGCHI_OPENCODE_PASSWORD in the daemon environment.

[models]
implementer = "deepseek/deepseek-flash"
reviewer = "deepseek/deepseek-flash"
architect = "deepseek/deepseek-flash"
redteam = "deepseek/deepseek-flash"
```

The scheduler only dispatches tasks in `ready` state, respects `max_concurrent`, and uses `KONGCHI_OPENCODE_PASSWORD` or `[opencode].password_file`. Default test budgets are $0.25 per task and $2.00 per run.

Submitted tasks are verified before review. Kongchi reads `checks` from the repository's `.kongchi/repo.toml` on the base checkout (never from the agent's worktree), runs each command in the task sandbox against a fresh commit, and records `verify` evidence bound to the change set. A failing check moves the task to `changes_requested`; a sandbox setup failure moves it to `blocked`. A task with no configured checks passes trivially.

```toml
# .kongchi/repo.toml
base_branch = "main"
checks = ["npm test", "cargo test"]
```

Checks are trusted commands from the repository configuration, not agent output.

With `auto_review = true` (the default), a verified task is reviewed automatically by `kongchi-reviewer`. The reviewer gets the blind change set and must return a JSON verdict; malformed output is retried up to two abstains. Approved tasks are merged into the run branch automatically when `auto_merge = true`. Landing stays explicit:

```sh
kongchi land <run-id>
# or: curl -X POST http://127.0.0.1:8787/api/v1/runs/<run-id>/land
```

With `require_redteam_for_landing = true` (the default), landing checks for a completed red-team task in the run. If none exists, it queues one and returns a conflict; retry landing after it completes. Landing performs a CAS update of the target branch from the run branch and writes a `0600` landing record under `~/.local/share/kongchi/landing/`.

## Shell sandbox

`kongchi-sandbox` starts a rootless user/mount/PID/network/IPC/UTS/cgroup/time namespace, builds a disposable root filesystem, and runs one command under these confinement layers:

- Linux namespaces: no network except a private loopback interface; private cgroup and clock views.
- Landlock: read/execute on the system view; write only below `/work`, `/tmp`, `/home/agent`, and `/dev`. Abstract Unix sockets and signals are scoped to the sandbox.
- Seccomp: a deny list for mount, namespace, keyring, BPF, ptrace, module, clock, and io_uring surfaces. An experimental allowlist is available with `KONGCHI_SECCOMP_ALLOWLIST=1`.
- Capabilities: all effective, permitted, inheritable, ambient, and bounding capabilities are dropped before task code runs, so a task cannot write file-capability xattrs onto the host-backed worktree.
- Read-only root: after setup, the root is remounted read-only; system paths reject metadata changes with `EROFS`. `/etc/passwd`, `/etc/group`, `/etc/nsswitch.conf`, and `/etc/hosts` are synthetic, and host-global proc files are masked.
- Limits and cleanup: rlimits include a 4 GiB address-space cap; cgroup v2 memory/pids/CPU limits are applied when the host delegates them. Worktree artifacts are sanitized after each run by stripping capability xattrs and setuid/setgid bits.

The launcher fails closed: if Landlock or seccomp cannot be installed, the command does not run. Worktree `.git` metadata is replaced with a read-only disposable copy so a task cannot corrupt the host repository. `/dev/null` and friends are regular-file stand-ins because this kernel denies device-node creation inside an unprivileged user namespace; real device nodes remain a host-base follow-up.

The current launcher builds the system view from `/nix/store` and requires a NixOS-style host. Non-NixOS layouts are rejected rather than being copied or bound unsafely.

The threat model, tested escape attempts, and remaining limitations are in [`docs/SANDBOX.md`](docs/SANDBOX.md). The deterministic red-team suite is:

```sh
cargo test -p kongchi-sandbox --test red_team -- --nocapture
```

Probe and run it directly:

```sh
cargo run -p kongchi-sandbox -- probe
cargo run -p kongchi-sandbox -- run --root /path/to/task-worktree --timeout 300 -- /bin/sh -lc 'pwd; ls'
```

Optional configuration:

```toml
[sandbox]
binary = "/path/to/kongchi-sandbox"   # default: sibling of the kongchi binary
shell_timeout_secs = 300
```

### Red-team agent

The `kongchi-redteam` role is a normal host agent that attacks the sandbox through `kongchi_shell_run` and writes its findings to `/work/REDTEAM.md`. It cannot edit product code or files outside `/work`, and it runs under the same sandbox as every other task.

Any agent can ask for one with the `request_redteam` MCP tool:

```json
{"focus":"probe file capabilities and /work boundary","reason":"reviewer wants a second opinion"}
```

That creates a `role=redteam` task in the caller's run, moves it to `ready`, and queues a handoff message with the focus. The scheduler dispatches it to `kongchi-redteam`, using `[models].redteam` (DeepSeek Flash by default). The agent replies to the requesting task with a summary through `message_send`. Repository checks are skipped for red-team reports; the normal reviewer can still review the report diff. Inspect the result with `kongchi packet <task-id>`.

Operators can also create a task with `{"role":"redteam"}` through the normal task API.

The agent role is generated by `kongchi host config` alongside the implementer, reviewer, and architect roles. The scheduler dispatches implementer, redteam, and architect tasks; verification is controller-run and landing is explicit. The deterministic suite above remains the source of truth; the agent is an exploratory layer that can discover new vectors, which should then be added to the suite. An example report is in [`docs/redteam/2026-11-25-sandbox.md`](docs/redteam/2026-11-25-sandbox.md).

## Build

Rust 1.85+ is required. On NixOS:

```sh
nix develop
cargo build
cargo test
```

Or without the dev shell:

```sh
nix shell nixpkgs#cargo nixpkgs#rustc -c cargo test
```

## Try it

```sh
cargo run -- doctor
cargo run -- info
cargo run -- config --location .
cargo run -- probe --yes
cargo run -- daemon --bind 127.0.0.1:8787
cargo run -- init --repo .
```

`probe --yes` makes a real model call and may incur cost. It uses the read-only `plan` agent, a temporary location, and deletes the session afterward.

`doctor` returns non-zero on a hard failure. `--strict` also treats warnings (such as an OpenCode version below the production policy floor) as failures. `--json` emits machine-readable output.

## Configuration

User configuration lives at `~/.config/kongchi/kongchi.toml`; state lives under `~/.local/share/kongchi`. Repository configuration lives at `.kongchi/repo.toml`.

OpenCode discovery uses, in order:

1. `--server <url>`
2. `OPENCODE_SERVER`
3. `opencode service status`

The Basic-auth password comes from `OPENCODE_PASSWORD` or `~/.config/opencode/service.json`.

## Future work

Two deliberate follow-ups are documented in [`docs/FUTURE.md`](docs/FUTURE.md):

- **Deferred: remove the NixOS requirement from the sandbox**: Kongchi is NixOS-only for now; a generic read-only Linux base tree is documented for later.
- **Central provider key / OAuth broker**: replace per-host credential copying with short-lived, host-scoped credentials and an audit trail.

Confirmed decisions and the remaining open questions are tracked in [`docs/DECISIONS.md`](docs/DECISIONS.md).

## License

Kongchi is licensed under the GNU General Public License, version 3 or later. See [`LICENSE`](LICENSE).
