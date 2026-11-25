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
- `kongchi packet <task>` — inspect the change set, evidence, and reviews together.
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

The server exposes `file_read`, `file_list`, `file_write`, `file_delete`, `file_move`, `file_chmod`, `glob`, and `grep`, all scoped with `openat2` and symlink/traversal rejection.

Demo target: `/home/john/kongchi-demo` contains **Orbit Dodge**, a small browser arcade game with Node logic tests, used for Kongchi dogfooding.

Generate a dedicated host for strict-mode agents:

```sh
cargo run -- host config --dir /tmp/kongchi-host \
  --mcp-url http://127.0.0.1:8787/mcp --mcp-token secret \
  --auth-from-default \
  --model-implementer deepseek/deepseek-flash \
  --model-reviewer deepseek/deepseek-flash
```

That writes an isolated OpenCode config, role agents, an empty location, and a state directory, imports your existing OpenCode credentials into the host profile, and prints the exact `opencode serve` command.

Key handling is intentionally minimal for now: `--auth-from-default` exports credentials from the trusted default profile and imports them into the host profile via `opencode auth import --standalone`, deleting the temporary export. A later broker will own provider keys/OAuth centrally and inject them into all hosts; the env-file path is intentionally not used.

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

Kongchi creates the worktree if needed, creates the OpenCode session, registers the session's MCP workspace, and prompts the agent. Verified end-to-end: a DeepSeek implementer used `kongchi_file_write` through MCP, created the file in the task worktree, and the change was submitted as a change set.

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

[opencode]
server = "http://127.0.0.1:4100"
# Prefer KONGCHI_OPENCODE_PASSWORD in the daemon environment.

[models]
implementer = "deepseek/deepseek-flash"
reviewer = "deepseek/deepseek-flash"
architect = "deepseek/deepseek-flash"
```

The scheduler only dispatches tasks in `ready` state, respects `max_concurrent`, and uses `KONGCHI_OPENCODE_PASSWORD` or `[opencode].password_file`. Default test budgets are $0.25 per task and $2.00 per run.

With `auto_review = true` (the default), a submitted task is reviewed automatically by `kongchi-reviewer`. The reviewer gets the blind change set and must return a JSON verdict; malformed output is retried up to two abstains. Approved tasks can merge into the run branch; final landing is explicit:

```sh
curl -X POST http://127.0.0.1:8787/api/v1/runs/<run-id>/land
```

Landing performs a CAS update of the target branch from the run branch and writes a `0600` landing record under `~/.local/share/kongchi/landing/`.

The shell sandbox is next.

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
