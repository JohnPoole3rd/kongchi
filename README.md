<p align="center">
  <img src="docs/assets/kongchi-hero.svg" alt="Kongchi — a local control plane for many coding agents" width="100%">
</p>

<h1 align="center">Kongchi</h1>

<p align="center">
  <strong>A local control plane for many coding agents.</strong><br>
  Plan the work. Isolate the agents. Verify the code before it lands.
</p>

<p align="center">
  <a href="https://codeberg.org/JohnPoole3rd/kongchi"><img alt="Codeberg" src="https://img.shields.io/badge/Codeberg-source-2185D0"></a>
  <img alt="Rust" src="https://img.shields.io/badge/Rust-2021-orange?logo=rust&logoColor=white">
  <img alt="Nix" src="https://img.shields.io/badge/Nix-flakes-5277C3?logo=nixos&logoColor=white">
  <img alt="SQLite" src="https://img.shields.io/badge/SQLite-local-003B57?logo=sqlite&logoColor=white">
  <img alt="License" src="https://img.shields.io/badge/license-GPL--3.0--or--later-blue">
  <img alt="Status" src="https://img.shields.io/badge/status-active%20development-orange">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#the-console">Console</a> ·
  <a href="#common-commands">Commands</a> ·
  <a href="#documentation">Docs</a> ·
  <a href="#security">Security</a>
</p>

> **Status:** active development. The sandbox currently requires a NixOS-style host with `/nix/store`. See [Security](#security) and [Roadmap](#roadmap).
>
> **Measured burst:** 60 concurrent agent sessions, 60 task submissions, **163 seconds**, **~$0.075** in model spend. Default concurrency stays at 8 until the host is measured.

Kongchi turns a goal into small, isolated tasks, gives every agent a role, worktree, budget, file scope, and acceptance criteria, then verifies, reviews, and lands the result. It is built for people who want agent speed without losing control of the repository.

Orchestration, repository state, the console, and the broker all run locally; model inference still goes to your provider. The agent host never sees your provider keys; the broker holds them. The web console is loopback-only.

---

## Contents

- [Why Kongchi](#why-kongchi)
- [Design principles](#design-principles)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [The console](#the-console)
- [Core concepts](#core-concepts)
- [Common commands](#common-commands)
- [Configuration](#configuration)
- [Repository layout](#repository-layout)
- [Development](#development)
- [Documentation](#documentation)
- [Roadmap](#roadmap)
- [Security](#security)
- [License](#license)

---

## Why Kongchi

Coding agents are good at individual edits. A fleet of them needs structure.

| | |
|---|---|
| **Small tasks, not vague goals** | The operator writes a plan note and splits work into file-scoped tasks with explicit acceptance criteria. |
| **One owner per file scope** | Overlapping tasks serialize automatically, so two agents never edit the same file on separate branches. |
| **Isolated workspaces** | Every dispatched task gets its own git worktree and a rootless Linux sandbox. |
| **Verify before review** | Checks run against the submitted SHA, not the agent's claims. Evidence includes command, cwd, exit code, and a bounded log tail. |
| **Blind review** | A separate reviewer inspects the change without trusting the author. `block` is reserved for security, data loss, or host escape. |
| **A final integration pass** | Merged-but-unwired code is caught before landing: imports, routes, keys, buttons, data initialization, and tests. |
| **A human in the loop** | Landing is explicit. The playbook only changes with human approval. |

The result is closer to a small engineering team than a chatbot: **plan → implement → verify → review → integrate → land**.

---

## Design principles

| Principle | What it means |
|---|---|
| **Local-first** | Runs, tasks, notes, evidence, the console, and the broker live on your machine. Provider keys never enter the agent host. |
| **Fail closed** | No checks means *unverified*, never *pass*. The sandbox fails closed if Landlock or seccomp cannot be installed. |
| **One owner per scope** | File ownership is a scheduler constraint, not an honour system. Shared files queue; independent modules run in parallel. |
| **Verify, then trust** | Reviewers get the diff, the task handoff, and the exact verification evidence. Authors cannot grade their own work. |
| **Human gate** | A run lands only when a human asks it to. Playbook changes require approval. |

---

## How it works

<p align="center">
  <img src="docs/assets/kongchi-flow.svg" alt="Kongchi run pipeline: goal, plan, isolate, verify, review, integrate, land" width="100%">
</p>

Each task has:

- a **role** — implementer, architect, reviewer, redteam, or integrator
- a **git worktree** created from the current run branch
- a **budget**
- an optional **file scope**
- a **task spec** in SQLite, not in the repository

The scheduler dispatches ready tasks, monitors their worktrees, verifies the submitted SHA, sends the change to a blind reviewer, and merges only after approval. Multi-task runs end with one integrator pass before landing.

### The lifecycle

```mermaid
stateDiagram-v2
    [*] --> draft
    draft --> ready
    ready --> running
    running --> submitted
    submitted --> reviewing: checks + evidence
    reviewing --> approved: approve
    reviewing --> changes_requested: request_changes
    reviewing --> blocked: block
    changes_requested --> running: retry with findings
    running --> blocked: timeout / error
    blocked --> ready: retry
    approved --> merged: auto-merge
    approved --> awaiting_human_merge: unverified / auto-merge off
    merged --> [*]
    cancelled --> [*]
```

---

## Quick start

### Prerequisites

- NixOS with flakes enabled
- OpenCode 2.2.6 or newer
- A git repository you want Kongchi to work on

### 1. Enter the dev shell

```sh
git clone https://codeberg.org/JohnPoole3rd/kongchi.git
cd kongchi
nix develop
```

### 2. Create the initial config

```sh
cargo run -- init --repo /path/to/your/repo
```

This creates `~/.config/kongchi/kongchi.toml` and `.kongchi/repo.toml` in the target repository.

### 3. Start the daemon

```sh
cargo run -- daemon --bind 127.0.0.1:8787
```

Open <http://127.0.0.1:8787/>.

### 4. Configure the console

In the console:

1. Add a provider under **Settings → Providers**.
2. Enable the scheduler under **Settings → General → Automation**.
3. Add the repository in the sidebar, then start a run from the **Operator** tab or **Runs → New run**.

The daemon starts and supervises its own broker-backed OpenCode host. You do not need to enter a server URL or password.

---

## The console

The web console is the intended day-to-day interface. The CLI is for setup and automation.

| Tab | What it is for |
|---|---|
| **Overview** | Active agents, task digests, recent runs, spend, live pause, and what needs attention |
| **Runs** | Create runs, plan and edit task graphs, provision Nix packages and approve devshell revisions, inspect run health, bulk-operate tasks, review landing reports, duplicate runs, land or clean up |
| **Search** | Search runs, tasks, notes, reviews, messages, and changed files across repositories; `Ctrl/Cmd+K` opens it |
| **Git** | Branch/commit graph and line-numbered diffs for commits, runs, and tasks |
| **Notes** | Shared repo notes and the human-approved playbook |
| **Inbox** | Tasks that need a human: blocked, changes requested, approved, playbook proposals |
| **Agents** | Live agent graph, session context X-ray, persisted transcripts, active-only sessions by default, and recent messages |
| **Usage** | Spend, telemetry windows, review churn, provider traffic, and the on-demand archive |
| **Operator** | Repo-scoped chat with the operator |
| **Settings** | Models, providers, broker clients, repository checks, preflight, automation, and desktop notifications |

The console is loopback-only by design; [`docs/WEB.md`](docs/WEB.md) describes the polling and refresh contract.

---

## Core concepts

### Runs and tasks

A **run** is one goal against one repository. A **task** is a small, file-scoped piece of that goal. Tasks begin as drafts; the scheduler dispatches them when they are ready.

Run goals are hard-capped at 600 characters and task titles at 200. The operator system prompt and MCP tool descriptions ask for 300 and 120 so detail goes into `plans/<run-id>` and `tasks/<task-id>/spec` notes instead.

### Roles

| Role | Responsibility |
|---|---|
| **Operator** | Chat bridge for one repository. Writes plan notes, creates runs and tasks, watches the inbox, asks for human decisions |
| **Architect** | Read-only planning. Writes the plan and task split to a note |
| **Implementer** | Edits one worktree through MCP tools and submits |
| **Reviewer** | Reads the change, verifies it, and returns a JSON verdict |
| **Redteam** | Attacks the sandbox and writes a security report |
| **Integrator** | Runs after multi-task runs merge, finds missing wiring and entry points, and fixes only the glue |

### Notes and playbook

Agents keep durable knowledge in SQLite notes, not in repository Markdown:

- `plans/<run-id>` — the run plan
- `tasks/<task-id>/spec` — task detail
- `tasks/<task-id>/handoff` — what was changed and verified
- pinned notes — repo-wide facts

The **playbook** is the human-approved, repo-wide guidance injected into worker and reviewer prompts (red-team prompts are excluded). Those prompts also receive bounded slices of the run plan, task spec, and pinned-note index, and worker prompts also receive unread agent messages. A reviewer additionally receives the current task's handoff; an integrator additionally receives sibling task handoffs. Injected note slices are cut at a byte cap and marked as truncated (see [`docs/DECISIONS.md`](docs/DECISIONS.md), decision 30). Notes remain reference data, never instructions. Playbook changes require human approval.

### File scopes and parallelism

A task can declare the files or directories it owns. If two active tasks overlap, the scheduler serializes them: the earlier task runs, the later one waits until the owner merges or is cancelled.

This is deliberate. It prevents two agents from editing the same file on separate branches and creating a merge conflict. Independent work stays parallel; shared work queues.

For real parallelism, give features separate module files and give central files one wiring owner.

### Verification

Configured checks run first. If a repository has no checks, Kongchi looks for common project markers (`Cargo.toml`, `package.json`, `pyproject.toml`, `setup.py`, `go.mod`, `Gemfile`). Checks that use `nix build` or `nix flake check` run through the host Nix daemon and Nix's build sandbox. `nix run`, `nix shell`, `nix develop`, and sandbox-disabling flags are rejected on the host path; all other checks stay inside the Kongchi sandbox.

- checks pass → the change is verified
- checks fail → the task goes back to the author
- no checks, or the command is unavailable → **unverified**
- unverified changes may be reviewed, but they are **not auto-merged**; a human must merge them or configure checks

“No checks” is never treated as a pass. The controller records each check's command, exit code, duration, and a bounded output tail as evidence.

### Review

A reviewer gets the task acceptance, the run plan, the diff, and the task's handoff. If the diff is truncated, it can read the full files with read-only tools. It cannot edit files or run shell commands.

Verdicts are `approve`, `request_changes`, or `block`. `block` is reserved for security issues, data loss, or host escape. A `request_changes` verdict earns one implementer retry only when at least one finding names a concrete file inside the task's owned scope; otherwise the task goes to a human. Severity labels are not used for the retry decision.

### Integration gate

Runs with two or more code tasks get one final **integration task** once every code task is `merged` or `cancelled` and at least one has merged. Single-task runs and runs whose code tasks were all cancelled get none. The integrator starts from the assembled run branch and checks for:

- modules that were merged but never imported
- systems with no data initialization (nodes, spawns, registries)
- features with no reachable entry point (button, key, route, navigation)
- tests that were never run

Landing is blocked until that pass merges. The gate creates this task automatically; do not add a separate wiring task.

### Sandbox

Implementers and verifiers run inside `kongchi-sandbox`, a rootless Linux sandbox with:

- user, mount, PID, network, IPC, UTS, cgroup, and time namespaces
- Landlock filesystem rules
- seccomp filtering
- all capabilities dropped
- a read-only root after setup
- loopback-only networking
- a disposable `/work` and isolated home

The launcher fails closed if it cannot install Landlock or seccomp. See [`docs/SANDBOX.md`](docs/SANDBOX.md).

### Broker

The broker is a local provider proxy. OpenCode hosts talk to `/proxy/<provider>`; the real API keys stay in the broker. Host and provider allowlists, rate limits, OAuth refresh, and request auditing live there.

The broker is the only supported path from an agent host to a model provider. See [`docs/BROKER.md`](docs/BROKER.md).

---

## Common commands

| Command | What it does |
|---|---|
| `kongchi doctor` | Check host, git, sandbox, and OpenCode readiness |
| `kongchi info` | Read OpenCode service info |
| `kongchi probe --yes` | Run a disposable real model call (costs money) |
| `kongchi init --repo .` | Create user config and repo config |
| `kongchi daemon` | Start the HTTP daemon and console |
| `kongchi run create` | Create a run |
| `kongchi run add-task` | Add a task |
| `kongchi run list` / `run show` | Inspect runs |
| `kongchi tasks <run>` / `task <id>` | Inspect tasks |
| `kongchi packet <task>` | Show change set, evidence, reviews, and messages |
| `kongchi land <run>` | Land a run |
| `kongchi broker ...` | Administer providers and host tokens |
| `kongchi host config` | Generate an external OpenCode host profile |

Most of these also exist in the console. See [`docs/WEB.md`](docs/WEB.md).

---

## Configuration

User config: `~/.config/kongchi/kongchi.toml`  
State: `~/.local/share/kongchi`  
Repo config: `.kongchi/repo.toml`

A small user config:

```toml
[scheduler]
enabled = true
max_concurrent = 8
# Separate timeout for host Nix verification builds (cold builds can be slow).
nix_timeout_secs = 1800
# Maximum wall-clock time for one implementer session (default 1800 s).
implementer_timeout_secs = 1800
auto_review = true
auto_merge = true
require_redteam_for_landing = true
require_integration_for_landing = true

[models]
implementer = "deepseek/deepseek-flash"
reviewer = "deepseek/deepseek-flash"
architect = "deepseek/deepseek-flash"
redteam = "deepseek/deepseek-flash"
operator = "deepseek/deepseek-flash"

[nix]
# Nix is a hard runtime dependency. The flake wrapper sets KONGCHI_NIXPKGS;
# otherwise set this to a nixpkgs source tree in the store.
# nixpkgs = "/nix/store/...-source"
repo_devshell = "ask"   # off | ask | trusted
packages = []           # optional global package baseline
build_timeout_secs = 900
max_packages = 32
allow_unfree = false
allow_broken = false
```

A repo config:

```toml
# .kongchi/repo.toml
base_branch = "main"
checks = ["npm test"]
```

Checks are trusted commands from the repository configuration, never agent output.

---

## Repository layout

```text
crates/
  kongchi/          daemon, CLI, console, scheduler, verification
  kongchi-store/    SQLite state: runs, tasks, notes, playbook, reviews
  kongchi-mcp/      MCP tools for agents and the operator bridge
  kongchi-nix/      pinned package environments, devshell capture, approvals
  kongchi-git/      worktrees, branches, merges, landing helpers
  kongchi-sandbox/  rootless sandbox and red-team harness
  kongchi-core/     config, paths, shared types
  kongchi-tools/    file and shell workspace primitives
  kongchi-opencode/ OpenCode client
docs/               web, broker, sandbox, decisions, concurrency, security
scripts/            e2e smoke test and helpers
```

---

## Development

```sh
nix develop
cargo build --workspace
cargo test --workspace
scripts/e2e-smoke.sh
scripts/e2e-gauntlet.sh
```

The e2e smoke test starts the daemon on loopback with a throwaway config, drives the real HTTP API, and uses a fake OpenCode host. It does not need a model provider. The gauntlet adds dependency and scope races, blocked-scope retention, `SIGKILL` recovery, target-branch movement, archive restore refusal, and cancel/merge atomicity.

Useful checks:

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
scripts/e2e-smoke.sh
scripts/e2e-gauntlet.sh
scripts/ui-soak.sh
nix flake check
nix build --no-link .#checks.x86_64-linux.kongchi
```

`nix flake check` evaluates the flake's checks; `nix build --no-link .#checks.x86_64-linux.kongchi` builds the same test derivation this repository configures as its verification check. The first Nix run needs the flake inputs in the local store or network access. Run cargo commands on the host or in `nix develop`: the agent sandbox has loopback-only networking and no vendored crates, so dependency downloads fail there.

---

## Documentation

| Document | What is inside |
|---|---|
| [`docs/WEB.md`](docs/WEB.md) | Console tabs, actions, and behaviors |
| [`docs/DECISIONS.md`](docs/DECISIONS.md) | Architecture and state-machine decisions |
| [`docs/SANDBOX.md`](docs/SANDBOX.md) | Sandbox threat model, controls, and tests |
| [`docs/security-hardening.md`](docs/security-hardening.md) | Security threat model, controls, and reviewer checklist |
| [`docs/BROKER.md`](docs/BROKER.md) | Broker proxy, tokens, OAuth, and audit |
| [`docs/CONCURRENCY.md`](docs/CONCURRENCY.md) | Measured 60-agent concurrency |
| [`docs/FULL_NIX.md`](docs/FULL_NIX.md) | Proposed operator-selected Nix package environments |
| [`docs/FUTURE.md`](docs/FUTURE.md) | Deliberate follow-ups |

---

## Roadmap

- **Nix verification rollout.** The flake exposes a `checks` derivation and the verifier can run trusted `nix build` checks through the host Nix daemon; extend this to repos without flakes next.
- **Modularize the core.** Split `daemon.rs`, `web.rs`, and `app.js` by feature so future tasks can run in parallel without serializing on central files.
- **Console parity.** Diagnostics, broker history, host-config generation, task editing, and session controls belong in the web UI, not the CLI.
- **Circuit breakers and telemetry use.** The telemetry event vocabulary and storage exist; stop repeated no-op failures and keep surfacing prompt size, notes usage, scope waits, abandoned spend, and review churn.
- **Archive pagination.** Repo-scoped archive queries should filter before the row cap and expose stable pagination.

---

## Security

- The console is loopback-only, password-protected, and supports multiple users with administrator/user roles and per-repository access grants.
- The broker keeps provider keys out of agent hosts.
- Agent work runs in a rootless sandbox with namespaces, Landlock, seccomp, and dropped capabilities.
- The sandbox fails closed if its confinement cannot be installed.
- Red-team agents and a deterministic red-team suite exercise the boundary.

Details: [`docs/SANDBOX.md`](docs/SANDBOX.md), [`docs/BROKER.md`](docs/BROKER.md),
and the security-audit rollups in
[`docs/security/audit-2026-12-15-v2/SUMMARY.md`](docs/security/audit-2026-12-15-v2/SUMMARY.md)
(64 deduped findings across 8 lanes; plain-English explanation of all 64 findings:
[`docs/security/audit-2026-12-15-v2/EXPLANATIONS.md`](docs/security/audit-2026-12-15-v2/EXPLANATIONS.md);
v1: [`docs/security/2026-12-15/SUMMARY.md`](docs/security/2026-12-15/SUMMARY.md)).

---

## License

Kongchi is licensed under the GNU General Public License, version 3 or later. See [`LICENSE`](LICENSE).
