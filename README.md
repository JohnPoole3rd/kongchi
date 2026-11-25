# Kongchi

Kongchi is a Rust orchestrator for many OpenCode coding agents. It plans work into a task DAG, gives every task a role, worktree, scope, budget, and acceptance criteria, mediates file/shell/git/communication through MCP, runs evidence-first reviews, and integrates approved work.

This repository is at the start of implementation. The authoritative design is in `/home/john/.opencode/plan/kongchi/FINAL-PLAN.md`.

## Current milestone

A working Rust workspace and the first operational slice:

- `kongchi doctor` — checks the host, sandbox prerequisites, OpenCode service discovery, authentication, and version.
- `kongchi info` — reads `/api/info` from the running OpenCode service.
- `kongchi init` — creates user config and a repository-local `.kongchi/repo.toml`.
- `kongchi status` — reports local state and configuration (daemon state comes later).

No scheduling, MCP server, daemon, or sandbox execution is implemented yet.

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
cargo run -- init --repo .
```

`doctor` returns non-zero on a hard failure. `--strict` also treats warnings (such as an OpenCode version below the production policy floor) as failures. `--json` emits machine-readable output.

## Configuration

User configuration lives at `~/.config/kongchi/kongchi.toml`; state lives under `~/.local/share/kongchi`. Repository configuration lives at `.kongchi/repo.toml`.

OpenCode discovery uses, in order:

1. `--server <url>`
2. `OPENCODE_SERVER`
3. `opencode service status`

The Basic-auth password comes from `OPENCODE_PASSWORD` or `~/.config/opencode/service.json`.
