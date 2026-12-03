# Full Nix: operator-selected packages inside the sandbox

Status: **Implemented on the `full-nix` branch** — under validation, not merged.

Branch: `full-nix`, stacked on `run-ops`.

## Summary

Kongchi lets the operator choose a set of Nix packages for a run and makes
those packages available to every shell command in that run's task sandboxes.
The environment is owned and built by Kongchi, not by a flake, devshell, or
`.kongchi/repo.toml` entry required in the target repository.

A repository devshell is an optional additional source. Kongchi hashes the
repository's Nix files at the run's base commit, stores each revision, and only
uses a revision after a human approves it. Any change to those files creates a
new pending revision; operator-selected packages remain the fallback.

This makes the Nix CLI and a pinned nixpkgs source hard runtime dependencies,
in addition to the existing `/nix/store` and `/run/current-system` requirements
for the sandbox.

The design has one important boundary: **Nix runs on the host, not inside the
agent sandbox.** Kongchi builds a read-only package environment into
`/nix/store`, then the sandbox exposes that store path on `PATH`. The agent
never needs network access or a working Nix daemon.

## Goals

- The operator can select packages such as `nodejs_22`, `go`, `jq`,
  `cargo`, or `playwright-driver` for a run.
- A repository devshell can be detected, captured, and used only after its
  exact Nix-file revision is approved by a human.
- Selected packages are available to implementer, integrator, conflict
  resolver, verification, and MCP `shell_run` commands.
- Package selection is stored in Kongchi, not required in every repository.
- A task keeps a stable environment snapshot; changing a run's package set
  affects future dispatches, not a command already in flight.
- Build failures are explicit, bounded, and block dispatches with a useful
  reason instead of falling back silently.
- The existing sandbox confinement remains unchanged: package environments
  are read-only store paths, and the sandbox still has no network or host
  write access.
- `kongchi doctor` and daemon startup fail closed when the hard Nix
  dependency is missing or unusable.

## Non-goals

- Running `nix develop`, `nix shell`, or arbitrary Nix expressions inside the
  agent sandbox.
- Replacing the NixOS-style `/run/current-system` base with a generic Linux
  rootfs. That is the separate work in `docs/FUTURE.md`.
- Allowing repositories to inject overlays, flakes, or package-build code.
- Making package selection available to red-team tasks by default.
- Reproducing every language-specific `devShell` environment variable in the
  first version. The initial contract is command-line packages plus the
  standard Nix profile environment variables described below.

## Current state

- `kongchi-sandbox` builds a disposable root from `/nix/store` and
  `/run/current-system`; it binds both read-only.
- `exec` sets a fixed `PATH`:
  `/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin:/usr/bin:/bin`.
- `shell_run` invokes `kongchi-sandbox run` and has no environment input.
- `verify_task` invokes the launcher directly and also has no environment
  input.
- Host `nix build` / `nix flake check` checks already use the Nix daemon, but
  that is only a verification path; selected packages do not affect it.
- The console has no package selection, run health has no package-build state,
  and the operator has no MCP tool for package environments.

## Proposed architecture

### 1. Kongchi-owned Nix environment

Kongchi builds one `buildEnv` derivation per unique package set:

```nix
let
  pkgs = import <pinned-nixpkgs> {
    system = "<system>";
    config.allowUnfree = <config>;
    config.allowBroken = <config>;
  };
in
pkgs.buildEnv {
  name = "kongchi-nix-<spec-hash>";
  paths = [ pkgs.nodejs_22 pkgs.go pkgs.jq ];
  pathsToLink = [ "/bin" "/lib" "/include" "/share" "/man" ];
  ignoreCollisions = true;
}
```

The generated expression is controller code. User input is limited to
validated nixpkgs attribute paths, never arbitrary Nix source.

The result is a store path such as
`/nix/store/...-kongchi-nix-...` containing merged `bin`, `lib`, `include`,
and `share` trees. It is visible inside the sandbox because `/nix/store` is
already bound read-only.

**Language-package caveat.** A merged `buildEnv` profile reliably exposes
command-line tools, compilers, headers, libraries, and pkg-config files. It does
not automatically make every language ecosystem importable: for example, a
standalone `python311Packages.requests` derivation does not necessarily put
`requests` on the `python311` interpreter's `sys.path`. V1 should either:

- document that language package sets should be selected as aggregate
  attributes (`python311`, `nodejs_22`, `ruby`, etc.), or
- add a small derived-environment layer that scans the profile for
  `lib/python*/site-packages`, `lib/node_modules`, and similar directories and
  sets `PYTHONPATH`/`NODE_PATH`/`PERL5LIB`/`GEM_PATH`.

A later refinement can capture a generated `mkShell` environment to get the
full Nix setup-hook environment for language ecosystems. This is the main
reason to keep the environment representation extensible from the start.

### 1a. Trusted repository devshells

When `repo_devshell` is `ask` or `trusted`, Kongchi inspects the run's base
commit for `flake.nix` and a `devShell` definition. The revision must commit a
`flake.lock`; otherwise it fails closed instead of allowing `nix develop` to
resolve inputs from the network after approval. Kongchi hashes the base commit
ID together with every tracked `.nix` file and `flake.lock`, and stores a
revision in `repo_devshells` keyed by `(repo, source_hash)`. More than 1000 Nix
files is an error rather than a truncated hash.

Scoping the hash to the base commit matters because Nix can read any tracked
file, not only `*.nix`. The commit ID is Git's cryptographic commitment to the
full tree, so the revision also binds the non-Nix files that `nix develop` may
read. A commit that changes a README, a shell fragment used by a `shellHook`, or
any other tracked file is a different revision and needs a fresh human
approval. Reusing an approval across commits based only on the Nix file
contents would let a human approve one tree and capture another.

Revision states:

- `pending` — detected, not usable.
- `building` — a human approved it and capture is running.
- `approved` — captured environment is ready.
- `failed` — capture failed; the error is stored.
- `rejected` — a human declined this revision.

The source hash is the approval boundary. Any new base commit creates a new
pending revision; changes to `flake.nix`, `flake.lock`, or any tracked `.nix`
file also change the hash. Old task snapshots keep working; new tasks fall back
to operator packages until the new revision is approved.

Approval is a human action. The operator can see the status and may create a
normal task to improve the repository's devShell, but it cannot approve a
revision itself. Capture uses a clean worktree at the run base commit, not the
task worktree, and records a `nix develop --profile` GC root. The captured
environment is allowlisted before it reaches the sandbox; host variables and
loader hooks such as `LD_PRELOAD` are excluded. Only one capture can run for a
revision at a time. A rejection recorded while a capture is in flight is
authoritative: the late capture result is discarded and cannot overwrite the
rejected state. Rejection prevents future use but does not revoke task
snapshots or environments that were already captured; cancel those tasks if
their environment must stop being used. Approval and rejection
actors/timestamps are recorded separately.

If an approved devshell environment is ready it takes precedence over selected
packages. Otherwise Kongchi uses selected packages, then the baseline
environment. This keeps unapproved repository code from running on the host.

### 2. Pinned nixpkgs source

Add a `[nix]` configuration section:

```toml
[nix]
# Required in v1: a nixpkgs source tree in the Nix store. A flake reference
# can be added later, but the first implementation should use a store path so
# package builds are reproducible and do not depend on the registry.
nixpkgs = "/nix/store/...-source"
system = "x86_64-linux"
binary = "nix"
build_timeout_secs = 900
max_packages = 32
allow_unfree = false
allow_broken = false
# Optional global baseline for every new run.
packages = []
```

- `kongchi doctor` resolves and verifies the nixpkgs source.
- The flake package should wrap the `kongchi` binary so `nix` is on `PATH` and
  `KONGCHI_NIXPKGS` points at the flake's nixpkgs source. A future NixOS module
  should do the same with `pkgs.path`.
- Development fallback: `KONGCHI_NIXPKGS` or `nix-instantiate --find-file
  nixpkgs`. A production deployment should use an explicit pin.
- The expression imports the pinned path directly; no channel or unpinned
  registry lookup.

Hard-dependency checks:

- `nix --version` succeeds and satisfies the minimum supported Nix version.
- `nix build` is available (the `nix-command` feature is enabled or Kongchi
  passes it explicitly).
- The configured nixpkgs source exists and contains `default.nix`.
- The daemon can evaluate a trivial expression without network access.
- `nix config show sandbox` reports the build sandbox policy; deployments that
  require sandboxed builds fail preflight if it is disabled.
- `kongchi doctor` distinguishes "Nix missing", "nixpkgs missing", and
  "package environment build failed".

### 3. Build and cache service

Introduce a small controller-side service, preferably a new `kongchi-nix`
crate (or a daemon module if we want fewer crates):

```text
NixEnvService
  build(spec) -> EnvBuild
  single-flight per spec hash
  bounded stdout/stderr and timeout
  creates a GC root under <data_dir>/nix/envs/<hash>
  records success/failure in SQLite
```

Spec identity:

```text
hash = sha256(nixpkgs + system + sorted package attrs + allow_unfree +
              allow_broken + pathsToLink)
```

Build command, with no shell interpolation:

```text
nix build --out-link <data_dir>/nix/envs/<hash> \
  --extra-experimental-features "nix-command flakes" \
  --impure \
  --expr <generated expression>
```

The out-link is a GC root so the environment survives
`nix-collect-garbage`. Devshell capture similarly records a GC root through
`nix develop --profile`. `--impure` is internal only: the expression is
generated from a pinned store path, never from caller-provided Nix source.

### 4. Persistence

Additive schema:

```sql
-- One built package environment or captured devshell environment.
CREATE TABLE nix_envs (
    hash TEXT PRIMARY KEY,
    kind TEXT NOT NULL,          -- packages | devshell
    repo TEXT,
    source_sha TEXT,
    source_hash TEXT,
    packages_json TEXT NOT NULL,
    env_json TEXT NOT NULL,
    env_file TEXT NOT NULL,
    store_path TEXT,
    state TEXT NOT NULL,         -- building | ready | failed
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

-- The immutable environment a task's commands use.
CREATE TABLE task_nix_envs (
    task_id TEXT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    env_hash TEXT NOT NULL REFERENCES nix_envs(hash),
    created_at TEXT NOT NULL
);

-- Human-approved repository devshell revisions.
CREATE TABLE repo_devshells (
    repo TEXT NOT NULL,
    source_hash TEXT NOT NULL,
    source_sha TEXT NOT NULL,
    status TEXT NOT NULL,        -- pending | building | approved | failed | rejected
    env_hash TEXT,
    error TEXT,
    requested_at TEXT NOT NULL,
    approved_by TEXT,
    approved_at TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (repo, source_hash)
);
```

Add `runs.nix_packages_json TEXT NOT NULL DEFAULT '[]'` with the existing
additive-column migration helper.

Selection model:

- **Global defaults** live in `[nix].packages` and apply to every new run.
- **Run additions** are stored on the run and merged with global defaults.
- **Task snapshots** are created at dispatch from the effective run set.
- Task-level extra packages are a later extension; the schema already has the
  per-task snapshot table.

Effective packages are deduplicated, sorted, and validated before building.

### 5. Sandbox environment plumbing

Add a small `SandboxExtras` value next to the existing
`SandboxSizes`/`CgroupLimits` arguments:

```rust
pub struct SandboxExtras {
    pub env_file: Option<PathBuf>,
}
```

Callers pass the host-side JSON environment file to the launcher:

```text
KONGCHI_SANDBOX_ENV_FILE=<data_dir>/nix/envs/<hash>.json
```

The launcher reads and validates the file before `pivot_root`; the file itself
is not visible inside the sandbox. The path must be absolute, point at a
regular file outside the task worktree, and be at most 256 KiB. Symlinks and
special files such as FIFOs are rejected. The launcher accepts only the
environment names in the Kongchi allowlist, not a denylist of known loader
hooks, and does not inherit arbitrary host environment variables.

Captured devshell `PATH`, library, interpreter, and compiler search paths are
filtered to immutable `/nix/store`, `/run/current-system`, and system roots.
Relative entries and task-writable locations such as `/work`, `/tmp`, and
`/home/agent` are dropped, and the baseline `PATH` is appended. This keeps an
approved devshell from redirecting trusted verification commands at binaries
or libraries the task can replace.

The package environment file sets:

- `PATH` with `<env>/bin` and `<env>/sbin` before the baseline path;
- `PKG_CONFIG_PATH`, `CPATH`, `LIBRARY_PATH`, `NIX_PROFILES`, and share/man
  paths.

A captured devshell file carries the allowlisted environment produced by
`nix develop`, including `PATH`, `PYTHONPATH`, `NODE_PATH`, `PKG_CONFIG_PATH`,
and related compiler/library paths.

The launcher continues to set `HOME`, `TMPDIR`, `LANG`, and `TERM` if the
environment file does not provide safe defaults. It sets `NOSUID|NODEV` on the
`/nix/store` and `/run/current-system` binds where the kernel permits it.

### 6. Dispatch and verification integration

`dispatch_inner`:

1. Prefer an approved, ready repository devshell at the run base SHA. Red-team
   tasks are baseline-only by default; architect tasks have no shell.
2. Otherwise use the effective package set (global defaults plus run
   selections).
3. Ensure the chosen env is `ready`; if not, block user-code tasks with
   `nix_env_failed` / `nix_env_building`.
4. Insert `task_nix_envs` for the task (single-flight if two dispatches race).
5. Pass the env file to the MCP server indirectly through the mapping; the
   MCP `shell_run` queries `task_nix_envs` by the calling task.
6. For agents that run shell commands, include a short context section:
   `Nix packages: nodejs_22, go, jq` or the approved devshell revision. This
   lets agents know what is available without guessing. Context X-ray captures
   it automatically.

`verify_task`:

- Read `task_nix_envs` and pass the same environment to every sandboxed check.
- If a task has no snapshot (for example a legacy task), use the current run
  environment at verification time and record that fact in evidence.
- Host-side `nix build` / `nix flake check` verification is unchanged: it runs
  on the host, not through the package environment. Selected packages do not
  change the trusted check command itself.

`KongchiMcp::shell_run`:

- Resolve the calling session to a task.
- Read `task_nix_envs`.
- Add `SandboxExtras` to the launcher invocation.
- If the store is unavailable (stdio/tests), run with the baseline
  environment.

Roles:

- Implementer, integrator, conflict resolver: selected packages.
- Verifier: selected packages via the task snapshot.
- Architect and reviewer: no shell, so no package env is needed.
- Red-team: baseline environment by default. An explicit run flag could opt
  in later; adding arbitrary toolchains to an attacker's sandbox changes the
  red-team surface and should not be implicit.

### 7. Operator and console UX

Operator MCP tools (operator bridge only):

- `nix_packages_get(run_id)` — effective packages, env state, store path,
  error tail.
- `nix_packages_set(run_id, packages)` — validate, build, and only update the
  run after a successful build. Existing task snapshots stay unchanged.
- Optional phase 2: `nix_package_search(query)` using a bounded `nix search`
  against the pinned nixpkgs, with caching and a timeout.

Controller API:

```text
GET  /api/v1/nix                    global Nix readiness and config summary
GET  /api/v1/runs/{id}/nix          run package set + env state
PUT  /api/v1/runs/{id}/nix          { "packages": ["nodejs_22", "jq"] }
GET  /api/v1/runs/{id}/workspace    includes nix package/env state
GET  /api/v1/runs/{id}/health       includes Nix environment blockers
GET  /api/v1/devshells?repo=...     detected devshell revisions
POST /api/v1/devshells              { "repo", "source_hash", "approve": true|false }
```

`PUT /runs/{id}/nix` validates and builds before replacing the run's package
set. It returns the previous and new effective sets, env state, store path, and
a bounded error tail on failure.

Operator prompt update:

> When a task needs a toolchain, CLI, or library that is not on the baseline
> PATH, call `nix_packages_set` for the run instead of adding a flake or
> devshell to the repository. Use nixpkgs attribute names. Kongchi builds the
> environment and injects it into new task sandboxes.

Human console:

- Run workspace gains an **Environment** section:
  - an editable package list (one nixpkgs attribute per line);
  - effective package list and build status (`not_built`, `building`, `ready`,
    `failed`);
  - package store path and error tail;
  - a devshell card with revision hash, base commit, approval state, approver,
    and **Approve** / **Reject** / **Retry** controls;
  - a warning that active tasks keep their environment snapshot.
- Run health shows the active environment source and warnings, and treats a
  failed package environment as a blocker.
- Preflight checks the Nix CLI, configured nixpkgs, sandbox, and OpenCode host.
- New runs inherit `[nix].packages` as a global baseline; run packages are
  merged on top.
- Devshell capture is a human approval action. The operator can request or
  explain the revision but cannot approve it.

The console currently keeps the global Nix defaults in `kongchi.toml`; a
settings-page editor for them is not necessary for the first version.

CLI:

- `kongchi doctor` gains Nix checks.
- Optional `kongchi nix env --run <id>` for diagnostics. Not required for v1.

## Security model

Package selection is a privileged controller capability. It lets the operator
cause host-side Nix builds, which execute package build code as the daemon
user or Nix daemon user.

Rules:

- Only nixpkgs attribute paths are accepted. No arbitrary expressions,
  overlays, flakes, imports, or `--option`/`--impure`/`--no-sandbox` flags from
  the caller. Internal `--impure` is used only with the generated pinned
  expression.
- A repository devshell is evaluated only from the run's base commit, never
  from an agent-modified task worktree. Its source hash covers the base commit
  ID plus tracked Nix files and `flake.lock`; every new base commit or hash
  requires human approval before capture or use.
- Devshell capture can execute repository shell hooks on the host. This is why
  approval is human-only and revision-bound, and why unapproved revisions fall
  back to packages/base rather than running.
- Captured devshell environment names and values pass an allowlist before they
  reach the sandbox; loader hooks and task-writable search paths are rejected.
- Pin nixpkgs. Do not use an unpinned channel.
- Require the Nix build sandbox. Preflight fails when `nix config show sandbox`
  reports it disabled, and every package/devshell invocation requests
  `--option sandbox true`.
- Disallow unfree and broken packages by default; make them explicit config
  opt-ins.
- Bound the number of packages, total selector bytes, build time, and captured
  log bytes.
- Store logs as bounded tails; never store host environment dumps.
- The generated environment is read-only, under `/nix/store`, and mounted
  `NOSUID|NODEV`.
- Agents still cannot reach the host, network, or Nix daemon. The environment
  is only a read-only set of files in the store.
- Red-team tasks do not inherit operator packages by default.
- Package changes do not alter an active task's snapshot.

## Failure and recovery

- **Nix missing**: doctor fails; daemon startup fails with an actionable
  message unless an explicit test/development escape is configured.
- **nixpkgs missing**: setup fails; package selection returns a clear error.
- **Build timeout**: env state `failed`; tasks that require it block with
  `nix_env_failed`; operator can change packages or retry.
- **Build collision**: `ignoreCollisions` in `buildEnv`; log the affected
  paths and still return the environment. If collision behavior becomes
  unsafe, switch to a fail-closed policy per package.
- **Store path GC'd**: `task_nix_envs` points at a missing path; dispatch
  re-builds the spec and updates the snapshot, or blocks with a clear reason.
- **Concurrent package updates**: single-flight by spec hash; the last
  successful build wins for new dispatches. Active tasks are unaffected.
- **Store full / disk exhaustion**: Nix returns an error; env is not marked
  ready. Existing environments and runs are unaffected.
- **Operator selects a bad attr**: validation/build fails before the run's
  package set changes; the previous set stays active.
- **Devshell revision is pending/building/failed**: no unapproved environment
  is used. Kongchi falls back to selected packages or the baseline and shows a
  warning; a human can retry approval.
- **Devshell capture is cancelled**: the row stays `building`, never
  `approved`; the next task cannot use it until a retry succeeds.
- **Devshell source files change**: a new `source_hash` creates a new pending
  revision. Existing task snapshots keep their old environment.

## Testing

Implemented tests:

- selector validation (no expressions, no traversal, bounded length/count);
- spec hash stability, deduplication, and `pkgs.` normalization;
- devshell source hashing across git revisions;
- environment-key filtering (`LD_PRELOAD`, `BASH_ENV`, host values);
- sandbox environment-file parsing, PATH ordering, and invalid-key rejection;
- task snapshot persistence, run packages, and devshell approval rows;
- plan/run API baseline and empty-package behavior;
- fake and unit-level checks for build failure paths.

Live smoke tests run on the host:

- an operator-selected `hello` + `jq` environment built from pinned nixpkgs;
- both commands available in a real task sandbox;
- repository checks `jq --version` and `hello` passed through the task
  environment;
- an implementer used `shell_run`, ran both commands, and wrote the output;
- a repository flake devshell was detected, captured, approved, and used by a
  task;
- changing the flake files produced a new pending revision instead of reusing
  the old approval;
- the console package editor, devshell approval card, store path, and run
  health were exercised with Playwright.

The Nix check derivation runs the unit tests; real package/devshell builds are
host smoke tests because the Nix build sandbox may not expose a usable Nix
daemon or network.

## Implementation phases

### Phase 1 — controller and sandbox foundation (implemented)

- Add `[nix]` config and doctor/startup checks.
- Add `kongchi-nix`: validation, expression generation, package builds,
  devshell capture, cache, and GC roots.
- Add `nix_envs`, `task_nix_envs`, and `repo_devshells` storage.
- Add `SandboxExtras`/`KONGCHI_SANDBOX_ENV_FILE` to the launcher.
- Add dispatch, verification, MCP plumbing, and tests.

### Phase 2 — operator and console (implemented)

- Add run package selection API and operator MCP tools.
- Add run workspace environment panel, package editor, build status, devshell
  approval controls, health, and preflight.
- Add prompt context and context-X-ray sections.
- Add unit, UI soak, and live smoke coverage.

### Phase 3 — refinements

- Package search tool and suggestions.
- Per-task package extras and environment overrides.
- Policy for applying package changes to active tasks.
- Full `mkShell` language environment capture beyond the initial allowlist.
- Generic Linux base work in `docs/FUTURE.md`, if we want to remove the
  NixOS-style `/run/current-system` dependency.

## Remaining decisions

1. **Task-level extras**: run-level packages and task snapshots are
   implemented. Per-task additions are a later schema-compatible extension.
2. **Distribution pinning**: the flake wrapper sets `KONGCHI_NIXPKGS`; a future
   NixOS module should set it to `pkgs.path`. Deployments without the wrapper
   use `[nix].nixpkgs` or `nix-instantiate --find-file nixpkgs`.
3. **Unfree/broken packages**: off by default through
   `[nix].allow_unfree`/`allow_broken`.
4. **Package search**: the operator must currently know nixpkgs attribute
   names; a bounded search tool is a phase-3 addition.
5. **Red-team packages**: baseline only by default; adding an explicit opt-in
   would need a separate security review.
6. **Language environments**: a repository devshell captures its full
   allowlisted environment. The operator-package `buildEnv` path remains
   CLI/toolchain-oriented; aggregate language attrs or a devshell should be
   used for ecosystem-specific import paths.
