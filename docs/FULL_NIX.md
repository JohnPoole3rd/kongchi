# Full Nix: operator-selected packages inside the sandbox

Status: **Proposed** — plan only, not implemented.

Branch: `full-nix`, stacked on `run-ops`.

## Summary

Kongchi should let the operator choose a set of Nix packages for a run and
make those packages available to every shell command in that run's task
sandboxes. The environment is owned and built by Kongchi, not by a flake,
devshell, or `.kongchi/repo.toml` entry in the target repository.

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
  --extra-experimental-features nix-command \
  --expr <generated expression>
```

The out-link is a GC root so the environment survives
`nix-collect-garbage`. On run deletion or retention cleanup, Kongchi removes
the link; the store path is then collectable.

### 4. Persistence

Additive schema:

```sql
-- One built environment per unique package set.
CREATE TABLE nix_envs (
    hash TEXT PRIMARY KEY,
    nixpkgs TEXT NOT NULL,
    system TEXT NOT NULL,
    packages_json TEXT NOT NULL,
    store_path TEXT,
    state TEXT NOT NULL,        -- building | ready | failed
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

Add a small `SandboxExtras` (or `SandboxNixEnv`) value next to the existing
`SandboxSizes`/`CgroupLimits` arguments:

```rust
pub struct SandboxExtras {
    pub nix_env: Option<PathBuf>,
}
```

Callers pass it as an environment variable to the launcher:

```text
KONGCHI_SANDBOX_NIX_ENV=/nix/store/...-kongchi-nix-...
```

`kongchi-sandbox run` validates that the path is an absolute store path (or a
configured test path), then:

- prepends `<env>/bin` (and `<env>/sbin` if present) to `PATH`;
- sets `PKG_CONFIG_PATH=<env>/lib/pkgconfig:<env>/share/pkgconfig`;
- sets `CPATH=<env>/include`;
- sets `LIBRARY_PATH=<env>/lib`;
- sets `NIX_PROFILES=<env>`;
- optionally sets `XDG_DATA_DIRS` and `MANPATH` from `<env>/share` and
  `<env>/man`.

The launcher continues to set `HOME`, `TMPDIR`, `LANG`, and `TERM` itself.
It must not inherit arbitrary host environment variables.

Hardening:

- Canonicalize the env path and require it to live under `/nix/store` in
  production.
- Add `NOSUID` and `NODEV` mount attributes to the `/nix/store` bind if they
  are not already inherited.
- Do not mount the environment separately; it is already in `/nix/store`.
- Reject missing, relative, or non-store paths unless a test-only override is
  explicitly configured.

### 6. Dispatch and verification integration

`dispatch_inner`:

1. Resolve effective run packages. Red-team tasks are baseline-only by
   default; architect tasks have no shell, so their env is informational only.
2. Ensure the env is `ready`; if not, block user-code tasks with
   `nix_env_failed` / `nix_env_building`.
3. Insert `task_nix_envs` for the task (single-flight if two dispatches race).
4. Pass the env path to the MCP server indirectly through the mapping; the
   MCP `shell_run` queries `task_nix_envs` by the calling task.
5. For agents that run shell commands, include a short context section:
   `Nix packages: nodejs_22, go, jq`. This lets agents know what is available
   without guessing. Context X-ray captures it automatically.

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

- Run workspace gains a **Nix packages** section:
  - chips for selected packages, add/remove controls;
  - build status (`none`, `building`, `ready`, `failed`);
  - error tail;
  - store path + copy action;
  - "This applies to new tasks; active tasks keep their snapshot."
- New run modal can show inherited global defaults.
- Settings → Advanced gets global default packages and build timeout.
- Run health reports:
  - no packages selected;
  - environment building (`nix_env_building`);
  - environment failed (`nix_env_failed`);
  - tasks blocked on the environment (`nix_env_missing`).
- Preflight checks Nix CLI, configured nixpkgs, and package-env readiness.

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
  the caller.
- Pin nixpkgs. Do not use an unpinned channel.
- Require the Nix build sandbox where the host supports it; report a warning
  or fail if `sandbox = false` and the deployment requires it.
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

## Testing

Unit tests:

- selector validation (no expressions, no traversal, bounded length/count);
- expression generation and escaping;
- spec hash stability and deduplication;
- environment PATH construction;
- build success, failure, timeout, output cap, and log tail;
- single-flight/cache behavior with a fake `nix` binary;
- task snapshot persistence and legacy fallback;
- sandbox env-path validation and PATH ordering;
- preflight/doctor failure when Nix is missing.

Integration/live tests:

- build a tiny environment (`hello`, `jq`) on the host;
- run `hello` and `jq` through `kongchi-sandbox` in a worktree;
- verify a repository check that uses a selected tool;
- verify a task with no packages still runs on the baseline;
- verify changing the run package set does not alter an active task snapshot;
- verify an env build failure blocks dispatch with `nix_env_failed`;
- verify transcripts/context show the Nix package section;
- UI soak covers the package editor, build status, and health reason.

The Nix check derivation runs unit tests with a fake Nix binary; real package
builds are a host smoke test because the Nix build sandbox may not expose a
usable Nix daemon or network.

## Implementation phases

### Phase 1 — controller and sandbox foundation

- Add `[nix]` config and doctor/startup checks.
- Add `kongchi-nix` service or daemon module: validation, expression
  generation, build, cache, GC roots.
- Add `nix_envs` and `task_nix_envs` storage.
- Add `SandboxExtras`/`KONGCHI_SANDBOX_NIX_ENV` to the launcher.
- Add dispatch/verification/MCP plumbing and tests.
- No UI yet; use an internal API/CLI to exercise it.

### Phase 2 — operator and console

- Add run package selection API and operator MCP tools.
- Add run workspace package editor, build status, health, and preflight.
- Add prompt context and context-X-ray sections.
- Add fake-Nix tests and a host smoke script.

### Phase 3 — refinements

- Package search tool and suggestions.
- Per-task package extras and environment overrides.
- Policy for applying package changes to active tasks.
- Generic Linux base work in `docs/FUTURE.md`, if we want to remove the
  NixOS-style `/run/current-system` dependency.

## Open decisions

1. **Selection scope**: recommended run-level packages with task snapshots;
   task-level extras later. Is per-task selection required immediately?
2. **nixpkgs pin**: recommended store path supplied by the NixOS module/flake,
   with a development fallback. Confirm before implementation.
3. **Hard-dep behavior**: confirm that daemon startup should refuse to run
   without Nix, rather than only disabling package selection.
4. **Nix inside the sandbox**: recommended no. Confirm that packages are
   enough and `nix` itself does not need to be available to agents.
5. **Unfree/broken packages**: recommended off by default. Confirm whether any
   target workload needs them.
6. **Red-team packages**: recommended baseline only. Confirm.
7. **Environment variables**: recommended `PATH`, `PKG_CONFIG_PATH`, `CPATH`,
   `LIBRARY_PATH`, `NIX_PROFILES`, plus share paths. Is a full `nix develop`
   environment (language-specific vars/hooks) required in v1?
