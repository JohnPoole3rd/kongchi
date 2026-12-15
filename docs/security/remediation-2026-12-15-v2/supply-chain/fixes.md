# Lane 8 — Supply-chain remediation (run_3f4c899bb23e44a09311f6447f3d77a7)

Task `tsk_01d7eba7fe4043e5b37eeb54ec5481da` · base `bffb5b1` · source commit
`646fa5b` · 2026-12-15. Scope owned: `Cargo.toml`, `Cargo.lock`, `flake.nix`,
`flake.lock`, `.github/`, this directory.

Audit source: `docs/security/audit-2026-12-15-v2/supply-chain/findings.md`
(SP-01…SP-09 → consolidated V2 ids per `SUMMARY.md` master table).

**v1 dedup:** the supply-chain lane's v2 findings already verified that the v1
lanes (auth, crypto/push, sandbox/secrets — notes
`audit/run_2b31f0999c554c87aaff55cd27ae5d5a/{a,c,d}`) contain **no**
dependency/lockfile/CI/flake-input items, so no v1 items are double-counted
here. One cross-reference: V2-47 (ntfy server config) is adjacent to v1 lane C
(crypto/push) — coordinated with the secrets lane, see §Coordination.

**Sandbox constraint (verified this session):** cargo *runs* (1.99.0), but the
sandbox network is loopback-only — `cargo update -p rusqlite --dry-run` failed
with `Could not resolve host: index.crates.io` (9 retries), and
`nix-instantiate` failed with `cannot remount "/nix/store" writable` (mount
namespace restriction). So dependency-version *resolution* and nix evaluation
are verify-first items gated by the new CI; everything below was still checked
structurally (exact commands in §Verification).

---

## Findings → change → verification

### V2-12 (med) — SP-01: No CI at all
- **Change (implemented):**
  - `.github/workflows/ci.yml` — three jobs, all least-privilege
    (`permissions: contents: read`, no `pull_request_target`, PR + main-push
    triggers, concurrency cancellation):
    1. `flake-check`: `nix flake check` (build + workspace tests via the
       existing `checks` derivation).
    2. `lint`: `cargo fmt --all --check` + `cargo clippy --workspace
       --all-targets -- -D warnings`.
    3. `supply-chain`: `cargo deny check --config .github/cargo-deny.toml`
       (advisories + bans + licenses + sources) and `cargo audit`.
    All toolchain steps run through the repo's locked flake devshell;
    `actions/checkout` pinned by commit SHA (v4.2.2); the Nix installer action
    is tag-pinned with an in-file note to SHA-pin once verifiable offline
    (Renovate keeps it current).
  - `.github/cargo-deny.toml` — policy config kept under `.github/` (lane
    scope); `[advisories] yanked = "warn"`, `[bans] multiple-versions =
  "warn"` + `wildcards = "deny"`, generous license allow-list,
    `[sources] unknown-registry/git = "deny"`.
  - `.github/renovate.json` — Renovate (not Dependabot: it also manages nix)
    batching cargo deps, nix flake inputs/lockfile maintenance, and GitHub
    Actions updates, all via reviewed PRs.
- **Verification:** `grep -nE '^[a-z]+:' .github/workflows/ci.yml` → top-level
  keys `name/on/permissions/concurrency/jobs` present; `grep -cP '\t'` → 0
  (space-indented YAML); `perl -MJSON::PP` decode of `renovate.json` → valid;
  `cargo deny`/`nix flake check` not runnable in sandbox (seccomp/network) —
  first networked run in CI is the gate.

### V2-13 (med) — SP-02: Bundled SQLite pinned ~2 years old
- **Change (verify-first, gated by new CI):** rusqlite 0.32.1 /
  libsqlite3-sys 0.30.1 cannot be safely bumped without a reachable crates.io
  index (confirmed unreachable: `cargo update` dry-run failed on DNS). The
  actionable part implemented here is the **gate**: `cargo deny check
  advisories` + `cargo audit` now run on every PR/merge (V2-12), and the
  `bundled` feature is kept (reproducible, no system-lib drift). Bump
  procedure for the integrator once networked:
  `cargo update -p rusqlite -p libsqlite3-sys` (or raise the workspace
  requirement), then `cargo deny check advisories` must pass before merge.
- **Verification:** `cargo metadata --no-deps --format-version 1` → exit 0
  (manifest parses); lockfile still internally consistent (no manifest/lock
  drift introduced by this lane for V2-13).

### V2-14 (low/med) — SEC-S03 + SP-06: `.gitignore` gaps + whole-tree store copy
- **Change (flake side implemented; `.gitignore` side coordinated):**
  `flake.nix` now uses a shared `srcFiltered` helper
  (`pkgs.lib.cleanSourceWith` with a filter excluding `.tmp-*`, `target`,
  `result`, `.kongchi`) for **both** the package and checks derivations, so the
  Nix store copy no longer carries transient artifacts. Secret-file ignore
  patterns (`*.pem`, `*.key`, `id_rsa*`, `*.p12`, `*.sqlite`/`*.db`,
  `vapid*.json`, `credentials*`) are owned by the **secrets lane** via
  `.gitignore` (out of this lane's file scope) — messaged accordingly.
- **Verification:** `flake.nix` reviewed end-to-end (`cat flake.nix`); both
  derivations reference `srcFiltered pkgs`; nix evaluation itself is
  verify-first in CI (`nix flake check`).

### V2-45 (low) — SP-03: Flake input is a floating branch
- **Change (implemented):** `flake.nix` input pinned to the locked rev:
  `github:NixOS/nixpkgs/2786a2a72088ecf32aea5b3ec52099e6a7cff78f` (matches the
  committed `flake.lock` rev, so no rebuild churn). `flake.lock`
  `original.ref` updated to the same rev for consistency (locked rev/narHash
  untouched). Future updates flow through Renovate PRs with human review of
  `flake.lock` diffs (`.github/renovate.json`, nix manager +
  `lockFileMaintenance`).
- **Verification:** `perl -MJSON::PP` decode of `flake.lock` → valid JSON,
  `original.ref=2786a2a72088ecf32aea5b3ec52099e6a7cff78f`; input URL rev
  identical to locked rev (grep comparison).

### V2-46 (low) — SP-04: Soak/dev tooling resolves floating `nixpkgs#…` refs
- **Change (flake side implemented; script side coordinated):** devshell now
  includes `nodejs`, `chromium`, `playwright-driver` (plus `cargo-deny`,
  `cargo-audit` for the supply-chain job), so soak/CI tooling resolves from
  the repo flake locked by `flake.lock` instead of the flake registry.
  `scripts/ui-soak.sh` (out of this lane's scope — no lane owns `scripts/`)
  should switch from `nix shell nixpkgs#…` / `nix eval --raw nixpkgs#…` to
  `nix develop` (or `nix build .#devShells.<system>.default`); messaged to the
  console lane as the nearest owner.
- **Verification:** devshell package list reviewed in `flake.nix`; script
  change is a coordination item (see §Coordination), not a claimed fix.

### V2-47 (low) — SP-05: ntfy notification server accepts any host/scheme
- **Change (coordinated, not in this lane's scope):** the fix lives in daemon
  code (`notify.rs` scheme restriction to http/https with a warning on plain
  http, confirm/allowlist non-default servers, keep topic-as-shared-secret
  copy consistent). Messaged to the **secrets lane** (config/secrets owner;
  adjacent to v1 lane C crypto/push) so it is not double-fixed. No file in
  this lane's scope changes for this finding.
- **Verification:** n/a here — tracked by the receiving lane.

### V2-60 (info) — SP-07: Absolute/tree-escaping symlinks at repo root
- **Change (coordinated, not in this lane's scope):** fixtures (`deep-link`,
  `lnk-var`, `a..b.txt`, `weird..name.txt`, `with space.txt`) should move
  under `tests/fixtures/` with controlled names (repo root / `tests/` is
  outside this lane's scope; flake-side store copy already trimmed by
  `srcFiltered`). Messaged to the **sandbox lane** (path/symlink owner).
- **Verification:** n/a here — tracked by the receiving lane.

### V2-61 (info) — SP-08: Duplicate crate versions in the lockfile
- **Change (policy implemented; consolidation verify-first):**
  `.github/cargo-deny.toml` sets `[bans] multiple-versions = "warn"` (tighten
  to `"deny"` after consolidation) so duplicate-version sprawl is visible on
  every PR; crypto-adjacent pairs called out in the finding (digest, getrandom,
  rand_core, crypto-common) are listed in the config comment. Actual
  consolidation needs a reachable registry (`cargo update` per pair) —
  verify-first via the new CI.
- **Verification:** config parsed structurally (4 `[section]` headers present);
  `Cargo.lock` untouched by this lane (no manifest/lock drift).

### V2-62 (info) — SP-09: Placeholder repository metadata
- **Change (implemented):** removed
  `repository = "https://example.invalid/kongchi"` from
  `[workspace.package]` in `Cargo.toml`, replaced with a comment to set the
  real repository URL before publishing (no real URL is recoverable offline —
  no git remote configured, none in README).
- **Verification:** `cargo metadata --no-deps` → exit 0; metadata field change
  does not affect `Cargo.lock` (lockfile records name/version/deps only).

---

## Wiring points

- `.github/workflows/ci.yml` is self-registering (GitHub Actions discovers
  workflows by path); no daemon/web/store wiring needed.
- `.github/cargo-deny.toml` is referenced explicitly by the `supply-chain` CI
  job via `--config .github/cargo-deny.toml` (kept in `.github/` to stay in
  lane scope; move to a root `deny.toml` if the layout grows).
- `.github/renovate.json` is self-registering for Renovate apps.
- `flake.nix` changes are internal (input pin, devshell packages, src filter);
  consumers (`packages.default`, `checks.kongchi`, `devShells.default`) keep
  the same attribute names, so no downstream rewiring. The only external
  consumer that should change is `scripts/ui-soak.sh` (coordination item,
  V2-46).
- `Cargo.toml` repository-field removal: no code depends on it; if the crates
  are ever published, set the real URL first (comment in file).

## Coordination messages sent

- secrets lane (`tsk_5383809e2db8413aad9bb476f6ece1c5`): V2-47 ntfy config
  restriction + V2-14 `.gitignore` secret patterns.
- sandbox lane (`tsk_c96def41e7784beb94b7866edbd0447e`): V2-60 root fixture
  relocation to `tests/fixtures/`.
- console lane (`tsk_6025942d3d93416384f9813614cae2c6`): V2-46 `ui-soak.sh`
  switch to the flake devshell (flake side already done here).

## Verification (exact commands, this session)

```
cargo --version                                    # 1.99.0 (works)
timeout 120 cargo update -p rusqlite --dry-run     # FAILS: could not resolve index.crates.io (loopback-only network)
cargo metadata --no-deps --format-version 1        # exit 0 (manifest parses after edits)
timeout 30 nix-instantiate --parse flake.nix       # FAILS: cannot remount /nix/store (sandbox mount-namespace limit)
perl -MJSON::PP ... .github/renovate.json          # valid JSON
perl -MJSON::PP ... flake.lock                     # valid JSON; original.ref pinned to locked rev
grep -nE '^[a-z]+:' .github/workflows/ci.yml       # name/on/permissions/concurrency/jobs
grep -cP '\t' .github/workflows/ci.yml             # 0 tabs
grep -n 'builtins.match' flake.nix | cat -A         # regexes use valid Nix escapes (\\.)
grep -c '^checksum = ' Cargo.lock                  # 278 (unchanged; lockfile untouched)
```

Not run (sandbox limits, per run plan): `cargo deny check`, `cargo audit`,
`nix flake check`, `nix develop`, `node --check`.
