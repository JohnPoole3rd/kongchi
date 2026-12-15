# Lane 8 — Supply-chain explanations (plain English)

For John's review. One entry per consolidated finding owned by (or coordinated
by) the supply-chain lane. "Fix status" says what is done in this lane versus
what another lane owns. Detail: [[docs/security/remediation-2026-12-15-v2/supply-chain/fixes|fixes.md]].

---

## V2-12 — No CI at all (med)

**What it is:** the repository had no continuous-integration setup whatsoever —
no GitHub Actions workflows, no automated vulnerability scanning, nothing that
would notice a bad dependency or a failing test before it merged.

**Why it matters:** every other supply-chain problem in this list (old
dependencies, lockfile drift, flake-input drift) can only be *caught* if
something checks automatically on every change. Without CI, fixes like "pin the
flake input" rely on humans remembering to check.

**How it is fixed:** a new `.github/workflows/ci.yml` runs three jobs on every
pull request and push to main: (1) `nix flake check` — builds the workspace and
runs the test suite; (2) rustfmt + clippy linting; (3) `cargo deny` + `cargo
audit` — known-vulnerability scanning plus dependency policy (licenses,
sources, duplicate versions). Security posture baked in: the CI token is
read-only (`contents: read`), the workflow never uses `pull_request_target`
(the classic over-privileged-PR-workflow trap), actions are pinned by commit
SHA where verifiable, and all tooling runs through the repo's own locked flake
so CI and local dev use identical versions. A Renovate config
(`.github/renovate.json`) then keeps dependencies and flake inputs updated
through reviewed PRs instead of silent manual bumps.

**Fix status:** implemented in this lane (`.github/` files).

## V2-13 — Bundled SQLite pinned ~2 years old (med)

**What it is:** the workspace depends on rusqlite 0.32 / libsqlite3-sys 0.30,
which bundle an SQLite version from around mid-2024. The daemon stores
agent-authored (untrusted) content in SQLite, so memory-safety bugs in the
bundled engine are reachable by malicious input.

**Why it matters:** database engines are a common CVE target; an old bundled
copy means known vulnerabilities can sit in the binary even though the rest of
the stack is current.

**How it is fixed:** the bump itself needs a reachable crates.io index to
resolve current versions — the sandbox network is loopback-only (verified:
`cargo update` dry-run failed on DNS), so this is a verify-first item. What is
implemented here is the **gate that makes the bump safe and recurring**: the
new CI (V2-12) runs `cargo deny check advisories` and `cargo audit` on every
change, so an outdated/vulnerable SQLite line fails the PR instead of landing.
The `bundled` feature is deliberately kept (reproducible builds, no system
library drift). Bump procedure for the integrator: `cargo update -p rusqlite -p
libsqlite3-sys`, then the advisory check must pass.

**Fix status:** gating implemented here; the version bump itself is a
networked follow-up (documented in fixes.md).

## V2-14 — `.gitignore` gaps + whole-tree store copy (med)

**What it is:** two related problems. (a) `.gitignore` only covered a few
patterns, so secret-bearing files with common extensions (`*.pem`, `*.key`,
`*.db`, `vapid*.json`, …) could be committed accidentally. (b) The Nix flake
copies the *entire* working tree (`src = ./.`) into the Nix store, so anything
committed — including secrets and stray fixtures — lands in a world-readable
store path.

**Why it matters:** the Nix store is readable by every user/process on the
machine; secrets copied there leak beyond the repo. Committed secret files also
end up in build artifacts, logs, and distribution tarballs.

**How it is fixed:** split by ownership. This lane did the flake side:
`flake.nix` now uses a `cleanSourceWith` filter for both the package and checks
derivations that trims transient artifacts (`.tmp-*`, `target`, `result`,
`.kongchi`) from the store copy. The `.gitignore` secret-pattern additions are
owned by the secrets lane (messaged, per the plan's dedup note).

**Fix status:** flake side implemented here; `.gitignore` side owned by the
secrets lane.

## V2-45 — Flake input is a floating branch (low)

**What it is:** the flake's only input, nixpkgs, pointed at the moving
`nixos-unstable` branch. `flake.lock` pinned the resolved revision, but a
routine `nix flake update` would pull whatever the branch head was at that
moment — a toolchain or package-set change with no review gate.

**Why it matters:** upstream nixpkgs is huge and changes constantly; a
compromised or merely-drifted upstream would enter silently on the next
routine update, changing compiler/package versions across the whole project.

**How it is fixed:** the input URL is now pinned to the exact revision already
in `flake.lock`
(`github:NixOS/nixpkgs/2786a2a72088ecf32aea5b3ec52099e6a7cff78f`), so today's
builds are unchanged but future updates are explicit. `flake.lock`'s
`original.ref` was updated to match. Ongoing updates flow through Renovate PRs
(`.github/renovate.json`) that require a human to review `flake.lock` diffs.

**Fix status:** implemented in this lane.

## V2-46 — Soak/dev tooling resolves floating `nixpkgs#…` refs (low)

**What it is:** `scripts/ui-soak.sh` pulled Node, Chromium, Playwright, cargo,
etc. via `nix shell nixpkgs#…` / `nix eval --raw nixpkgs#…`. Those references
resolve through the *flake registry* at run time, not through the repo's
`flake.lock`.

**Why it matters:** the soak-test toolchain (Chromium, Playwright, Node) could
change between runs without any pinning or review, making soak results
non-reproducible and letting an unreviewed upstream change into the test path.

**How it is fixed:** the repo flake's devshell now includes `nodejs`,
`chromium`, and `playwright-driver` (plus `cargo-deny`/`cargo-audit` for the
new CI), so the toolchain resolves from the locked flake. The script itself
(`scripts/`, outside this lane's scope) should switch to `nix develop` /
`nix build .#devShells.<system>.default` — messaged to the console lane as the
nearest owner.

**Fix status:** flake side implemented here; script change coordinated.

## V2-47 — ntfy notification server accepts any host/scheme (low)

**What it is:** the daemon's notification setting (`notify.ntfy_server`) accepts
any string containing `://` as the server URL, including plain `http://` and
arbitrary hosts. Notification bodies carry task titles/bodies (sensitive run
state) and are sent with an optional bearer token.

**Why it matters:** a careless or malicious config value silently turns the
notification channel into an exfiltration path — all attention-item content
goes to whatever host was configured, possibly in plaintext.

**How it is fixed:** the fix lives in daemon code (`notify.rs`: restrict
schemes to http/https with a warning on plain http, confirm or allowlist
non-default servers, keep the "topic is a shared secret" UI copy consistent).
That file is outside this lane's scope, so it was messaged to the secrets lane
(config/secrets owner; adjacent to the v1 crypto/push lane) to avoid
double-fixing.

**Fix status:** coordinated — owned by the secrets lane.

## V2-60 — Absolute/tree-escaping symlinks at repo root (info)

**What it is:** the repo root carries fixture artifacts: `lnk-var -> /var`
(absolute symlink), `deep-link -> ../../../etc/passwd` (escapes the tree at
some depths), and zero-byte files with awkward names (`a..b.txt`,
`weird..name.txt`, `with space.txt`).

**Why it matters:** these are copied as-is into the Nix store via `src = ./.`
(dangling references outside the store), and names with spaces/double-dots
break naive tooling.

**How it is fixed:** the flake store copy is trimmed by the new `srcFiltered`
helper (V2-14). Moving the fixtures themselves under `tests/fixtures/` with
controlled names is outside this lane's scope — messaged to the sandbox lane
(path/symlink owner).

**Fix status:** flake side implemented here; fixture relocation coordinated
with the sandbox lane.

## V2-61 — Duplicate crate versions in the lockfile (info)

**What it is:** ten crates appear in two version lines each in `Cargo.lock`
(e.g. `digest` 0.10+0.11, `getrandom` 0.2+0.4, `syn` 2.0+3.0) — typical of a
tree mid-migration, not a defect, but it doubles the advisory-check surface.
The crypto-adjacent pairs (digest, getrandom, rand_core, crypto-common) are the
ones to watch: an old vulnerable copy can persist while the new one is safe.

**Why it matters:** every advisory must be checked against two version lines;
a duplicate can hide a vulnerability that the "current" line already fixed.

**How it is fixed:** `.github/cargo-deny.toml` (wired into CI) sets
`[bans] multiple-versions = "warn"` so duplicate sprawl is visible on every
PR, with a note to tighten to `"deny"` once consolidated. Actual consolidation
(targeted `cargo update` per pair) needs a reachable registry — verify-first
via the new CI; `Cargo.lock` was deliberately not hand-edited (no
manifest/lock drift introduced).

**Fix status:** policy implemented here; consolidation is a networked
follow-up.

## V2-62 — Placeholder repository metadata (info)

**What it is:** `Cargo.toml` declared `repository =
"https://example.invalid/kongchi"` — a placeholder domain that does not exist.

**Why it matters:** provenance metadata should be trustworthy; a fake repo URL
misleads consumers and publishing tooling if the crates are ever published.

**How it is fixed:** the placeholder field was removed from
`[workspace.package]`, replaced with a comment to set the real repository URL
before publishing (no real URL is recoverable offline — no git remote is
configured and the README contains none). This change does not affect
`Cargo.lock`.

**Fix status:** implemented in this lane.

---

## Summary table

| V2 id | Finding | Fix status in this lane |
|---|---|---|
| V2-12 | No CI | Implemented: `.github/workflows/ci.yml`, `.github/cargo-deny.toml`, `.github/renovate.json` |
| V2-13 | Old bundled SQLite | Gate implemented (CI advisories); bump is networked verify-first |
| V2-14 | gitignore gaps + store copy | Flake side implemented (`cleanSourceWith`); `.gitignore` → secrets lane |
| V2-45 | Floating flake branch | Implemented: input pinned to locked rev + renovate gating |
| V2-46 | Floating soak refs | Flake side implemented (devshell); script → console lane |
| V2-47 | ntfy any host/scheme | Coordinated → secrets lane (daemon code out of scope) |
| V2-60 | Root symlinks/fixtures | Flake side implemented; fixture move → sandbox lane |
| V2-61 | Duplicate lockfile versions | Policy implemented (cargo-deny bans); consolidation verify-first |
| V2-62 | Placeholder repo URL | Implemented: field removed, TODO comment added |
