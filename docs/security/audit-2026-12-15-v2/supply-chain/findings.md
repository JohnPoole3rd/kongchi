# Lane 8 — Supply-chain audit (run_05a98dab67d94aaa80a1e8434101f551)

Task `tsk_1e31b04cbf7a41e18a31c5c7ceaf696a` · base `02cfb91` (source `646fa5b`) · 2026-12-15.
Lens: dependency versions, lockfile hygiene, flake inputs, build scripts, CI permissions,
vendored/generated code, npm/package deps in web assets.

**Method caveat:** sandbox seccomp blocks cargo/rustc/node (per run plan + repo playbook),
so no `cargo audit` / `cargo deny` / `nix flake check` was executed. All analysis below is
static (grep/awk/ls/file reads); exact commands are in §Verification. Version claims that
depend on an advisory DB are marked "verify with an audit tool when runnable".

**Dedup vs v1 + remediation:** v1 notes exist for lanes a (auth), c (crypto/push),
d (sandbox/secrets) — none covers dependencies/lockfiles/CI/flake inputs, so no v1
dedup conflicts. Note: the plan cites `audit/run_2b31f0999c554c87aaff55cd27ae5d5a/{a,b,c,d}`
but note `b` does not exist (only a/c/d). The plan also cites
`docs/security/remediation-2026-12-15/` — that directory does not exist in the repo
(only `docs/security/2026-12-15/`), so no in-flight fixes were found to dedup against.
Overlap flags with sibling v2 lanes are marked inline.

---

## Findings

### SP-01 (med) — No CI at all: zero automated supply-chain checks
**Evidence:** repo root `ls -la` and glob `.github/**` → no `.github/`, no workflow files;
`grep -rniE 'github actions|\.github/workflows|CI pipeline|dependabot|renovate|cargo (audit|deny)' docs/*.md README.md` → 0 hits. The flake defines a `checks` derivation
(flake.nix:49-70, `doCheck = true`, 1800 s timeout) but nothing runs it automatically.
**Risk:** dependency vulnerabilities (SP-02, SP-08), lockfile drift, flake-input drift
(SP-03), and test regressions all land unreviewed. The "CI permissions" lens has no
surface today only because there is no CI; when CI is added, an over-broad
`GITHUB_TOKEN` (default write scopes) on `pull_request_target` workflows is the classic
follow-on flaw.
**Fix:** add a minimal workflow set — (1) `nix flake check` (tests + build),
(2) `cargo deny check` (advisories + bans + licenses) against the advisory DB,
(3) clippy/rustfmt — with least-privilege `permissions:` blocks
(`contents: read`, `pull-requests: write` only where needed), prefer PR-triggered
`pull_request` (never `pull_request_target` for untrusted PRs), pin third-party actions
by SHA or run steps through the locked flake. Add Renovate/Dependabot for `Cargo.lock`
and `flake.lock` with human review of lock bumps.

### SP-02 (med) — Bundled SQLite pinned ~2 years old (rusqlite 0.32.1 / libsqlite3-sys 0.30.1)
**Evidence:** `Cargo.toml:42` `rusqlite = { version = "0.32", features = ["bundled"] }`;
`Cargo.lock:1806` area — `libsqlite3-sys 0.30.1` (bundles SQLite ~3.46.x).
**Risk:** the daemon parses untrusted, agent-authored content in SQLite (task bodies,
notes, transcripts, message payloads — see store crate). SQLite memory-safety CVEs fixed
in 3.47–3.50+ are reachable through malicious content fed to the DB engine. Offline I
cannot confirm which advisories apply (no audit tool runnable) — treat as verify-first.
**Fix:** bump `rusqlite`/`libsqlite3-sys` to current, then run `cargo audit` /
`cargo deny check advisories` once an execution-capable environment is available, and
gate on it in CI (SP-01). The `bundled` feature is good practice (reproducible, no system
lib drift) — keep it.

### SP-03 (low) — Flake input is a floating branch; drift only gated by lockfile review
**Evidence:** `flake.nix:4` `inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";`.
Mitigation present: `flake.lock` pins rev `2786a2a72088ecf32aea5b3ec52099e6a7cff78f` +
narHash `sha256-f/VVvxf5RsQgWVhUtefoca5ktVg0DA2bnkMOcmSnozo=` (committed).
**Risk:** builds are reproducible from the lock, but `nix flake update` pulls a moving
branch — toolchain/compiler/package-set changes with no review gate. A compromised or
drifted upstream nixpkgs enters silently on the next routine update.
**Fix:** pin the input to a rev (or use Renovate's nix module to batch lock bumps), and
require review of `flake.lock` diffs in CI (SP-01). Single-input flake is otherwise clean
(no transitive input sprawl).

### SP-04 (low) — Soak/dev tooling resolves floating `nixpkgs#…` refs at runtime
**Evidence:** `scripts/ui-soak.sh:16-20` — `exec nix shell nixpkgs#nodejs
nixpkgs#chromium nixpkgs#playwright-driver nixpkgs#cargo nixpkgs#rustc nixpkgs#gcc
nixpkgs#curl nixpkgs#git …` and `scripts/ui-soak.sh:8,20` —
`PLAYWRIGHT_CORE=$(nix eval --raw nixpkgs#playwright-driver.outPath)`; consumed via
`require(process.env.PLAYWRIGHT_CORE)` in `scripts/ui-soak.mjs:14`.
**Risk:** these refs resolve through the flake registry at run time, *not* through the
repo's `flake.lock` — the soak/CI toolchain (Chromium, Playwright, Node) can change
between runs with no pinning or review, and the eval'd path string is interpolated
without validation.
**Fix:** source soak deps from the repo flake (add `playwright-driver`, `chromium`,
`nodejs` to the devshell in flake.nix:11-20, or `nix build .#devShells.x86_64-linux.default`
in the script), or use explicit rev-pinned `github:NixOS/nixpkgs/<rev>#…` refs.

### SP-05 (low) — ntfy notification server accepts any host/scheme (exfil path via config)
**Evidence:** `crates/kongchi/src/commands/daemon/notify.rs:17` (`DEFAULT_SERVER =
"https://ntfy.sh"`), `notify.rs:35-47` (`notification_url`: any string containing `://`
is accepted as-is; scheme-unrestricted `Url::parse`; the test at `notify.rs:189` even
asserts `http://127.0.0.1:8080` is valid), config write path
`crates/kongchi/src/commands/daemon/web.rs:2602,2788-2790`, UI default
`web/app.js:6190`. Push bodies include task titles/bodies (sensitive run state), sent
with optional bearer token (`notify.rs:136`).
**Risk:** a malicious or careless `notify.ntfy_server` config value silently redirects
all attention-item content to an arbitrary host (exfiltration channel); `http://` values
mean plaintext transport. Distinct code path from lane C's C-01 (web-push *subscription*
endpoints) — cross-ref [[lane C]] so the two are not double-fixed.
**Fix:** restrict schemes to http/https (warn on plain http); optionally confirm or
allowlist non-default servers; document that the topic itself is a shared secret (the
UI copy at `app.js:6187` already says this — keep it consistent with the default).

### SP-06 (low) — `.gitignore` gaps + whole-tree `src = ./.` store copy
**Evidence:** `.gitignore` covers only `/target`, `**/*.rs.bk`, `.env`, `.direnv/`,
`result`, `.kongchi/worktrees/`, `.tmp-cargo-home/`, `.tmp-target/`. `flake.nix:30,57`
use `src = ./.` for both package and checks derivations.
**Risk:** secret-bearing files with common extensions not ignored — `*.pem`, `*.key`,
`id_rsa*`, `*.p12`, `*.sqlite`/`*.db`, `vapid*.json`, `credentials*` — get committed and
are copied wholesale into the world-readable Nix store by `src = ./.`. Also stray
fixtures pollute the store copy (see SP-07).
**Fix:** extend `.gitignore` with key/cert/db/secret patterns; consider explicit source
filtering for the flake (`pkgs.lib.cleanSourceWith` or moving fixtures under
`tests/fixtures/`). **Coordination:** lane 6 (secrets-config) also owns the
`.gitignore`/file-perms lens — dedup there; this finding is from the build/store
surface.

### SP-07 (info) — Absolute/tree-escaping symlinks committed at repo root
**Evidence:** `lnk-var -> /var` (broken symlink in sandbox), `deep-link ->
../../../etc/passwd` (escapes the tree depending on repo depth); plus zero-byte
fixtures `a..b.txt`, `weird..name.txt`, `with space.txt`.
**Risk:** copied as-is into the Nix store via `src = ./.` → dangling references outside
the store; names with spaces/double-dots break naive tooling; the `deep-link` name
suggests a path-traversal fixture (lane 5 sandbox territory) that should live in a
fixture dir rather than the repo root.
**Fix:** move fixtures under `tests/fixtures/` with controlled names; avoid absolute
symlinks in committed trees.

### SP-08 (info) — Duplicate crate versions in the lockfile (audit-surface sprawl)
**Evidence:** `Cargo.lock` — `base64` 0.22.1+0.23.1, `digest` 0.10.7+0.11.3,
`getrandom` 0.2.17+0.4.3, `rand_core` 0.6.4+0.10.1, `syn` 2.0.119+3.0.10, `hashbrown`
0.14.5+0.17.2, `block-buffer` 0.10.4+0.12.1, `cpufeatures` 0.2.17+0.3.1,
`crypto-common` 0.1.7+0.2.2, `windows-sys` 0.52.0+0.61.2.
**Risk:** every advisory must be checked against two version lines; crypto-adjacent
duplicates (`digest`, `getrandom`, `rand_core`, `crypto-common`) are the ones to watch —
a vulnerable old copy can persist while the new one is safe.
**Fix:** consolidate via targeted `cargo update`/dependency bumps where the tree allows;
add `cargo deny` bans (duplicate-versions policy) + advisories in CI (SP-01). All
duplicate pairs here are current majors — typical mid-migration tree, not a defect per se.

### SP-09 (info) — Placeholder repository metadata
**Evidence:** `Cargo.toml:22` `repository = "https://example.invalid/kongchi"`.
**Risk:** provenance metadata is misleading for consumers/publishers; matters if the
crates are ever published or if downstream tooling validates the repo field.
**Fix:** set the real repository URL (or omit the field until one exists).

---

## Verified clean (supply-chain lens)

- **Lockfile hygiene:** 287 packages; 278 registry deps each with a `checksum` (the 9
  without are the workspace path crates); **zero** git/url/path-sourced external deps;
  no `[patch]`/`[replace]` sections; no `.cargo/config.toml` registry overrides
  (checked: `find . -name config.toml -path '*.cargo*'` → none). `Cargo.lock` v4,
  workspace `resolver = "2"`.
- **No build scripts:** glob `**/build.rs` → 0 hits; native compilation is confined to
  `libsqlite3-sys`/`aws-lc-sys` via `cc`/`cmake` (preBuild adds cmake+ninja to PATH,
  flake.nix:33-34) — no network or arbitrary-exec build steps.
- **Crypto stack current (as of lock):** ring 0.17.14, rustls 0.23.46, rustls-webpki
  0.103.17, aws-lc-rs 1.19.0, argon2 0.5.3, aes-gcm 0.10.3, sha2 0.11.2, uuid 1.29.3
  (v4), subtle 2.6.1, zeroize 1.9.2; **no openssl/OpenSSL-sys** anywhere (rustls-only,
  `Cargo.toml:40` reqwest features). No legacy `time 0.1`, `net2`, or `quick-error`.
- **Web assets are first-party:** no `package.json`/lockfile anywhere; `app.js` (7,528
  lines) has no vendored-library signatures (lodash/jquery/preact/vue/react/htmx/d3/
  chart.js/bootstrap → 0 hits) and no minification markers; `index.html` references only
  same-origin `/assets/*` + `/icons/*` (no CDNs, so no SRI gaps); SVG/PNG icons contain
  no `<script>`/`onload=`/`javascript:` payloads (grep → 0).
- **No committed secrets:** pattern sweep
  `(api[_-]?key|secret|password|token)\s*[:=]\s*["'][A-Za-z0-9/+_-]{12,}` over
  *.rs/*.toml/*.nix/*.sh/*.js/*.mjs/*.html → only test fixtures
  (`auth.rs:77` "test-control-token", `ui-soak.mjs:31,200` soak passwords). No curl|sh
  or eval patterns in scripts; `set -euo pipefail` used in all three shell scripts.
- **External runtime deps:** only `https://ntfy.sh` default (SP-05 governs) and a
  loopback broker URL template (`app.js:6311`).

## Verification (exact commands, this session)

```
ls -la                                   # root listing; no .github/, stray fixtures visible
cat .gitignore
awk '/^\[\[package\]\]/{p=1} p&&/^name = /{n=$3} p&&/^version = /{v=$3; gsub(/"/,"",n); gsub(/"/,"",v); print n" "v; p=0}' Cargo.lock | sort   # 287 pkgs
grep -c 'source = "registry' Cargo.lock  # 278
grep -n 'source = "git\|source = "url\|source = "path' Cargo.lock   # no matches
grep -c '^checksum = ' Cargo.lock        # 278
grep -n '\[patch' Cargo.toml crates/*/Cargo.toml                     # no matches
find . -name 'config.toml' -path '*.cargo*'                          # none
for f in crates/*/Cargo.toml; do cat "$f"; done                      # all deps workspace/path; no git deps
glob **/build.rs, **/package.json, .github/**                        # all empty
grep -rn 'ntfy' crates/kongchi/src --include='*.rs'                  # notify.rs, daemon.rs, web.rs
grep -nE 'nixpkgs#|github:' scripts/ flake.nix docs/*.md README.md   # SP-03/SP-04 refs
grep -rhoE 'https?://[^"'"'"' )>]+' crates/kongchi/src/commands/daemon/web/ | sort -u
grep -rnEi '(api[_-]?key|secret|password|token)\s*[:=]\s*["'"'"'][A-Za-z0-9/+_-]{12,}' --include=… .   # secret sweep
grep -cE '<script|onload=|javascript:' web/*.svg web/icons/*          # 0 each
file deep-link lnk-var a..b.txt weird..name.txt 'with space.txt'     # symlink/fixture check
```

Not run (seccomp-blocked per run plan): `cargo audit`, `cargo deny`, `nix flake check`,
`node --check scripts/ui-soak.mjs`.