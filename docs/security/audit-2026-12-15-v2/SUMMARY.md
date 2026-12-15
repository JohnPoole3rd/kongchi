# Security audit v2 — rollup SUMMARY

Run `run_05a98dab67d94aaa80a1e8434101f551` · synthesis task
`tsk_bdb2ab20bbe64000976d07229d88c0c9` · base `02cfb91` (devshell source
`646fa5bec0f0ff04b470b95ba3a552f5edd5ed53`) · 2026-12-15.

Rolls up the 8 v2 audit lanes into one deduped, severity-ranked list:
`daemon-surface`, `console-pwa`, `store`, `mcp`, `sandbox`, `secrets`,
`prompts`, `supply-chain` (each lane's full report with file:line evidence +
verification log lives in its own `findings.md` under this directory).

**Method caveat (all lanes):** sandbox seccomp blocks `cargo`/`rustc`/`nix
build`/`node`, so every lane used structural analysis (grep/awk/sed/code
reading) plus, for the sandbox lane, live in-sandbox probes. No compile/test
success is claimed; exact commands are recorded in each lane's `findings.md`.
This rollup re-probed the worktree layout and spot-checked the headline
evidence anchors (`sw.js` cache name, `TcpListener::bind`,
`create_operator_message`, `.gitignore`, `request_redteam` focus cap) before
trusting the lane citations.

---

## Dedup baseline

- **v1 audit** lives under `docs/security/2026-12-15/` (lanes `auth`,
  `crypto-push`, `data-sandbox`, `injection` + `SUMMARY.md`), with shared notes
  `audit/run_2b31f0999c554c87aaff55cd27ae5d5a/{a,c,d}`. Note: the run plan also
  cites note `b`, but **note `b` does not exist** (only a/c/d) — the lane-B
  report is the `injection` lane file in the v1 dir.
- **Remediation:** the run plan's `docs/security/remediation-2026-12-15/`
  directory **does not exist** in this worktree (all 8 lanes independently
  verified: `docs/security/` contains only `2026-12-15/`). So no in-flight fix
  diffs were available to check against; every item below was validated against
  the base code, and items that overlap v1 are marked "tracked / incomplete
  remediation" rather than counted as new.
- **ID namespacing:** the `sandbox` and `secrets` lanes both used `S-xx` ids.
  This rollup namespaces them `SBX-xx` (sandbox) and `SEC-xx` (secrets) and gives
  each consolidated finding a stable `V2-xx` id.

---

## Rollup counts

| | crit | high | med | low | info | total |
|---|---|---|---|---|---|---|
| **Raw lane findings** | 0 | 0 | 14 | 39 | 18 | **71** |
| **Consolidated (after cross-lane dedup)** | 0 | 0 | **14** | **33** | **17** | **64** |

71 raw lane findings consolidate to 64 via 7 cross-lane merges (each merges two
or more lenses on the same root cause into one row; see §Cross-lane merges).
0 critical, 0 high — the surface is fundamentally sound; the gaps are
availability/DoS, input-boundary, secrets-at-rest, and prompt-trust shaped.

**NEW vs already-tracked:** 57 of the 64 consolidated findings are new for v2.
7 are v1 items whose remediation is **incomplete** in base (re-reported as
tracked, not new): V2-06, V2-10, V2-20, V2-31, V2-36, V2-37, V2-53 (detail in
§Already tracked from v1).

---

## Master findings table

Severity is the consolidated severity. "Lanes" lists the source lane ids that
were merged into the row (a row may cite several). File:line anchors are from
the lane reports and were re-verified against base.

### Med (14)

| ID | Severity | Area | Lanes | file:line | One-line scenario |
|----|----------|------|-------|-----------|-------------------|
| V2-01 | med | daemon | DS-01 | `daemon.rs:176-179,228`; `config.rs:25-35` | Console listener has no TLS option; credentials/session cookies ride plaintext on non-loopback binds. |
| V2-02 | med | console | PWA-1 | `web/sw.js:17,94-108`; `web.rs:255-262` | SW serves a stale, unversioned app shell indefinitely (cache-first, fixed cache name); post-upgrade clients keep old shell + poisoned assets. |
| V2-03 | med | store | SD-04 (umbrella) | `store.rs:5300-5358,5416-5456,4130-4163,4220-4246,4351-4374,5490-5530` | Agent/operator-written text (changesets, evidence, messages, reviews) has no store-boundary size caps; row-count retention does not bound bytes. |
| V2-04 | med | store | SD-03 | `store.rs:442-456,2535-2572` | `agent_contexts` keeps full assembled prompt forever with no cap/prune; persists secrets seen by agents in plaintext. |
| V2-05 | med | mcp/prompts | MC-01 + PA-03 | `kongchi-mcp/src/lib.rs:1715-1785`; `store.rs:4220-4246` | `operator_message` accepts unbounded `body` and arbitrary JSON `data`; stored verbatim, read back in full → store bloat + operator context exhaustion. |
| V2-06 | med | mcp/prompts | MC-06 + PA-02 | `kongchi-mcp/src/lib.rs:2033-2052`; `store.rs:4468-4500` | `agent_message` has no body/kind caps (v1 B-06 still open); megabyte bodies / exotic kinds flood recipient context. |
| V2-07 | med | mcp/prompts | MC-02 + PA-09 | `kongchi-mcp/src/messaging.rs:100-148`; `lib.rs:1852-1868` | `request_redteam` has no rate limit/dedup and uncapped `reason`; looped calls spawn unbounded $0.50 priority-80 tasks. |
| V2-08 | med | secrets | SEC-S01 | `config.rs:225,253`; `broker.rs:2704-2760` | Broker secrets default to plaintext at rest; no secure key-gen helper, no minimum-entropy check on operator key. |
| V2-09 | med | secrets | SEC-S02 | `config.rs:387-397`; `init.rs:22-26` | `KongchiConfig::write_if_missing` writes config world-readable (0644) via bare `fs::write`, unlike the 0600 `write` path; config can hold tokens/passwords. |
| V2-10 | med | prompts/daemon | PA-01 | `daemon.rs:5353-5370` | Operator-wake prompt interpolates agent-authored message body/data raw with no envelope/escape (v1 B-01 envelope half still open); injection into highest-privilege prompt. |
| V2-11 | med | prompts/mcp | PA-04 | `kongchi-mcp/src/lib.rs:1433-1503,2651-2654` | `note_write`/`note_move` have no path-ownership namespace; any agent can forge/overwrite another task's `handoff`/`spec`/`plan` (handoff spoofing). |
| V2-12 | med | supply-chain | SP-01 | repo root (no `.github/`) | No CI at all: zero automated supply-chain/test checks; lockfile + flake-input drift land unreviewed. |
| V2-13 | med | supply-chain | SP-02 | `Cargo.toml:42`; `Cargo.lock` (libsqlite3-sys 0.30.1) | Bundled SQLite pinned ~2 years old; daemon parses untrusted agent-authored content in SQLite (verify-first against advisory DB). |
| V2-14 | med | secrets/supply-chain | SEC-S03 + SP-06 | `paths.rs:17-33`; `.gitignore`; `flake.nix:30,57` | `.gitignore` leaks the relative-path fallback and lacks secret patterns (`*.pem/*.key/*.db/vapid.json`); whole-tree `src = ./.` copies secrets into the Nix store. |

### Low (33)

| ID | Severity | Area | Lanes | file:line | One-line scenario |
|----|----------|------|-------|-----------|-------------------|
| V2-15 | low | daemon | DS-02 | `daemon.rs:228,449` | No HTTP-level timeouts/connection limits: slowloris / unbounded-connection DoS (only bound is 16 MiB body). |
| V2-16 | low | daemon | DS-03 | `web.rs:3394,3488-3505`; `daemon.rs:112` | One global `chat_lock` serializes every operator chat across all repos, held up to ~180 s per turn. |
| V2-17 | low | daemon | DS-04 | `web.rs:3314-3322,3352-3355` | `ChatRequest.message` has no length cap; ~16 MiB of text can be injected per chat turn. |
| V2-18 | low | daemon/console | DS-05 + PWA-5 | `web.rs:138-148` | CSP permits `style-src 'unsafe-inline'`; no COOP/CORP/HSTS headers (strong `script-src 'self'` intact). |
| V2-19 | low | console | PWA-2 | `web/sw.js:94-108` | SW caches any same-origin 200 response without content-type/integrity checks; one poisoned response trusted forever. |
| V2-20 | low | console | PWA-3 | `web/sw.js:127,147-171` | Push payload `url` navigated unvalidated (v1 B-03/A5 — fix still absent in base); phishing vector. |
| V2-21 | low | console | PWA-4 | `app.js:658,182` (~32 sites) | API strings interpolated into `style`/`class` with zero client-side validation (server validates colors today). |
| V2-22 | low | store | SD-01 | `store.rs:682-690,7406-7421` | `events` table: no retention cap, no payload size cap; unbounded disk growth. |
| V2-23 | low | store | SD-02 | `store.rs:632-654` | `broker_leases`/`broker_requests`: no retention pruning (no `DELETE FROM broker_*`). |
| V2-24 | low | store/mcp | SD-05 + MC-03 + MC-04 | `store.rs:886-964,1476-1556`; `lib.rs:2268,2358` | Create-path validation weaker than edit: `role`/`risk`/`budget_usd`/`priority` unvalidated; NaN/Inf budgets make the spend gate fail open. |
| V2-25 | low | store | SD-06 | `store.rs:929-934,3847-3866` | Timestamps accepted as arbitrary strings; expiry comparisons are lexicographic (latent drift for new callers). |
| V2-26 | low | store | SD-07 | `store.rs:6363-6397` | Soft-deleted notes are never purged (forensic/privacy exposure outlives delete). |
| V2-27 | low | store | SD-08 | `store.rs:1129-1137,1266-1324` | Archived data is never purged; no hard-delete path at all (DB grows monotonically). |
| V2-28 | low | store | SD-10 | `store.rs:831-880,6945-6957` | Migration strategy has no version ledger (`PRAGMA user_version`) or down-path; non-additive changes untracked. |
| V2-29 | low | sandbox | SBX-S01 | `seccomp.rs:112-113` | Seccomp deny list misses legacy `SYS_umount`; task can degrade its own mount topology after `capset`. |
| V2-30 | low | sandbox | SBX-S02 | `run.rs:1095-1119` | Unmasked `/proc` kernel-info files (`iomem`/`kmsg`/`sysrq-trigger`…); DAC-only gating is re-acquirable via `capset`. |
| V2-31 | low | sandbox | SBX-S03 | `run.rs:678-690` | `NIX_*` env values leak host paths (concrete instance of v1 D-09): `NIX_LDFLAGS` discloses host username/layout. |
| V2-32 | low | sandbox | SBX-S04 | `run.rs:160-176,213-236` | Timeout/cleanup relies on process-group kill; daemonized descendants orphaned when cgroups unavailable (resource DoS). |
| V2-33 | low | sandbox | SBX-S05 | `lib.rs:17`; `landlock.rs:110-175` | Landlock minimum ABI (6) declared but not enforced on the run path; ABI 1–5 hosts silently drop socket/signal scoping. |
| V2-34 | low | sandbox | SBX-S06 | `run.rs:1235-1253` | Read-only bind check uses string-prefix path matching; mountinfo parser does not unescape `\040`, can mis-classify writable source as RO. |
| V2-35 | low | sandbox | SBX-S07 | `run.rs:1265-1296` | `.git` symlink case unhandled by the git-metadata guard (only file + directory branches); target string disclosed. |
| V2-36 | low | secrets | SEC-S04 | `diagnostics.rs:777-789,791-823`; `config.rs:101-106` | Redaction gaps: `ntfy_topic` not a needle, URL-path secrets untouched, three divergent redactors (concrete form of v1 D-05). |
| V2-37 | low | secrets | SEC-S05 | `push.rs:166-171,157-160` | VAPID private key never encrypted at rest; write→chmod race leaves it briefly world-readable (v1 D-04 overlap). |
| V2-38 | low | secrets | SEC-S06 | `paths.rs:44-51` | `Paths::ensure()` omits `runtime_dir` (holds `control.token`) from the 0700 loop. |
| V2-39 | low | secrets | SEC-S07 | `broker.rs:499-503`; `managed_host.rs` | Broker Unix-socket and managed-host-port bind→configure races (connect/port-hijack window). |
| V2-40 | low | prompts | PA-05 | `daemon.rs:8210-8273` | Handoff envelopes lack the data-trust framing used for messages; consumed as authoritative context. |
| V2-41 | low | prompts | PA-06 | `daemon.rs:6847-6858,6833-6845` | Retry prompt interpolates task title / run goal / reviewer feedback raw (bypasses `prompt_field` pattern). |
| V2-42 | low | prompts | PA-07 | `daemon.rs:6700-6800`; `host.rs:336-343` | Verification evidence reaches reviewer prompt unescaped and reviewer is told to treat it as authoritative. |
| V2-43 | low | prompts | PA-08 | `daemon.rs:6864-6898` | `verification_failure_context` interpolates evidence command/output raw into retry dispatch (no envelope). |
| V2-44 | low | mcp | MC-05 | `lib.rs:1786-1850`; `store.rs:5416-5458` | `task_attach_image`: unbounded `name`, oversized evidence rows (~5.3 MiB data URL in `output_tail`). |
| V2-45 | low | supply-chain | SP-03 | `flake.nix:4` | Flake input is a floating branch (`nixos-unstable`); drift gated only by lockfile review. |
| V2-46 | low | supply-chain | SP-04 | `scripts/ui-soak.sh:16-20` | Soak/dev tooling resolves floating `nixpkgs#…` refs at runtime, outside `flake.lock`. |
| V2-47 | low | supply-chain | SP-05 | `notify.rs:17,35-47` | ntfy notification server accepts any host/scheme (exfil path via config); `http://` allowed. |

### Info (17)

| ID | Severity | Area | Lanes | file:line | One-line scenario |
|----|----------|------|-------|-----------|-------------------|
| V2-48 | info | daemon | DS-06 | `auth.rs:346-357`; `daemon.rs:299,470-478` | Public unauthenticated surface leaks minimal recon (version via `/health`, `setup_required`). |
| V2-49 | info | daemon | DS-07 | `web/app.js:7505-7515` | No WebSocket/SSE surface; live views are 5 s HTTP polling (not a vuln; scope note). |
| V2-50 | info | console | PWA-6 | `app.js:103` | `h()` helper exposes an unused `innerHTML` sink (latent XSS footgun for future contributors). |
| V2-51 | info | console | PWA-7 | `app.js:4185-4187` | Attachment `href`/`src` not re-validated client-side (server builds `data:` URLs; CSP mitigates). |
| V2-52 | info | store | SD-09 | `store.rs` (schema) | Referential-integrity and uniqueness gaps (missing FKs; `operator_sessions.session_id` no UNIQUE/index). |
| V2-53 | info | store | SD-11 | `store.rs:772-778,810-821,5439` | Secrets-at-rest verification: push keys plaintext, DB default perms, `evidence.output_tail` raw (v1 D-02/03/04/06). |
| V2-54 | info | store | SD-12 | grep (no hits) | No backup / checkpoint / `VACUUM` path for the store (WAL can grow; no recovery export). |
| V2-55 | info | store | SD-13 | `store.rs:5311,2552,1544` | JSON serialization failures silently swallowed to empty defaults (hides future scope-loss bugs). |
| V2-56 | info | mcp | MC-07 | `lib.rs:613-624`; `messaging.rs:80-84` | `message_send` `kind` is free-form despite a documented 4-value vocabulary. |
| V2-57 | info | mcp | MC-08 | `lib.rs:1166-1246,605-610` | `shell_run` command length uncapped (relies on ARG_MAX; opaque spawn failure). |
| V2-58 | info | sandbox | SBX-S08 | `run.rs:386-388` | Worktree sanitization silently stops at depth 64 (setuid/xattr deeper survives). |
| V2-59 | info | sandbox | SBX-S09 | `run.rs:175`; `lib.rs:1238` | Timeout sentinel `124` collides with legitimate task exit codes (mis-diagnosis). |
| V2-60 | info | supply-chain | SP-07 | repo-root fixtures | Absolute/tree-escaping symlinks committed at repo root (`lnk-var`, `deep-link`). |
| V2-61 | info | supply-chain | SP-08 | `Cargo.lock` | Duplicate crate versions in lockfile (audit-surface sprawl; crypto-adjacent pairs to watch). |
| V2-62 | info | supply-chain | SP-09 | `Cargo.toml:22` | Placeholder repository metadata (`example.invalid`). |
| V2-63 | info | prompts | PA-10 | `lib.rs:254-301`; `store.rs:6112-6157` | Notes are repo-scoped, not run-scoped: cross-run read/tamper between concurrent runs. |
| V2-64 | info | prompts | PA-11 | `host.rs:309-352` | Role system prompts lack a general "untrusted content is data" rule (defense-in-depth gap). |

---

## Prioritized fix list

Ranked by severity, then exploitability/blast radius. The med items are the
ones to land first; lows are grouped by theme so a single fix can close several.

1. **Bound agent-authored input at the write boundary** (V2-03, V2-05, V2-06,
   V2-44, V2-24). Enforce size caps at the store insert boundary (message body,
   `data`, evidence `output_tail`/`name`, changeset fields, review notes) and
   validate `role`/`risk`/`budget_usd`/`priority` on create (finite budgets,
   allowlists). One choke point closes the whole DoS/injection class and the
   v1-B-06 residual.
2. **Envelope + escape the operator-wake and handoff paths** (V2-10, V2-40,
   V2-41, V2-42, V2-43). Wrap agent-authored content in `<operator_message>` /
   `<review_feedback>` / `<evidence>` envelopes with `escape_markup`, mirroring
   the existing `<agent_message>` pattern; add a data-trust line to handoffs.
3. **Ownership + trust for notes/handoffs** (V2-11, V2-63). Enforce agent-scope
   path ownership in `note_write`/`note_move` (reserve `tasks/*/handoff|spec`);
   consider run-namespacing notes.
4. **Transport + cache integrity for the console** (V2-01, V2-02, V2-19, V2-18).
   Add optional rustls to the console listener (mirror the broker), version/bump
   the SW cache name (or network-first), validate cached content-type, and tighten
   CSP (`style-src` nonce/hash + COOP/CORP/HSTS).
5. **Secrets at rest + ignore rules** (V2-08, V2-09, V2-14, V2-36, V2-37, V2-38).
   Auto-generate a broker key (or default encryption), make `write_if_missing`
   reuse the 0600 atomic path, extend `.gitignore` with secret patterns, unify
   the redactors, create `vapid.json` 0600 from the start, add `runtime_dir` to
   `ensure()`.
6. **Rate-limit + dedup the red-team request path** (V2-07). Cap `reason`,
   enforce `MAX_BODY_BYTES`, dedup against an open red-team task, per-run limit.
7. **Bound store growth end-to-end** (V2-04, V2-22, V2-23, V2-26, V2-27, V2-28).
   Prune/cap `agent_contexts`, `events`, `broker_*`; purge soft-deleted notes and
   archived runs; add a migration version ledger.
8. **Harden the sandbox boundary** (V2-29, V2-30, V2-31, V2-32, V2-33, V2-34,
   V2-35). Add `SYS_umount` to the deny list, extend the `/proc` mask list, apply
   the trusted-path policy to `NIX_*`, add `PR_SET_PDEATHSIG`/namespace-wide kill,
   enforce the Landlock minimum ABI, unescape mountinfo, handle the `.git`
   symlink branch.
9. **HTTP resilience** (V2-15, V2-16, V2-17). Add connection/read/keep-alive
   timeouts + a per-peer cap; move to per-repo chat locking; cap `ChatRequest.message`.
10. **Supply-chain hygiene** (V2-12, V2-13, V2-45, V2-46, V2-47). Add a minimal
    least-privilege CI (flake check + `cargo deny` + clippy), bump bundled SQLite,
    pin the flake input and soak refs, restrict the ntfy scheme.
11. **Prompt-trust defaults** (V2-64, V2-21, V2-50, V2-51). Add a "untrusted
    content is data" line to each role prompt; add client-side validation for
    color/class/attachment fields.

---

## Cross-lane merges

Seven merges collapsed two-or-more lenses on the same root cause into one
consolidated row (source ids preserved in the table's "Lanes" column):

| Consolidated | Merged lane ids | Shared root cause |
|---|---|---|
| V2-05 | MC-01 + PA-03 | `operator_message` unbounded body/`data` (mcp + prompts lens) |
| V2-06 | MC-06 + PA-02 | `agent_message` missing body/kind caps (mcp + prompts lens; v1 B-06) |
| V2-07 | MC-02 + PA-09 | `request_redteam` no rate limit/dedup + uncapped `reason` (mcp + prompts lens) |
| V2-14 | SEC-S03 + SP-06 | `.gitignore` secret-pattern gaps / relative-path fallback (secrets + supply-chain lens) |
| V2-18 | DS-05 + PWA-5 | CSP `style-src 'unsafe-inline'` + missing hardening headers (daemon + console lens) |
| V2-24 | SD-05 + MC-03 + MC-04 | Create-path validation weaker than edit (store + mcp lens) |
| V2-03 | SD-04 (umbrella) | Store-boundary size caps; cross-references the MCP instances V2-05/V2-06/V2-44/V2-57 rather than absorbing them |

Within-lane thematic clusters were left intact (e.g. the store lane's separate
retention vs caps vs migration findings) because each carries a distinct fix.

---

## Already tracked from v1 (incomplete remediation — not counted as new)

These overlap v1 findings whose fix is **not** present in base `646fa5b`; re-reported
as tracked, so the reviewer does not double-count them as v2 discoveries:

| Consolidated | v1 item | Status in base |
|---|---|---|
| V2-06 | B-06 (agent_message caps) | caps still absent at the MCP/store boundary |
| V2-10 | B-01 (operator prompt raw interpolation) | caps landed (`head_text`/`clip_text`); envelope/escape half not |
| V2-20 | B-03 / A5 (push payload `url`) | validation still absent in `sw.js` |
| V2-31 | D-09 (NIX_* relative values) | filter shape unchanged; concrete leak instance recorded |
| V2-36 | D-05 (divergent redactors) | redactor split persists; extended to `credential` + URL path |
| V2-37 | D-04 (vapid.json perms) | perms race + no load-path enforcement persist |
| V2-53 | D-02/D-03/D-04/D-06 (secrets at rest) | plaintext push keys, default DB perms, raw `output_tail` |

v1 items verified **fixed** in base (from the lane reports, not re-reported here):
global login-failure budget, CSRF signal + JSON on mutations, scheme-aware
`Secure` cookie, setup throttling, bounded throttle map, expanded CSP +
Referrer/Permissions policies (v1 lane A); push crypto core verified sound
(v1 lane C); `usage_events` RFC3339 validation, retention pruning, note/workspace
path normalization (v1 lane D).

---

## Per-lane raw tallies (for reconciliation)

| Lane | crit | high | med | low | info | total | Detailed report |
|---|---|---|---|---|---|---|---|
| daemon-surface | 0 | 0 | 1 | 4 | 2 | 7 | [findings.md](daemon-surface/findings.md) |
| console-pwa | 0 | 0 | 1 | 3 | 3 | 7 | [findings.md](console-pwa/findings.md) |
| store | 0 | 0 | 2 | 7 | 4 | 13 | [findings.md](store/findings.md) |
| mcp | 0 | 0 | 2 | 4 | 2 | 8 | [findings.md](mcp/findings.md) |
| sandbox | 0 | 0 | 0 | 7 | 2 | 9 | [findings.md](sandbox/findings.md) |
| secrets | 0 | 0 | 2 | 5 | 0 | 7 | [findings.md](secrets/findings.md) |
| prompts | 0 | 0 | 4 | 5 | 2 | 11 | [findings.md](prompts/findings.md) |
| supply-chain | 0 | 0 | 2 | 4 | 3 | 9 | [findings.md](supply-chain/findings.md) |
| **total** | **0** | **0** | **14** | **39** | **18** | **71** | — |

(Consolidated after the 7 cross-lane merges: 14 med / 33 low / 17 info = 64.)

---

## Reviewer notes

- **0 crit / 0 high** — no sandbox escape or auth bypass was observed; the route/auth
  layer, SQL parameterization, and crypto primitives were verified clean by the lanes.
- **Biggest themes:** (1) input/size bounds at write boundaries, (2) prompt-envelope
  consistency on the operator/handoff/retry/review paths, (3) secrets-at-rest + ignore
  rules, (4) store growth controls, (5) sandbox boundary completeness.
- **Verification limits:** all lanes were structural (seccomp blocks cargo/node/nix).
  Version/advisory claims (V2-13, V2-61) are "verify-first" — run `cargo audit` /
  `cargo deny` once an execution-capable environment exists.
- **Scope:** this rollup owns only `docs/security/audit-2026-12-15-v2/SUMMARY.md`;
  lane `findings.md` files were read, not edited. No product code changed. No secrets
  appear in this document (names/masks only).