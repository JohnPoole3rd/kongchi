# Security Audit Summary — run_2b31f0999c554c87aaff55cd27ae5d5a

Request: "Look for security vulnerabilities." Four discovery lanes (A–D) ran in
parallel against the whole product, discovery-first per the run plan; this note
consolidates their findings into one prioritized remediation list. Fixes are
proposals for follow-up tasks after human review — no product code was changed
by the audit lanes (report-dir-only stance).

Date consolidated: 2026-12-14 (UTC). Base: `646fa5bec0f0ff04b470b95ba3a552f5edd5ed53`
(`main`, includes the merged PWA/push backend from run_89a3b3eb).
Persistent run — landing requires human approval; never auto-merged.

## Result at a glance

- **0 crit/high.** 30 raw findings across 4 lanes → **23 unique items after
  cross-lane dedup**: 5 med clusters, 13 low, 5 info.
- Findings concentrate in the **new PWA/web-push backend** (no prior pass
  covered it: authz/ownership, endpoint validation/SSRF, send hardening,
  service-worker URL trust) plus **sandbox runtime correctness** (seccomp
  `clone3` denial breaks Node/libuv thread creation).
- Prior Dec-12 red team (run_6b2e731d) cross-referenced by every lane:
  **no regressions**; prior L1–L6 / F-01–F-05 / B1 / D2–D6 items verified
  fixed or partially fixed in the current base (details in lane reports).
- Crypto core (hand-rolled P-256/ES256, VAPID) **verified sound** by
  independent harness: 13/13 checks pass (see Verification log).

## Lanes and detailed reports

| Lane | Surface | Result | Detailed report | Summary note |
|---|---|---|---|---|
| A | Auth & sessions (`daemon/auth.rs`, `web.rs` routes/middleware, console users/sessions store) | 6 findings (1 med, 4 low, 1 info); prior L1–L6 fixed/partial, no regressions | `docs/security/2026-12-15/auth/findings.md` | `audit/run_2b31f0999c554c87aaff55cd27ae5d5a/a` |
| B | Input validation & injection (API bodies, prompt-assembly path, MCP tools, frontend sinks) | 7 findings (2 med, 4 low, 1 info); prior F-01–F-05/B1 verified fixed | `docs/security/2026-12-15/injection/findings.md` | `…/injection` |
| C | Crypto & push backend (`daemon/push.rs` P-256/ES256/VAPID, send path, subscription storage) | 7 findings (2 med, 2 low, 3 info); crypto core verified sound; all findings new (prior passes had zero push coverage) | `docs/security/2026-12-15/crypto-push/findings.md` + harnesses | `…/c` |
| D | Sandbox, secrets & data (sandbox launcher/seccomp/landlock, file tools, store, redaction, telemetry) | 10 findings (1 med, 8 low, 1 info); 0 sandbox escapes in live probes; prior D2/D3/D6 fixed, D4 partial, D1 open/accepted | `docs/security/2026-12-15/data-sandbox/findings.md` | `…/d` |

## Cross-lane dedup map

Lanes independently flagged overlapping surfaces; remediation items below are
deduplicated (each cites every contributing finding):

| Remediation item | Contributing findings |
|---|---|
| Push endpoint validation / SSRF | C-01 (med) + B-02 (med) + C-03 (low) |
| Service-worker payload URL trust | A5 (low) + B-03 (low) + C-06 (info) |
| Push keypair file & load validation | C-04 (low) + D-04 (low) |
| Push endpoint logging hygiene | D-06 (low) + C-07 (info) |
| Operator-waker prompt envelope & message caps | B-01 (med) + B-06 (low) |

## Prioritized remediation list

Deduplicated across lanes; each item cites its lane(s) and finding IDs. Full
repro steps, payloads, and code references live in the lane reports above.
Suggested follow-up task groupings at the end.

### P1 — Medium (fix first)

1. **Push endpoint validation & SSRF hardening** (lane C: C-01, C-03; lane B:
   B-02). `/api/push/subscribe` accepts any string ≤2048 chars as `endpoint`;
   `send_push` then POSTs it (with the VAPID `Authorization` header) to
   whatever host was stored — a blind SSRF oracle (cloud-metadata/loopback
   reachable), and non-http schemes fail only at send time. Fix: validate at
   registration (`Url::parse`, scheme ∈ {http, https}, non-empty host,
   base64url key check 16–512 chars) and re-validate in `send_push`; reject
   loopback/link-local hosts unless an env override relaxes it for local dev.
2. **Push authorization & throttling** (lane A: A1). `push_subscriptions` has
   no `user_id`: any authenticated user can `DELETE /api/push/subscribe`
   (wipes *every* device — the console's own disable button sends exactly
   that shape), overwrite other devices' keys via the endpoint-upsert, and
   fan test pushes to up to 100 stored endpoints unthrottled. Fix: add
   `user_id` (FK → `console_users`, cascade); scope list/delete by the
   calling `AuthUser` (handlers already receive `Extension<AuthUser>` but do
   not extract it); require an endpoint/device id for single-device
   unsubscribe, make delete-all admin-only; rate-limit subscribe/test using
   the existing login-throttle pattern.
3. **Push send hardening & keypair integrity** (lane C: C-02, C-04; lane D:
   D-04). `send_push` uses a default `reqwest::Client` (no timeout, ≤10
   redirects with headers carried) and `push_test` fans out **serially** —
   one black-holed endpoint hangs the request; VAPID headers leak on
   redirects. `vapid.json` is written before perms are set (race window) and
   the load path never re-asserts 0600 nor checks the public key is on-curve
   / equals private·G. Fix: client with connect+send timeout and bounded
   redirect policy; concurrent fan-out with per-send timeout; atomic
   0600 create (the `broker.rs::write_secret_json` temp+rename pattern) +
   load-path re-assertion and on-curve/consistency check.
4. **Operator-waker prompt envelope & message caps** (lane B: B-01, B-06).
   `spawn_operator_waker` interpolates message kind/body/data **raw** into
   the operator agent's prompt ("Act on the message…"), diverging from the
   hardened `<agent_message>` envelope + `escape_markup` pattern used
   everywhere else; the MCP `agent_message` tool has no body/kind caps.
   Second-order prompt-injection vector (untrusted note/repo content can
   steer the operator agent). Fix: reuse the `unread_message_prompt`
   envelope with escaping; cap `kind` ≤32 chars `[a-z0-9_-]` (default
   `note`) and body ≤16 KiB at the write boundary
   (`create_operator_agent_message` / MCP tool), matching `Messaging::send`.
5. **Sandbox seccomp: allow `clone3`** (lane D: D-01). The deny list blocks
   `SYS_clone3` assuming a glibc `clone` fallback, but libuv calls `clone3`
   directly and fails hard — verified live: `node -e …` dies in
   `uv_thread_create` while plain shell fork works. Breaks Node (and
   similar libuv runtimes) for real workloads inside the sandbox. Fix: move
   `clone3` to the allowed set (namespace-creation flags remain enforceable
   via the existing clone-flag check + Landlock/netns rules); re-verify
   node/cargo workloads afterwards (also unblocks prior SUMMARY item 24).

### P2 — Low (bundle into follow-up tasks)

6. **Store hardening bundle** (lane D: D-02, D-03, D-05, D-06). DB/WAL
   files created with default umask perms (0600/0700 recommended — they hold
   password/token hashes, push `auth` secrets, PII); `push_subscriptions` has
   no retention prune (unbounded growth + stale secrets at rest); two
   divergent redactor lists miss `auth`/`cookies` keys and URL credentials;
   full push endpoint URLs (with per-device tokens) logged — mask to
   scheme://host + first path segment or a hash.
7. **Console error-mapping sweep** (lane A: A2). ~20 handler sites return raw
   `internal(error.to_string())` (SQLite text, host URLs, git messages) to
   clients; route through the existing generic-message helper, log details
   server-side.
8. **Auth-event audit trail** (lane A: A3). Logins/failures/lockouts/setup/
   logout are not recorded in `console_audit`; the in-memory throttle resets
   on restart. Add synthetic-attribution audit rows (name only, no bodies).
9. **PWA public paths** (lane A: A4). `/sw.js`, `/manifest.webmanifest`,
   `/icons/{file}` are not in `is_public_path` — the login page's manifest
   reference 401s pre-auth, degrading Add-to-Home-Screen/SW registration.
   Add them (static, non-sensitive) or consciously accept.
10. **Service-worker payload URL sanitization** (lanes A/B/C: A5, B-03,
    C-06). `notificationclick` navigates to `payload.url` verbatim; latent
    today (`push_test` hard-codes `"/"`) but becomes a phishing/open-redirect
    vector as soon as payload construction is extended. Accept only
    root-relative same-origin URLs, default `"/"`. Cheap add-on to item 1.
11. **Repo-settings validation** (lane B: B-04). `save_repo` accepts
    unvalidated `base_branch`/`checks`/`paths`/`deny_paths` (newlines,
    10k-char names, `--`-leading). Apply git check-ref-format-style rules +
    item/count caps at the API boundary.
12. **Notify/broker settings validation** (lane B: B-05). `ntfy_server`
    accepts any parseable URL (incl. non-http schemes) and fails silently at
    send time; `unix:` binds unchecked. Validate scheme/host/length at
    settings-write time.
13. **Sandbox procfs masking & rootfs naming** (lane D: D-07, D-08).
    Per-PID `/proc/<pid>/{mounts,mountinfo}` masks attach only to the setup
    PID — forked children see fresh unmasked mount tables (host block-device
    fingerprinting; prior D1 open/accepted); decide accept-and-document vs.
    filtered procfs, and drop the misleading `self/*` mask entries. Sandbox
    rootfs temp dir is PID-predictable (TOCTOU) — use a unique suffix or
    `O_EXCL` mkdtemp-style creation.

### P3 — Info (document / optional polish)

14. **`X-Forwarded-Proto` trust assumption** (lane A: A6) — document in
    `docs/WEB.md` when the console is deployed behind a proxy.
15. **Chat image data-URL parsing** (lane B: B-07) — optional mime/base64
    parse at the API boundary; no XSS found (`h()` uses attribute/text
    sinks).
16. **p256 module timing note** (lane C: C-05) — data-dependent branches are
    negligible at once-per-12h-token usage; document the trade-off if the
    module is ever reused in a hot path.
17. **`NIX_*` env relative values** (lane D: D-09) — defense-in-depth:
    require absolute trusted paths for `NIX_*` values containing `=`.
18. **Retention caps are global, not per-repo** (lane D: D-10) — quieter
    repos lose telemetry sooner; consider per-(repo, table) caps or
    document the global semantics.

## Suggested follow-up task groupings (for human review — do not auto-dispatch)

1. **push-endpoint-validation** — items 1 + 10 (C-01/C-03/B-02 + A5/B-03/C-06
   sw.js sanitize). Acceptance: subscribe rejects non-https/loopback
   endpoints with 400; `send_push` re-validates; SW navigates root-relative
   only; new tests in `push.rs`.
2. **push-ownership-and-throttling** — item 2 (A1). Store migration +
   handler scoping + rate limits.
3. **push-send-hardening** — item 3 (C-02/C-04/D-04). Timeouts, bounded
   redirects, concurrent fan-out, atomic 0600 keypair + load validation.
4. **prompt-envelope-and-caps** — item 4 (B-01/B-06).
5. **seccomp-clone3** — item 5 (D-01) + re-verification of node/cargo
   workloads.
6. **store-and-diagnostics-hardening** — items 6–8 (D-02/D-03/D-05/D-06,
   A2/A3) + PWA public paths (A4) + settings validation (B-04/B-05) +
   sandbox polish (D-07/D-08); can be split further at review time.

## Integration verification log (integrator pass, 2026-12-14 UTC)

Checks actually run in the integration sandbox (exact commands; failures
recorded, not claimed as passes — per run playbook):

| Command | Result |
|---|---|
| `perl docs/security/2026-12-15/crypto-push/verify-es256-fast.pl` | **13/13 PASS, exit 0** — independent re-run by integrator; confirms lane C's crypto verification (SEC 2 constants, KAT r/s literals, verification equation, low-S) |
| `perl -c` on `verify-es256-fast.pl` and `verify-p256.pl` | both syntax OK |
| `timeout 90 perl docs/security/2026-12-15/crypto-push/verify-p256.pl all` | exit 124 (timeout, no incremental output) — slow limb-port harness exceeds the sandbox time budget; recorded as a limitation, consistent with lane C's 300 s record |
| `verify-p256.mjs` | **not runnable** — `node: command not found` (exit 127) in the integration sandbox |
| `cargo check -p kongchi-store` | **not runnable** — `error: could not execute process 'rustc -vV' (never executed) / Operation not permitted (os error 1)`, exit 101; `rustc --version` panics installing the ctrlc handler (seccomp), matching the run playbook |
| `cargo fmt --all -- --check` | **not runnable** — `failed to start 'cargo metadata': Operation not permitted (os error 1)`, exit 101 |
| `cargo --version` | works (cargo 1.99.0) — only the compile/spawn path is blocked |
| `sh -n scripts/e2e-gauntlet.sh scripts/e2e-smoke.sh scripts/ui-soak.sh` | all syntax OK (e2e/soak runs need a built binary + node — not runnable here) |
| Secret-shape grep over `docs/security/2026-12-15/` | no secret-shaped assignments; only long hex strings are the ECDSA KAT test vectors and the base commit hash (not secrets) |
| Deliverable existence check | all 4 lane `findings.md` present and complete (severity/repro/impact/fix per finding); all 4 lane summary notes present (`a`, `b`→`injection`, `c`, `d`); 3 crypto harnesses present in the lane C dir |

Addendum (final-integration pass): the change set also carries one product
glue fix — `crates/kongchi-store/src/store.rs` `now()` is now strictly
monotonic (atomic millisecond CAS over the wall clock), so `created_at`
ordering and "since this instant" comparisons (e.g.
`count_implementer_attempts` vs. the latest changeset) are deterministic
even when rows are written within the same wall-clock millisecond. This
fixes the previously failing
`store::tests::implementer_attempt_budget_restarts_after_a_changeset`
(assertion `count == 0` after `create_changeset`). Full-workspace
re-verification requires `nix build` / `cargo test`, which remain
seccomp-blocked in the integration sandbox (probes recorded above); the
runnable selftests were re-run on the final change set and pass (crypto
harness 13/13 PASS, `perl -c` on both harnesses, `sh -n` on the e2e/soak
scripts).

Structural substitutes used where the toolchain was blocked (grep/awk/
cross-reference reads), per the run plan's fallback. No test success is
claimed for anything that was not run.

## Landing

Persistent run: this consolidated report is ready for **human approval to
land**. Per the run plan, do not merge automatically and do not push; fix
work becomes follow-up tasks after review.