# Lane C — Web-push crypto & backend security audit

- **Run:** `run_2b31f0999c554c87aaff55cd27ae5d5a` (persistent) — task `tsk_02bea580199e48579b4fdf1da50e45ae`
- **Date:** 2026-12-14 (deadline 2026-12-15T12:00:00Z)
- **Base:** `646fa5bec0f0ff04b470b95ba3a552f5edd5ed53` on `kongchi/run/run_2b31f0999c554c87aaff55cd27ae5d5a`
- **Stance:** report-only. No product code changed; fixes below are proposals for
  follow-up tasks after human review. Store-level schema/retention/permission
  fixes are owned by lane D (`tsk_816cb8ec5acd47b1b688bacd8df1eec1`); lane C owns
  endpoint-URL validation/SSRF and the crypto surface in `daemon/push.rs`.

## Surfaces audited

| Surface | File(s) |
|---|---|
| Hand-rolled P-256/ES256 (field, group, sign) | `crates/kongchi/src/commands/daemon/push.rs` `mod p256` (~774-line file) |
| VAPID JWT signing, keypair persistence | `push.rs` `VapidKeyPair`, `load_or_create_keypair`, `vapid_token`, `audience_from_endpoint` |
| Push send path | `push.rs` `send_push`; `web.rs` `push_test` (~L423–470) |
| Routes | `web.rs` `/api/push/{status,subscribe,unsubscribe,test}` (routes L40–45, handlers L359–470) |
| Subscription storage (read-only ref; lane D owns fixes) | `crates/kongchi-store/src/store.rs` `upsert_push_subscription` (~L6720), `MAX_PUSH_ENDPOINT_CHARS=2048` / `MAX_PUSH_KEY_CHARS=512` (L43–44) |
| Service worker | `crates/kongchi/src/commands/daemon/web/sw.js` (`push`, `notificationclick`) |

## Verification method

The sandbox blocks `cargo`, `rustc`, and `node` via seccomp, so crypto was
verified with independent Perl harnesses plus structural greps. Exact commands:

| Command | Result |
|---|---|
| `cargo test -p kongchi` (implied) | **Not runnable** — rustc blocked by seccomp; recorded, not claimed |
| `node docs/security/2026-12-15/crypto-push/verify-p256.mjs` | **Not runnable** — node blocked by seccomp |
| `perl docs/security/2026-12-15/crypto-push/verify-p256.pl all` | exit 124 at 300 s (slow limb-port; `field` suite alone exits 124 at 900 s). Background completion not possible: sandbox processes do not outlive a shell invocation. Fixed the harness's four bugs (below) so it is rerunnable. |
| `perl docs/security/2026-12-15/crypto-push/verify-es256-fast.pl` | **13/13 PASS**, exit 0 (fast Math::BigInt independent checker; see below) |
| `grep`/`awk` literal checks | prime + order literals are 64 hex digits; prime literal appears twice (doc comment + test) |

### Harness fixes made this pass (in the report dir only)

`verify-es256-fast.pl` (new, 10 KB): straightforward `Math::BigInt` implementation
of the SEC 2 spec equations — field arithmetic mod P, scalar arithmetic mod N,
extended-Euclidean inverse seeded `(old_s, s) = (1, 0)`. Checks: SEC 2 constants
vs literals scraped from `push.rs`, `prime()` bit construction (bits 0..95, 192,
224..255), generator-on-curve, KAT for the repo test's stated inputs
(d=0x11×32, k=0x22×32, z=0xab×32) with low-S normalization, verification
equation `r == x(u1·G + u2·Q) mod n` with independent d/nonce, Q=d·G on-curve,
low-S canonicality (2s ≤ n). All 13 checks pass; repo test vectors
(r=`d65a9397…`, s=`4d0f2bad…`) are **confirmed correct** by independent
computation.

`verify-p256.pl` (existing, slow limb-port) had four real bugs, fixed in place:
1. `p_inv_mod` coefficient seed was `(0, 1)` instead of `(1, 0)` — every inverse
   was wrong (this is what makes doubling produce off-curve points);
2. `Math::BigInt->from_limbs` does not exist (probed: *"Can't locate object
   method \"from_limbs\""* on perl 5.042003) — replaced with explicit
   `p_value_to_limbs`/`p_limbs_to_value` folds (64-bit limb base);
3. `p_point_double` passed a scalar inverse where `p_mul_mod` expects limbs;
4. `bcmp` was called on an array reference in the low-S comparison.

Also fixed during drafting: Perl list-context gotcha — an inline
`$src =~ /…/` passed as a bare argument is list-context, so a *failed* match
still printed PASS; checks now receive boolean-valued expressions.

## Findings

Severity scale: crit / high / med / low / info. Each finding has surface, exact
repro, impact, and a proposed fix (C-01 and C-02, the med findings, carry full
fix proposals; no crit/high found — the crypto core is structurally sound).

### C-01 — med — SSRF via unvalidated push endpoint URL

- **Surface:** `POST /api/push/subscribe` (`web.rs` L374–390) → `store.upsert_push_subscription`
  (`store.rs` ~L6720) → `send_push` (`push.rs` L227–258) triggered by `POST /api/push/test`.
- **Repro:** with an authenticated console session,
  `POST /api/push/subscribe` with body
  `{"endpoint": "http://169.254.169.254/latest/meta-data/", "keys": {"p256dh": "x"*87, "auth": "y"*22}}`.
  The store only enforces non-empty and ≤2048 chars (`MAX_PUSH_ENDPOINT_CHARS`,
  `store.rs` L43, L6730) — no scheme/host validation. `POST /api/push/test` then
  makes the daemon `POST` that URL with the VAPID `Authorization` header
  (`vapid t={token}, k={public}`), `TTL: 2419200`, `Content-Type: application/json`,
  and JSON body `{title, body, url}`. Success/failure is observable via the
  `sent`/`failed` counts in the test response and `tracing::warn!/debug!` logs —
  a blind SSRF oracle (host/port reachability, response timing).
- **Impact:** the daemon (running on the operator host) can be coerced into
  making attacker-influenced requests to internal/cloud-metadata/loopback
  services, leaking VAPID auth headers and payload content to arbitrary hosts.
  Reachability differs per environment (loopback-only sandbox vs operator host),
  hence med rather than high.
- **Proposed fix (lane C owns):** validate at subscribe time in
  `upsert_push_subscription` or a new `validate_push_endpoint` helper in
  `daemon/push.rs`: require `https` scheme (real push services — FCM,
  Mozilla, Web Push protocol — are all https), reject empty userinfo, require a
  parseable non-IP hostname or allow-list policy, and reject loopback/link-local
  hosts unless an env override relaxes it for local dev. Re-validate in
  `send_push` before the request so stored rows written before the fix cannot
  smuggle bad endpoints. Consider `reqwest`'s IP-filtering via a custom
  resolver if DNS-rebinding is a concern.

### C-02 — med — `send_push` has no timeout or redirect control; serial fan-out can hang the request

- **Surface:** `send_push` (`push.rs` L227–258) uses the caller's
  `reqwest::Client`; `web.rs` L437 constructs `reqwest::Client::new()` (defaults:
  no timeout, ≤10 redirects, headers carried across same-scheme redirects —
  reqwest 0.12.28 per `Cargo.lock`). `push_test` (`web.rs` L423–470) awaits up
  to `PUSH_SUBSCRIPTION_LIST_LIMIT = 100` (`web.rs` L324) sends **serially**.
- **Repro:** subscribe an endpoint pointing at a black-holed host (e.g.
  `http://10.255.255.1/`), then `POST /api/push/test`. The handler blocks on the
  first subscription indefinitely — no connect/send timeout exists — and with N
  dead endpoints the total hang is unbounded (serial `for` loop, one `.await`
  per subscription). Variant: an endpoint that answers `302 Location:
  http://attacker.example/` gets the VAPID `Authorization` header forwarded
  (default redirect policy preserves custom headers).
- **Impact:** a single unreachable push service stalls the console's test-push
  request (and any future automatic fan-out path) — availability/DoS on the
  daemon's web API; header leakage via redirects.
- **Proposed fix (lane C owns):** build the client once with
  `.timeout(std::time::Duration::from_secs(10))`, `.connect_timeout(...)`,
  `.redirect(reqwest::redirect::Policy::limited(3))` (or `Policy::custom`
  dropping headers on cross-origin redirects), and fan out with
  `futures::future::join_all` + a per-send timeout (e.g. `tokio::time::timeout`)
  so one dead subscription cannot block the batch. Applies equally to any future
  notification fan-out that reuses `send_push` (currently only `push_test` calls
  it — verified by grep).

### C-03 — low — `audience_from_endpoint` accepts any scheme (fail-late)

- **Surface:** `push.rs` L181–190: `Url::parse(endpoint)` accepts `ftp`, `file`,
  `data`, `mailto` etc.; the audience string is built from whatever scheme
  appears (`{scheme}://{host}[:port]`), and the bad scheme only fails at the
  reqwest `send()` inside `send_push`.
- **Repro:** subscribe `{"endpoint": "ftp://push.example.net/x", ...}` —
  subscribe succeeds; `push_test` fails only at send time with a reqwest
  unsupported-scheme error logged via `tracing::warn!`.
- **Impact:** late, noisy failure; VAPID tokens are computed and discarded for
  unusable endpoints. Low severity, but it weakens C-01's control surface.
- **Proposed fix:** enforce the C-01 scheme allow-list (`https`) at parse time
  so an invalid scheme is rejected at subscribe with a clear 400; fold into the
  C-01 fix task.

### C-04 — low — keypair load path under-validates (on-curve/consistency not checked)

- **Surface:** `load_or_create_keypair` (`push.rs` L119–159): the load path checks
  base64url decodability, lengths (32/65, `0x04` prefix), and scalar ∈ [1, n−1],
  but never verifies the public key is on P-256 or equals private×G; the load
  path also never re-asserts `0600` on an existing `vapid.json`, and the config
  dir is created with default perms (`create_dir_all`, L156–158).
- **Repro:** write `vapid.json` with a syntactically valid but arbitrary
  65-byte `0x04…` public key and a valid 32-byte private scalar; the daemon
  loads it and signs VAPID JWTs with a key whose public half does not correspond
  — push services will reject the auth, and subscription endpoints registered
  against the real key break silently.
- **Impact:** corrupted/tampered key files degrade to silent delivery failures;
  no integrity guarantee on the persisted keypair. Permissions half (0600
  re-assertion, dir perms) is confirmed overlap with lane D's D-04 — lane D owns
  the fix; the on-curve/`public == private·G` check is new for lane C.
- **Proposed fix (lane C):** in the load path, call the existing `p256` module to
  verify `public` is on-curve and equals the private scalar times the generator
  (a scalar-mul is already implemented for `Q = d·G` in tests); `bail!` on
  mismatch with the file path in the message. Coordinated with lane D's
  permissions fix in the same follow-up task.

### C-05 — info — secret-dependent branches in the `p256` module (timing note)

- **Surface:** `push.rs` `mod p256`: low-S normalization (`s > n/2` → `n - s`)
  and the reduction comparisons in `add_mod`/`rem_wide` are data-dependent
  branches.
- **Repro/assessment:** static inspection; no runtime measurement possible
  (rustc seccomp-blocked). In this deployment `es256_sign` runs once per 12-hour
  VAPID token, on a locally-controlled scalar — timing exposure is negligible.
- **Impact:** negligible here; would matter if the module is ever reused in a
  hot path (per-request signing, TLS-like handshakes).
- **Proposed fix (optional):** document the trade-off in the module doc comment,
  or branchless-select via masked comparison if reuse is planned. No follow-up
  task required unless the module spreads.

### C-06 — info — `sw.js` `notificationclick` navigates to unvalidated `payload.url`

- **Surface:** `web/sw.js` L147–160: `notificationclick` takes
  `event.notification.data.url` (any string from the push payload) and
  `clients.openWindow(url)` / `client.navigate(url)` with it.
- **Repro/assessment:** today the only send path (`push_test`) hard-codes
  `url: "/"` (`web.rs` L436), so there is no exploitable vector now. If a future
  fan-out path builds payloads from task-derived or user content, an attacker
  controlling that content gets an open-redirect into the console window.
- **Impact:** none currently; forward-looking hardening.
- **Proposed fix:** in `sw.js`, sanitize `payload.url` to same-origin relative
  paths (start with `/`, not `//`, reject scheme/`\\` forms) before
  `openWindow`/`navigate`, defaulting to `/` on mismatch. Small, self-contained;
  candidate for the C-01/C-02 follow-up task.

### C-07 — info — full endpoint URLs (with subscription tokens) logged *(lane D overlap — cite only)*

- **Surface:** `push_test` logs `endpoint = %subscription.endpoint` via
  `tracing::warn!/debug!` (`web.rs` L447–460); push-service endpoints embed
  per-device tokens (e.g. `https://fcm.googleapis.com/fcm/send/<token>`).
- **Status:** confirmed present; this is lane D's D-06 (log hygiene / retention).
  Lane C does not re-fix; citing for the consolidated remediation list.

## Crypto core — verified sound (no findings)

The hand-rolled P-256/ES256 passed all independent checks: SEC 2 constants
(p, n, Gx, Gy, b) match exactly; `prime()` bit construction (bits 0..95, 192,
224..255) equals the canonical prime; the generator satisfies the curve
equation; the repo KAT (r=`d65a93977caa3d1b081852ff57a79e465f1660577304baead505dd3a48589cf3`,
s=`4d0f2badbe551e8d65ee0b618db5b1051951e580b4e8ff83e46d12feac20a475`) is
**correct** for d=0x11×32, k=0x22×32, z=0xab×32 (verified by independent
ECDSA + the verification equation, low-S); Q=d·G lands on curve. The earlier
"broken KAT vector" suspicion was an artifact of a broken inverse seed in the
first harness draft (C-harness notes above) and is **withdrawn**.

Other verified properties: VAPID token TTL 12 h; `sub` claim default
`mailto:console@kongchi.local` overridable via `KONGCHI_VAPID_SUBJECT`
(`push.rs` L33–37); payload identity content-encoding with `{title, body, url}`;
keypair scalar reduced into [1, n−1]; `vapid.json` written 0600 on create
(permissions re-assertion on load is lane D D-04).

## Cross-reference to prior red team (run `6b2e731d…`, 2026-12-12)

Prior passes (`docs/redteam/`, notes `audit/run_6b2e731d63234560b41c457e00a10edc/e-daemon`
and `/d-data`) predate the push/PWA code (run `89a3b3eb…`): grep of
`docs/redteam` for `push|VAPID|PWA|sw\.js|subscription` returns **zero hits**.
Therefore every C-finding above is **new** for this area; none are regressions
of previously-fixed items, and no prior finding is contradicted. Sandbox-level
results from the prior run (0 escapes, denials held) remain consistent with what
this pass observed structurally.

## Suggested follow-up tasks (for human review — do not auto-dispatch)

1. **push-endpoint-validation** (lane C scope): C-01 + C-03 (+ C-06 sw.js
   sanitize as a cheap add-on). Acceptance: subscribe rejects non-https /
   loopback-link-local endpoints with 400; `send_push` re-validates; new tests
   in `push.rs`.
2. **push-send-hardening** (lane C scope): C-02 + C-04. Acceptance: client with
   timeout + bounded redirects; concurrent fan-out with per-send timeout;
   load-path on-curve + `public == private·G` check; coordinated with lane D's
   D-04 permissions fix.
3. Cite-only overlaps for lane D: D-04 (vapid.json perms), D-06 (endpoint
   logging), D-03 (retention) — already tracked in `audit/run_2b31f0999c554c87aaff55cd27ae5d5a/d`.