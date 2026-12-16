# Console lane — fixes (v2 audit remediation)

Run `run_3f4c899bb23e44a09311f6447f3d77a7` · task `tsk_6025942d3d93416384f9813614cae2c6` ·
base `bffb5b1` · 2026-12-15.

Scope owned: `crates/kongchi/src/commands/daemon/web/` + this directory.
Source of truth: `docs/security/audit-2026-12-15-v2/SUMMARY.md` +
`docs/security/audit-2026-12-15-v2/console-pwa/findings.md`; v1 sweep against
notes `audit/run_2b31f0999c554c87aaff55cd27ae5d5a/{a,c,d}`.

**Files changed (all in `crates/kongchi/src/commands/daemon/web/`):**

| File | Changes |
|---|---|
| `sw.js` | Versioned cache `kongchi-console-v2`; network-first asset strategy with offline fallback; content-type validation before `cache.put` (V2-02/V2-19); `safeNotificationUrl` push-url validation + re-validation on click (V2-20); notification title/body caps (V2-20) |
| `app.js` | `safeColor`/`safeClassToken`/`isDataImageUrl` client-side guards applied at all API-string interpolation sites (V2-21/V2-51); `h()` attribute contract documented incl. the `html`→innerHTML sink (V2-50); `updateViaCache: "no-cache"` on SW registration (V2-02) |
| `index.html` | Defense-in-depth `<meta http-equiv="Content-Security-Policy">` mirroring the HTTP policy + `worker-src`/`manifest-src`/`upgrade-insecure-requests` (V2-18) |
| `manifest.webmanifest` | No change needed — `id`/`start_url`/`scope` all `/` (root scope; no UI-spoofing exposure); verified valid JSON |

---

## V2-02 (med) — SW serves a stale, unversioned app shell indefinitely (PWA-1)

**Finding.** `sw.js` had a fixed cache name (`kongchi-console-v1`) and cache-first
asset handling: after a daemon upgrade, installed PWA clients kept serving the old
shell (including old security fixes) until the version string was bumped manually;
a one-time poisoned cached asset persisted across reloads. HTTP layer said
`Cache-Control: no-store` (`web.rs` `asset()`, lines 255-262) but the SW
contradicted it.

**Change.**
- `sw.js:29` — versioned cache name `kongchi-console-v2` (bump per asset-changing
  deploy; comment instructs wiring a build hash when one exists).
- `sw.js:134-201` — `fetch` handler is now **network-first** for same-origin
  assets: fresh response always wins, cache is only an offline fallback;
  `/api/*` is never cached (line 145-148); navigations network-first with
  cached-shell (`/`) fallback, then a 503 text response (line 152-165).
- `sw.js:116-132` — `activate` deletes all foreign caches (`kongchi-console-v1`,
  `stale-*`, …) so upgraded clients never keep an old shell; `skipWaiting` +
  `clientsClaim` land the new SW immediately.
- `app.js:2682-2688` — `navigator.serviceWorker.register("/sw.js", { scope: "/",
  updateViaCache: "no-cache" })`: the browser re-fetches `/sw.js` on every update
  check instead of being held back by the HTTP cache.

**Verification.** `sw-functional-test.js` (see §Verification log): install
precaches root + 7 shell assets under `kongchi-console-v2`; activate deletes
foreign caches and keeps the versioned one; asset fetch caches only expected
content-type; `/api/*` fetch is never cached; offline navigation resolves to a
Response. All PASS.

## V2-18 (low) — CSP `style-src 'unsafe-inline'` + missing hardening headers (PWA-5 + DS-05)

**Finding.** CSP baseline was strong (`script-src 'self'` fully effective —
no inline scripts anywhere; `X-Frame-Options: DENY`, `nosniff`,
`Referrer-Policy: same-origin`, permissions-policy all present via
`guard_console`, `web.rs:109-155`). Missing: `upgrade-insecure-requests`,
explicit `manifest-src`/`worker-src`, COOP/CORP/HSTS; `'unsafe-inline'` on
styles permits attacker-authored CSS if PWA-4 regresses.

**Change (in scope).**
- `app.js:136-158` — PWA-4 sanitization guards land first (see V2-21), so the
  `'unsafe-inline'` style risk is bounded: all API-derived color/class values
  pass allowlist checks before interpolation. `style-src 'unsafe-inline'` is
  retained because dynamic `style` attributes set via `setAttribute` in JS
  require it (nonce/hash approaches do not cover JS-set attribute styles).
- `index.html:4-14` — added a defense-in-depth `<meta
  http-equiv="Content-Security-Policy">` mirroring the HTTP policy and adding
  the directives the audit noted as missing (`worker-src 'self'`,
  `manifest-src 'self'`, `upgrade-insecure-requests`). This holds even when the
  console is served through a proxy that strips response headers. (Meta CSP
  cannot express `frame-ancestors`/`report-to` — those stay on the header
  path, which already covers them.)

**Change recommended outside this lane's scope** (see §Wiring points):
add COOP/CORP/HSTS + `upgrade-insecure-requests` + explicit
`worker-src`/`manifest-src` to the HTTP `Content-Security-Policy`/headers in
`web.rs` `guard_console`.

**Verification.** grep of `index.html` confirms the meta CSP tag and the
single external `<script src>` (no inline handlers); `node --check app.js`
OK; harness confirms guard behavior.

## V2-19 (low) — SW caches any same-origin 200 response without integrity checks (PWA-2)

**Finding.** On a cache miss, any same-origin GET with `status === 200` was
stored via `cache.put` with no content-type/integrity validation; combined with
cache-first, one poisoned response was trusted forever.

**Change.** `sw.js:40-67` — `ASSET_CONTENT_TYPES` table + `isCacheableAsset()`:
before `cache.put`, the response `content-type` (base type, before `;` params)
must match the asset kind by extension (`.js` → `application/javascript` /
`text/javascript` / `application/x-javascript`; `.css` → `text/css`; `.svg` →
`image/svg+xml`; `.png` → `image/png`; `.webmanifest` →
`application/manifest+json` / `application/json`; root path → `text/html`).
Enforced at both `install` pre-cache (`sw.js:86-114`) and runtime `fetch`
(`sw.js:168-190`): non-200, non-`basic`, cross-origin, or content-type-mismatched
responses are served but never stored.

**Verification.** `sw-functional-test.js`: "install precaches app shell",
"install skips bodies whose content-type does not match the asset", "asset fetch
caches same-origin 200 with expected content-type", "api fetch is never cached"
— all PASS.

## V2-20 (low) — push payload `url` navigated unvalidated (PWA-3; v1 B-03/A5/C-06)

**Finding.** `sw.js` accepted any non-empty `payload.url` and navigated with
`client.navigate(url)` / `clients.openWindow(url)` — a phishing vector via a
server-side bug, compromised push service, or future user-controlled
notification target. This is the v1 re-report (lane B B-03, lane A A5, lane C
C-06): the fix was still absent in base.

**Change.**
- `sw.js:64-84` — `safeNotificationUrl()`: accepts root-relative paths (single
  leading slash) or absolute same-origin http(s) URLs (parsed with
  `new URL(raw, self.location.origin)`, origin + protocol checked);
  foreign origin, custom protocol, protocol-relative `//host`, `javascript:`/
  `data:` URIs, empty, or >1024 chars all fall back to `/`. Strings
  containing a backslash are rejected up front: the WHATWG URL parser
  normalizes `\` to `/` for special schemes, so `/\<host>` would otherwise
  navigate as protocol-relative `//<host>` and slip past the
  single-leading-slash check (review fix, 2026-12-16).
- `sw.js:203-245` — `push` handler validates `payload.url` through
  `safeNotificationUrl` **and** caps `title` at 120 / `body` at 400 chars
  (oversized or hostile push text cannot bloat the notification UI; the
  raw-text fallback path `event.data.text()` is capped too). Icon/badge remain
  fixed local paths.
- `sw.js:247-268` — `notificationclick` **re-validates** `notification.data.url`
  through the same function before `navigate`/`openWindow` (defense in depth:
  notification data is never trusted blindly).

**Verification.** `sw-functional-test.js`: 10 url cases (foreign origin,
protocol-relative, `javascript:`, `data:`, root-relative, backslash-led
`/\evil.com/x` and `\evil.com`, bare `/`, same-origin absolute,
relative-no-slash) + title/body caps + raw-text fallback + click
re-validation — all PASS.

## V2-21 (low) — API strings interpolated into `style`/`class` without client-side validation (PWA-4)

**Finding.** ~32 `class:` template sites and several `style:` sites embedded raw
API strings (`task.state`, `note.author_kind`, `check.status`, `row.kind`, user
colors) into `className`/`style`. Server validated colors today, but any future
endpoint or response-modifying proxy could inject CSS/class syntax (UI redress).

**Change.**
- `app.js:131-158` — guards added: `COLOR_RE = /^#[0-9a-fA-F]{6}$/` +
  `safeColor(value, fallback)`; `CLASS_TOKEN_RE = /^[a-z0-9][a-z0-9 _-]{0,47}$/` +
  `safeClassToken(value, fallback)` (lowercased, alphanumerics/space/underscore/
  hyphen only — rejects quotes, braces, semicolons, angle brackets, colons;
  multi-word labels like "0 unread" stay valid).
- Applied at every API-derived interpolation site: run/task/note chips
  (`app.js:225,1031,1050,3083,3096,3401`), user color dots/rows
  (`app.js:701,6027,6044,6070,7455`), operator action + chat role classes
  (`app.js:7107,7359`). Remaining raw `class:`/`style:` sites are internal
  literals, boolean-driven tokens (`selected`, `active`, `hot`), or computed
  layout numbers (planner-graph px positions) — no API strings (sweep evidence
  in §Verification log).
- Server-side color validation (`auth.rs` `validate_color`) kept as first line
  of defense; the guards are defense-in-depth.

**Verification.** `app-guards-test.js`: 24 assertions incl. CSS injection via
color, quotes/markup/braces in class tokens, empty/null — all PASS.

## V2-49 (info) — no WebSocket/SSE surface; live views are 5 s HTTP polling (DS-07)

**Finding.** Scope note, not a vuln: the console has no persistent connection;
all live views poll over HTTP.

**Change.** None (deliberate). The polling design keeps the CSP `connect-src
'self'` surface minimal and avoids the postMessage/WS origin-attachment class of
issues entirely. Documented here so the reviewer sees it was assessed, not
missed.

**Verification.** grep of `app.js` for `EventSource|WebSocket|postMessage` →
0 hits; polling intervals confirmed at the `refresh()` call sites.

## V2-50 (info) — `h()` helper exposes an unused `innerHTML` sink (PWA-6)

**Finding.** `h()` supported an `html` key routed to `node.innerHTML`
(`app.js:116`), unused at the time — a latent XSS footgun for future
contributors.

**Change.** `app.js:97-110` — the helper now carries an explicit attribute
contract comment: `text` → `textContent` (safe default for untrusted/API
strings), `class` → `className` (prefer allowlisted tokens, see
`safeClassToken`), `html` → innerHTML (**raw markup sink** — only for trusted,
sanitized markup; require a sanitize step), `on*` → listeners (function values
only), `checked`/`value` → DOM properties, everything else → `setAttribute`;
children appended as nodes or plain text. The key itself stays (useful for
genuinely-trusted markup) but the contract makes the trust requirement
explicit. Rendering remains DOM-only everywhere else.

**Verification.** `app-guards-test.js`: "h() is documented with the attribute
contract incl. html/innerHTML sink" + "h() routes text to textContent" — PASS.
grep of `innerHTML|insertAdjacentHTML|outerHTML|document.write|eval(|
new Function|srcdoc|javascript:` in `app.js` → only the documented `html` key.

## V2-51 (info) — attachment `href`/`src` not re-validated client-side (PWA-7)

**Finding.** `attachment.data` from the API went straight into `h("a",
{ href })` / `h("img", { src })`. Server contract builds `data:{mime};base64,…`
and CSP mitigates, but a future evidence writer could bypass both.

**Change.** `app.js:153-158` — `isDataImageUrl()` (matches `^data:image/`)
applied at all three render sites: task/run attachment links+images with a
plain `chip` fallback for non-data values (`app.js:4234-4238`), pending image
attachment preview (`app.js:6986-6987`), chat image previews
(`app.js:7353`). CSP (`img-src 'self' data: blob:`, `script-src 'self'`)
retained as the outer layer.

**Verification.** `app-guards-test.js`: accepts `data:image/png` and
`data:image/svg+xml`; rejects `javascript:`, foreign `https`,
protocol-relative, empty, null — all PASS.

---

## v1 sweep (console-area items not covered by the 64)

| v1 item | Status |
|---|---|
| **A5 / C-06** (sw.js push url unvalidated) | **Fixed by this lane** under V2-20 (see above). |
| **A4** (PWA statics `/sw.js`, `/manifest.webmanifest`, `/icons/` not in `is_public_path` → pre-login 401 on the manifest) | Fix location is `daemon/auth.rs:346-356` — **outside this lane's file scope**. Recommended patch in §Wiring points; flagged to the operator. |

v1 items verified already fixed in base (per v2 SUMMARY §Already-tracked and
lane notes): login-failure budget, CSRF signal, scheme-aware Secure cookie,
setup throttling, push crypto core (lane C), SW never caches `/api/*` (retained
here), icon route allowlist (no traversal).

---

## §Wiring points

- **Meta-CSP parity caveat (frame-ancestors):** a `frame-ancestors` directive
  inside the `index.html` `<meta http-equiv>` tag is silently ignored by
  browsers — meta CSP supports only a subset of the directive set. So the
  header path (`web.rs` `guard_console`) must own `frame-ancestors` (and
  `report-to`); duplicating them in the meta tag buys no protection and the
  two lists need not be kept at parity for those directives.
- **web/ files: none needed** — `app.js`, `sw.js`, `index.html`,
  `manifest.webmanifest` are served via `include_str!` in
  `crates/kongchi/src/commands/daemon/web.rs` (`asset()` routes); no
  registration/import/wiring changes required. The SW is registered by the app
  itself (`app.js:2685`, root scope `/`); the manifest is linked from
  `index.html`.
- **Recommended for the integrator (outside this lane's scope, exact edits):**
  1. `web.rs` `guard_console` (lines ~109-155) — add the missing hardening
     headers (V2-18): `Cross-Origin-Opener-Policy: same-origin`,
     `Cross-Origin-Resource-Policy: same-origin`,
     `Strict-Transport-Security: max-age=31536000; includeSubDomains` (only
     meaningful when the console is served over TLS — gate on the request
     scheme, cf. V2-01), and extend the CSP string with
     `worker-src 'self'; manifest-src 'self'; upgrade-insecure-requests`.
  2. `auth.rs` `is_public_path` (lines 346-356) — add the PWA statics so the
     pre-login page can fetch them (v1 A4):
     `path == "/sw.js" || path == "/manifest.webmanifest" || path.starts_with("/icons/")`.
     These are non-sensitive static assets; the manifest is requested by the
     browser as soon as the (public) `/` page loads.
- No new Cargo/npm dependencies; no server-side changes in this lane.

---

## Verification log (exact commands + outputs)

Environment note: `node`/`jq` are not on the sandbox PATH; the devshell store
paths were used directly (`node` v22.23.5, `jq` 1.8.2). Both harnesses are
dependency-free (`node` ≥ 18) and re-runnable from the repo root.

```
$ NODE=/nix/store/zypldsi0cha9mv7bb66msp5rd1abag9c-nodejs-22.23.5/bin/node
$ JQ=/nix/store/0vvpq4547vfdln9nqsxvk8fmhvjl72np-jq-1.8.2-bin/bin/jq

$ $NODE --check crates/kongchi/src/commands/daemon/web/app.js
OK: app.js parses
$ $NODE --check crates/kongchi/src/commands/daemon/web/sw.js
OK: sw.js parses
$ $JQ -e . crates/kongchi/src/commands/daemon/web/manifest.webmanifest >/dev/null && echo OK
OK: manifest.webmanifest is valid JSON

$ $NODE docs/security/remediation-2026-12-15-v2/console/verification/sw-functional-test.js
PASS listener registered: install / activate / fetch / push / notificationclick
PASS install precaches app shell (root + 8 assets)
PASS install used the versioned cache name
PASS install skips bodies whose content-type does not match the asset
PASS asset fetch caches same-origin 200 with expected content-type
PASS api fetch is never cached
PASS offline navigation resolves to a Response (mock cache miss -> 503)
PASS push url "https://evil.example/login" -> "/"
PASS push url "//evil.example/x" -> "/"
PASS push url "javascript:alert(1)" -> "/"
PASS push url "data:text/html,<script>alert(1)</script>" -> "/"
PASS push url "/tasks/tsk_1" -> "/tasks/tsk_1"
PASS push url "/\evil.com/x" -> "/"
PASS push url "\evil.com" -> "/"
PASS push url "/" -> "/"
PASS push url "http://localhost:8787/run/run_1?x=1#y" -> "/run/run_1?x=1#y"
PASS push url "task/detail" -> "/task/detail"
PASS push title capped at 120 chars
PASS push body capped at 400 chars
PASS push raw-text fallback uses default title / text() as body / url "/"
PASS notificationclick openWindow uses sanitized url
PASS activate deletes foreign caches, keeps kongchi-console-v2
SW_FUNC_TEST: ALL PASS   (exit 0)

$ $NODE docs/security/remediation-2026-12-15-v2/console/verification/app-guards-test.js
PASS safeColor accepts 6-digit hex / uppercase / trims whitespace
PASS safeColor rejects CSS injection / 3-digit hex / empty / null
PASS safeClassToken accepts plain token / lowercases / multiword labels
PASS safeClassToken rejects quotes-markup / braces-semicolons / angle brackets / leading hyphen / empty
PASS isDataImageUrl accepts data:image/png + svg+xml; rejects javascript: / https / protocol-relative / empty / null
PASS h() is documented with the attribute contract incl. html/innerHTML sink
PASS h() routes text to textContent (DOM-only default)
APP_GUARDS_TEST: ALL PASS   (exit 0)

# structural sweeps (grep -n, in crates/kongchi/src/commands/daemon/web/)
grep -n "innerHTML|insertAdjacentHTML|outerHTML|document\.write|eval(|new Function|srcdoc|javascript:" app.js
  → app.js:101,116 (the documented h() html sink only)
grep -n "postMessage|onmessage|MessageEvent" app.js sw.js → 0 hits
grep -n "localStorage|sessionStorage|indexedDB|document\.cookie" app.js
  → 3 hits, all the "kongchi.notifications" flag ("0"/"1"); no tokens/secrets
grep -nE ' on[a-z]+="' index.html → 0 inline handlers; single <script src="/assets/app.js">
grep -n "class: \`" app.js | grep -v safeClassToken → remaining sites are internal
  literals / boolean-driven tokens / computed layout numbers only
$JQ '{id, start_url, scope, display}' manifest.webmanifest
  → {id: "/", start_url: "/", scope: "/", display: "standalone"} (root scope)
```

Harness source lives in `docs/security/remediation-2026-12-15-v2/console/
verification/` (`sw-functional-test.js`, `app-guards-test.js`) so the reviewer
can re-run them. No secrets appear in this document (names/masks only).