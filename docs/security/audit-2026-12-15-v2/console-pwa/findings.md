# Lane 2 — console-pwa security audit (v2, 2026-12-15)

Task `tsk_acb67e4c3a47411c83927d35953acf33`, run `run_05a98dab67d94aaa80a1e8434101f551`.
Lens: XSS sinks, CSP efficacy, SW cache poisoning, web-storage secrets, postMessage origins.
Base snapshot: run branch off `02cfb91` (source `646fa5b`).

Scope audited (read-only; this lane writes only this file):
- `crates/kongchi/src/commands/daemon/web/{app.js,index.html,sw.js,manifest.webmanifest,git.rs}`
- serving path: `crates/kongchi/src/commands/daemon/web.rs`, guard mounting in `crates/kongchi/src/commands/daemon.rs`
- attachment evidence producer: `crates/kongchi-mcp/src/lib.rs` (image evidence)

Dedup base: v1 notes `audit/run_2b31f0999c554c87aaff55cd27ae5d5a/{a,b}` and
`docs/security/2026-12-15/` (the run plan's `docs/security/remediation-2026-12-15/`
does not exist in the tree; dedup was done against the actual v1 dir).

## Findings

### PWA-1 (med) — SW serves a stale, unversioned app shell indefinitely
- Evidence: `web/sw.js:17` (`var CACHE = 'kongchi-console-v1';` — static name),
  `web/sw.js:94-108` (assets: cache-first, `cache.put` on miss, no expiry, no
  revalidation), vs `web.rs:255-262` (`asset()` sends `Cache-Control: no-store` for
  every static including `/assets/app.js`, `/sw.js`, `/manifest.webmanifest`).
- Impact: the HTTP layer says "don't cache", but the SW caches the same responses
  cache-first under a fixed name. After a daemon upgrade, installed PWA clients keep
  serving the old `app.js`/`app.css` shell (and old `sw.js` behavior) from
  `kongchi-console-v1` until someone manually bumps the version string — including
  console-side security fixes. A one-time poisoned cached asset (MITM on a plain-HTTP
  LAN deployment, or a compromised upstream proxy) also persists across reloads
  because nothing revalidates.
- Fix: tie the cache name to the release (build hash, or bump per deploy), or use
  network-first with cache fallback for assets; add `updateViaCache: "no-cache"` to
  `navigator.serviceWorker.register` (`app.js:2639` currently omits it); consider a
  short expiry on `cache.put` entries.

### PWA-2 (low) — SW caches any same-origin 200 response without integrity checks
- Evidence: `web/sw.js:94-108`: on a miss, any `status === 200 && type === 'basic'`
  same-origin GET is stored via `cache.put` with no content-type/integrity validation.
- Impact: combined with PWA-1, a single poisoned response is trusted forever
  (cache-first). Not exploitable on a trusted loopback/TLS deployment, but the SW is
  the enforcement point and currently has no defense against a bad upstream body.
- Fix: validate `content-type` against expected asset kinds before `cache.put`, or
  serve content-hashed asset URLs / SRI so the cache key carries integrity.

### PWA-3 (low, dedup: v1 B-03 / A5 — fix still incomplete) — push payload `url` navigated unvalidated
- Evidence: `web/sw.js:127` (`payload.url` accepted as any non-empty string),
  `web/sw.js:147-171` (`notificationclick` does `client.navigate(url)` /
  `clients.openWindow(url)` with no scheme/origin check).
- Dedup: flagged in v1 (lane B B-03, lane A A5) as "safe today, validate when payload
  construction is extended"; no validation exists in the current base, so re-reporting
  as incomplete.
- Attack: a push payload (server-side bug, compromised push service, or future
  user-controlled notification target) with `url: "https://evil.example/login"` or a
  custom protocol handler opens/phishes inside the console window scope.
- Fix: in the `push` handler, parse `payload.url` and require root-relative or
  same-origin (`new URL(u, self.location.origin)`, origin === self.location.origin,
  scheme http/https); default to `/` otherwise.

### PWA-4 (low) — API strings interpolated into `style`/`class` attributes without client-side validation
- Evidence: `app.js:658, 5976, 5993, 6019, 7400` — `style: \`background:${...color}\``
  built from API-provided colors and interpolated through `h()`'s `setAttribute`
  (`app.js:79-107`); `app.js:182` (`chip ${String(value).toLowerCase()}`) and ~30 more
  `class:` template sites (`962, 988, 1007, 3047, 3352, …`) embed raw API strings
  (`task.state`, `note.author_kind`, `check.status`, `row.kind`) into `className`.
- Mitigation present: server validates colors (`auth.rs:636-647` `validate_color`
  `#rrggbb`, enforced at create/update `auth.rs:810, 941, 975`), so CSS injection is
  blocked today; `img-src 'self' data: blob:` (CSP) limits CSS-based exfiltration.
- Impact: the console trusts response values with zero client-side sanitization — any
  future endpoint (or response-modifying proxy) that writes a color or enum-like field
  unvalidated enables CSS injection (UI redress / spoofed state) and class injection
  (broken layout, misleading UI). No script execution under `script-src 'self'`.
- Fix: client-side guard before interpolation — `/^#[0-9a-f]{6}$/i` for colors,
  `classList` + allowlisted tokens for states; keep server validation as-is.

### PWA-5 (info) — CSP: `style-src 'unsafe-inline'` and a few missing hardening directives
- Evidence: `web.rs:138-144` — `default-src 'self'; img-src 'self' data: blob:;
  style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self';
  object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`.
- Assessment: strong baseline — no inline scripts anywhere in `index.html` (verified:
  single `<script src>` tag, no inline handlers), `script-src 'self'` therefore fully
  effective; `X-Frame-Options: DENY` + `frame-ancestors 'none'` + `nosniff` +
  `Referrer-Policy: same-origin` + permissions-policy all present and applied to the
  whole control plane incl. `/mcp` (`daemon.rs:436, 447-448`). `'unsafe-inline'` on
  styles is needed for the dynamic `style` attributes in `app.js` but permits
  attacker-authored CSS if PWA-4 regresses. Missing: `upgrade-insecure-requests`,
  `manifest-src`/`worker-src` (currently covered by `default-src 'self'`), `report-to`.
- Fix (optional): nonce/hash-based style policy once PWA-4 sanitization lands; add
  `upgrade-insecure-requests` if the console is ever served over mixed schemes.

### PWA-6 (info) — `h()` helper exposes an unused `innerHTML` sink
- Evidence: `app.js:103` — `else if (key === "html") node.innerHTML = value;`.
  Grep for `html:` in `app.js` returns zero uses (checked:
  `grep -n 'html:' app.js` → no matches).
- Impact: latent XSS footgun — the first contributor who passes unsanitized markup via
  `html:` reintroduces XSS with no guardrail.
- Fix: document the contract in the helper comment, or drop the key and require a
  sanitize step; keep `text`/children as the default.

### PWA-7 (info) — attachment `href`/`src` not re-validated client-side
- Evidence: `app.js:4185-4187` — `attachment.data` from the API goes straight into
  `h("a", { href: attachment.data, target: "_blank", rel: "noreferrer" })` and
  `h("img", { src: attachment.data, … })`.
- Mitigation present: server builds the value as `data:{mime};base64,…` with sniffed
  mime (`kongchi-mcp/src/lib.rs:1817-1819, 1842`), and CSP (`img-src 'self' data:
  blob:`, `script-src 'self'`) already blocks external-image tracking and
  `javascript:` URIs. Related v1 item B-07 (chat image prefix check) — not re-reported.
- Impact: a future evidence writer that stores arbitrary `output_tail` for image-kind
  evidence would bypass both the server contract and (partially) the CSP.
- Fix: client-side assert `/^data:image\//` before rendering attachment links/images.

## Verified clean (checked, no finding)
- **postMessage origins**: N/A — no `postMessage`, `MessageEvent`, or `message`
  listener anywhere in `app.js` (`grep -n "postMessage\|addEventListener('message'\|onmessage\|MessageEvent" app.js` → 0 matches). Nothing to scope.
- **Web-storage secrets**: only `localStorage["kongchi.notifications"]` with values
  `"0"`/`"1"` (`app.js:75, 2588, 2604`). No tokens, no cookies in JS
  (`grep -n "localStorage\|sessionStorage\|indexedDB\|document.cookie" app.js` →
  4 hits, all the flag). Session lives in httpOnly cookies (lane A, v1).
- **XSS sinks**: rendering is DOM-only — `h()` defaults to `textContent`/children
  (`app.js:79-107`); the markdown renderer (`app.js:7206-7270`) and `renderInline`
  (`app.js:7109-7121`) build nodes, wiki-links become buttons with handlers; diff
  rows (`app.js:3043-3051`) and git view use `text`. `grep` for
  `innerHTML|insertAdjacentHTML|outerHTML|document.write|eval(|new Function|srcdoc|javascript:`
  → single hit, the unused `html` key (PWA-6). No inline handlers in `index.html`.
- **CSP enforcement scope**: `guard_console` wraps the entire router incl. `/mcp`
  (`daemon.rs:447-448`); CSP + frame/nosniff/referrer/permissions headers on every
  response; `/api/*` gets `Cache-Control: no-store` (`web.rs:122-127`).
- **SW hygiene**: same-origin gate (`sw.js:77`), `/api/` never cached (`sw.js:80-82`),
  navigations network-first with offline fallback to `/` (`sw.js:86-89`),
  `skipWaiting` + `clientsClaim`, `activate` prunes foreign caches (`sw.js:47-63`).
- **Push enable flow**: `userVisibleOnly: true`, VAPID public key taken from server
  status only (`app.js:2687-2695`); keys not persisted to web storage.
- **Icon route**: fixed allowlist, no path traversal (`web.rs:301-317`).

## Checks performed (commands + results, sandbox-safe)
All analysis was static (seccomp blocks node/cargo per playbook):
- `grep -n "innerHTML\|insertAdjacentHTML\|outerHTML\|document\.write\|eval(\|new Function\|srcdoc\|javascript:" web/app.js` → 1 hit (`app.js:103`).
- `grep -n "postMessage\|addEventListener('message'\|onmessage\|MessageEvent" web/app.js` → 0 hits.
- `grep -n "localStorage\|sessionStorage\|indexedDB\|document.cookie" web/app.js` → 4 hits (flag only).
- `grep -n 'html:' web/app.js` → 0 hits (html key unused).
- `grep -n "class: \`" web/app.js` → 32 sites (PWA-4).
- `grep -n "CACHE = \|respondWith\|url.origin\|cache.put\|client.navigate\|clients.openWindow\|payload.url" web/sw.js` → evidence lines for PWA-1/2/3.
- `grep -n "CACHE_CONTROL\|CONTENT_SECURITY_POLICY\|…" web.rs` → header evidence (web.rs:111-151, 255-262, 314).
- `grep -rn "guard_console" crates/kongchi/src/commands/daemon.rs` → daemon.rs:436, 448 (scope mounting).
- `grep -n "validate_color\|color:" auth.rs` → auth.rs:636-647, 810, 941, 975 (color validation).
- Read: index.html (full), sw.js (full), manifest.webmanifest (full), app.js helpers
  (h/api/button/modal/markdown/git-diff/chat/push sections), web.rs routes+asset+guard.

## For the reviewer
- Severity ranking: PWA-1 med (stale-shell persistence affects every installed PWA
  client after each deploy), PWA-2/3/4 low, PWA-5/6/7 info.
- PWA-3 is the only re-report (v1 B-03/A5) — included because the base still lacks
  the validation; drop if the integrator prefers strict dedup.
- No secrets appear in this report (names/masks only). No code changes made.
