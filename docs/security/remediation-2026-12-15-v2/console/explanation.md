# Console lane — plain-English explanations (v2 audit)

Run `run_3f4c899bb23e44a09311f6447f3d77a7` · task `tsk_6025942d3d93416384f9813614cae2c6`.
One section per audit finding in the console/PWA area. Written for a human
reviewer (John): what the problem is, why it matters, and what was changed.
Technical detail lives in the sibling `fixes.md`.

---

## V2-02 — The app could get stuck serving an old version forever (medium)

**What it is.** The console installs as an "app" on your phone/desktop via a
service worker (a small script that caches the app's files so it opens even
when offline). Previously the cache had a fixed name and the app always trusted
whatever was cached. If the server was upgraded, an installed console could
keep showing the *old* version — including old security fixes — indefinitely,
until someone manually cleared the cache.

**Why it matters.** Security fixes you deploy wouldn't reliably reach people
who installed the console as an app. A single bad cached file would also stick
around forever across reloads.

**How it was fixed.** The cache now has a version name (`kongchi-console-v2`)
that gets bumped with each deploy that changes the app's files; the old
versions are automatically deleted when the new worker activates. The app now
checks the network first and only uses the cache when offline — so upgrades
land immediately. The registration also tells the browser to always re-check
for a new service worker instead of reusing a cached copy of it.

## V2-18 — Missing browser security headers (low)

**What it is.** The console already sent a strong Content Security Policy (the
rule that says "only load scripts/styles from our own origin") plus
clickjacking and MIME-sniffing protections. But a few hardening headers were
missing (COOP/CORP — which isolate the window from other origins; HSTS — which
forces HTTPS once you use it; `upgrade-insecure-requests`), and the style rule
allowed inline styles.

**Why it matters.** These headers are the browser's seatbelts against a class
of attacks (framing, cross-origin leaks, mixed-content downgrade). Inline
styles are convenient but let an attacker re-dress the UI if they can control
text that lands in a style attribute.

**How it was fixed.** Inline styles are still allowed (the app sets dynamic
colors in JavaScript, which needs this), but every API-provided color and
class name now passes an allowlist check first (see V2-21), so the risk is
bounded. A matching Content Security Policy was also added directly in the
HTML page (`index.html`) — so even if a proxy strips the server's response
headers, the policy still applies, now including the previously missing
worker/manifest and upgrade-to-HTTPS directives. Adding the remaining
server-side headers (COOP/CORP/HSTS) is documented in `fixes.md` §Wiring for
the integrator, since it touches `web.rs`, which this lane doesn't own.

## V2-19 — The cache trusted any response, no questions asked (low)

**What it is.** When the service worker stored a file in its cache, it accepted
any successful response — it never checked whether the content actually looked
like the kind of file it was supposed to be (JavaScript, CSS, image, …).

**Why it matters.** If something in the network path served a wrong or
poisoned response once, it would be cached and trusted forever, and the wrong
content would keep loading on every visit.

**How it was fixed.** Before anything is cached, the worker now checks the
response's declared content type against what the file path implies
(`.js` must be JavaScript, `.css` must be CSS, etc.). Mismatched, failed, or
cross-origin responses are served but never stored.

## V2-20 — Notification links could send you anywhere (low)

**What it is.** The console shows push notifications (like "task landed").
Clicking one opened a URL that came from the notification payload — with no
check on where that URL pointed. (This was also flagged in the earlier v1
audit and had never actually been fixed.)

**Why it matters.** A notification is a trusted-looking doorway into your
session. If the payload ever pointed at an attacker's site (server bug,
compromised push service), you'd be one click away from a convincing phishing
page inside the console's window.

**How it was fixed.** The worker now validates every notification URL: it must
be a path on the console's own origin (or a root-relative path like
`/tasks/…`); anything else — a foreign domain, a custom protocol,
`javascript:`/`data:` URIs — silently falls back to the console home page.
The check is applied twice (when the notification is shown *and* when it's
clicked), and the notification title/body text is length-capped so an
oversized payload can't bloat the UI.

## V2-21 — Raw API text was pasted into HTML class/style names (low)

**What it is.** Many UI pieces (status chips, colored dots, diff rows) built
their CSS class names and inline styles by pasting strings straight from the
API into the HTML. Today the server validates those values, but the console
itself did no checking.

**Why it matters.** If any endpoint ever returned an unvalidated value (or a
proxy modified responses), an attacker could inject CSS or class syntax to
redress or spoof the UI — e.g. make a "blocked" task look green. It's not
direct code execution, but it's UI deception.

**How it was fixed.** The console now has small allowlist guards: colors must
match `#rrggbb`, class names may only contain letters, numbers, spaces,
hyphens, and underscores (max 48 chars). Anything else falls back to a safe
default. The server-side validation stays as the first line of defense; these
guards mean a server regression alone can no longer break or spoof the UI.

## V2-49 — No live-connection surface (info — scope note, no change)

**What it is.** The console has no WebSocket or Server-Sent-Events channel;
live views refresh by polling the server every 5 seconds.

**Why it matters.** Recorded for completeness: this is a deliberate design
choice, not a vulnerability. Polling keeps the network surface minimal (no
extra origins, no connection-upgrade attacks) at the cost of a few seconds of
latency.

**How it was addressed.** No code change — assessed and documented so the
reviewer knows it was considered.

## V2-50 — A latent XSS trap in the DOM helper (info)

**What it is.** The console's main element-building helper (`h()`) supported an
`html` option that dumps a string straight into the page as raw markup. It
wasn't used anywhere yet.

**Why it matters.** The first person to use it with unsanitized text would
silently reintroduce XSS (script injection) with no guardrail — the easiest
kind of bug to ship because nothing looks wrong.

**How it was fixed.** The helper now carries an explicit documented contract:
plain text goes through `textContent` (the safe default), class names through
the allowlist guard above, event handlers only as functions, and the `html`
key is flagged as the raw-markup escape hatch that requires a sanitization
step before use. Everything else in the console renders by building DOM nodes,
never by stringing together HTML.

## V2-51 — Attachment links weren't shape-checked (info)

**What it is.** Image attachments from the API were rendered as links/images
using whatever URL string the API provided. The server only ever builds
`data:image/…` URLs, but the console didn't verify that.

**Why it matters.** If a future change let an attachment carry an arbitrary
URL (e.g. `javascript:` or a tracking pixel on someone else's server), the
console would render it without complaint.

**How it was fixed.** The console now checks every attachment/image URL: only
`data:image/…` shapes render as links/images; anything else degrades to a
plain text chip showing the attachment name.

---

## v1 leftovers swept

- **Push URL validation (v1 B-03 / A5 / C-06):** the only genuinely
  console-area v1 item not covered by the 64 — fixed above under V2-20.
- **PWA files needed login (v1 A4):** the service worker, manifest, and icons
  weren't on the auth-exempt list, so the login page itself got 401s fetching
  them. The fix belongs in `auth.rs` (outside this lane's files); the exact
  one-line patch is written in `fixes.md` §Wiring for the integrator.

## What a reviewer should check

1. `sw.js` — cache versioning + network-first + content-type gate + URL
   validation (run `verification/sw-functional-test.js`, 32 checks, all pass).
2. `app.js` — guard functions + their call sites (run
   `verification/app-guards-test.js`, 24 checks, all pass).
3. `index.html` — the new meta CSP mirrors the server's policy; the two
   server-side follow-ups (headers in `web.rs`, public paths in `auth.rs`) are
   listed in `fixes.md` §Wiring with exact edits.
4. No secrets appear anywhere in the changed files or docs.