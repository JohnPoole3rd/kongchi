# Lane: transport — what each finding means, in plain English

Companion to `fixes.md` in this directory. One section per finding: what the
problem is, why it matters to you, and what we did about it. No jargon walls —
where a technical term is unavoidable, it's explained the first time.

Everything below lives in one new file,
`crates/kongchi/src/commands/daemon/transport_hardening.rs`, plus the wiring
steps listed in `fixes.md` §Wiring points. No new third-party libraries were
added.

---

## V2-01 — "The console can be reached without encryption"

**What it is.** When you point the daemon at something like `0.0.0.0:8787`
(so other machines on your network can open the console), the server speaks
plain HTTP. There was no option to turn on HTTPS for the console listener.

**Why it matters.** On an unencrypted connection, anyone who can eavesdrop on
the network between your machine and the server can read everything: login
cookies, the access token, and all the content you view — run goals,
transcripts, audit details. It's a passive attack; the eavesdropper doesn't
need to touch anything.

**How we fixed it.** The daemon now has an explicit policy for bind
addresses: loopback addresses (`127.0.0.1`, `localhost`, `::1`) are fine on
plain HTTP, but any network-facing bind must either carry a certificate and
key (the same rustls TLS setup the credential broker already uses) or be a
deliberate "a proxy in front handles TLS" choice you opt into. Session
cookies automatically get the `Secure` marking (browsers only send them over
HTTPS) whenever the bind is network-facing — see V2/A6 below.

## V2-15 — "The server can be overwhelmed by patient attackers"

**What it is.** The HTTP server had no timeouts and no limit on how many
simultaneous requests one client could have open. An attacker (or a badly
behaved client) could open thousands of connections and drip-feed them
slowly — a classic "slowloris" attack — until the server ran out of memory or
file handles.

**Why it matters.** It's an availability problem: the console and the API
stop responding even though nothing is broken. It can be done *before*
logging in, so no credentials are needed.

**How we fixed it.** Every request now runs under a time limit (default 5
minutes — generous, because an operator chat turn can legitimately take
~3 minutes) and each client IP is capped at 64 requests in flight at once.
Over the limit, the server replies "try again shortly" instead of piling on.
The existing 16 MiB upload size limit is kept.

## V2-16 — "One busy conversation blocks every other one"

**What it is.** All operator chats — across every repository — shared a
single "busy" lock for the whole duration of an agent turn (up to ~3
minutes). While one repo's chat was running, every other user's chat (and
the managed-host controls) waited in line.

**Why it matters.** Availability again: one heavy conversation could make
the console feel frozen for everyone else, even though each conversation is
independent.

**How we fixed it.** The single lock is replaced by one lock *per
repository*. Chats in different repos now proceed in parallel; only
concurrent chats in the *same* repo queue up, which is correct because they
share that repo's conversation history.

## V2-17 — "A single chat message can be enormous"

**What it is.** The chat input box accepted messages of up to ~16 MiB — the
whole request body allowance — with no size check of its own.

**Why it matters.** Cost, not correctness: every huge message is pasted into
the AI prompt, so one authenticated user could quietly inflate model spend on
every turn, and long messages also hold the per-repo chat lock longer.

**How we fixed it.** Chat messages are now capped at 16 KiB (a very generous
~3,000-word limit), with the existing image rules kept: at most 4 images per
message, each under 8 MiB, and each must be an image data URL. Oversized
input gets a clear "try a smaller message" error.

## V2-18 — "The page's security policy has a soft spot, and some guard
headers are missing"

**What it is.** The console's Content-Security-Policy — the rule that tells
the browser what content it's allowed to load — allowed *inline styles*
(styles written directly in the page rather than in a file). Inline styles
are a small loophole: an attacker who can inject a little HTML can sometimes
use styles to exfiltrate data or distort the page. Separately, three modern
isolation headers (COOP, CORP, HSTS) were absent.

**Why it matters.** The strong part of the policy (scripts must come from
your own files — no inline JavaScript) was already in place; this finding
was about closing the remaining side door and adding defense-in-depth.

**How we fixed it.** The policy now has three style options: keep inline
styles as-is (current behavior, zero risk), move to a per-response "nonce"
(one-time token the browser checks), or pin a cryptographic hash of the one
style block. The module provides all three; the console lane decides which
to adopt (the nonce/hash options require small changes to the console
files, which that lane owns). The new headers — COOP `same-origin`, CORP
`same-site`, and HSTS (which tells browsers to insist on HTTPS, emitted only
when the server actually speaks TLS) — are added for every response.

## V2-48 — "The public health endpoint advertises the version"

**What it is.** The unauthenticated `/health` endpoint returned the product
name and version to anyone who asked.

**Why it matters.** Minor, but version numbers help an attacker look up
which known vulnerabilities apply to *your* build. On the default
loopback-only bind it's negligible; on a network bind it's free
reconnaissance.

**How we fixed it.** `/health` now returns just `{"status":"ok"}` for
anonymous callers. The name and version moved to the already-login-required
`/api/v1/info` endpoint.

## V2-49 — "There is no WebSocket surface (noted, not a flaw)"

**What it is.** The audit assumed the console might use WebSockets or
server-sent events for live updates. It doesn't — the console refreshes by
polling every 5 seconds over ordinary HTTP.

**Why it matters.** Nothing is broken; this row exists so the audit's
"check the WebSocket surface" item is explicitly closed. Polling is bounded
per request, and the connection-level protections from V2-15 apply.

**How we "fixed" it.** No change needed. If the console ever grows many
concurrent users and polling load becomes measurable, server-sent events are
the suggested future upgrade.

---

## Older (v1) findings that were still open in this area

The v2 audit re-reported several v1 findings whose fixes never landed. The
ones that belong to the transport surface:

### A2 — "Error messages leaked internal details"

**What it is.** Some endpoints answered failures with the raw internal error
string — database errors, file paths, anything the code happened to throw.

**Why it matters.** Internal details help an attacker map the system, and
they can accidentally contain sensitive data.

**How we fixed it.** A shared helper now logs the real detail server-side
(where operators can read it) and returns a generic "internal error; see the
daemon log" to the caller — the same pattern the login flows already used.

### A6 — "The HTTPS cookie marking trusted the client's own claim"

**What it is.** The `Secure` flag on session cookies (which tells browsers
"only send this over HTTPS") was decided by the `X-Forwarded-Proto`
request header — a header the *client* sends. A man-in-the-middle on a
plaintext connection could simply omit it.

**Why it matters.** Cookies could ride unencrypted even when the operator
thought they were protected.

**How we fixed it.** The flag is now set when *any* of three things is true:
the server itself speaks TLS, the bind is network-facing (not loopback), or a
proxy reports HTTPS. A client can no longer talk the server out of it.

### C-01 / B-02 — "Push notification URLs were accepted without checks"

**What it is.** When a device subscribed to web push, the endpoint URL was
stored after only a length check — any scheme, any host, even URLs with
embedded username:password.

**Why it matters.** The daemon later calls those URLs to deliver
notifications; a junk or malicious URL turns the daemon into an unguided
HTTP client aimed wherever the subscriber liked (a mild SSRF —
server-side request forgery — vector), and embedded credentials leak.

**How we fixed it.** Subscribed endpoints must be parseable URLs of at most
2048 characters, using HTTPS (plain HTTP only for loopback dev push
services), with a real host and no embedded credentials.

### C-02 — "Push sends had no timeouts"

**What it is.** The outbound HTTP client used for push notifications was
built with all defaults: no timeout, unlimited redirects.

**Why it matters.** A slow or redirecting push service could hold daemon
tasks open indefinitely.

**How we fixed it.** Push sends now use a dedicated client: 15-second total
timeout, 10-second connect timeout, at most 3 redirects, and a stable user
agent.

### A1 (HTTP half) — "Deleting subscriptions was all-or-nothing by accident"

**What it is.** The unsubscribe endpoint, when given no device endpoint,
silently deleted *every* stored subscription — for all users.

**Why it matters.** One careless call could disable push notifications for
everyone's devices.

**How we fixed it.** Deleting all subscriptions now requires an explicit
`scope=all` signal; otherwise the call must name the device. (Full
per-user ownership — a `user_id` column so users only ever touch their own
subscriptions — is flagged as a follow-up for the store lane.)

### B-04 — "Repository settings were saved unvalidated"

**What it is.** The repo-settings form accepted anything for base branch,
check names, and watch/deny paths — only "branch not empty" was checked.

**Why it matters.** Junk values (absolute paths, `..` segments, control
characters, megabyte-long strings) would persist and later surprise the
scheduler and diff views.

**How we fixed it.** Writes now enforce: bounded branch name (≤255 chars,
no reserved git-ref characters), bounded list sizes (≤32 checks, ≤64 path
entries each), and repository-relative paths without traversal.

### B-05 — "Notification server URLs were saved unvalidated"

**What it is.** The notify (ntfy) server URL in settings was persisted with
no scheme or shape checks.

**Why it matters.** The daemon sends notifications to that URL; a wrong or
hostile scheme/host silently breaks notifications or becomes an exfiltration
channel (this overlaps V2-47, owned by the supply-chain lane).

**How we fixed it.** Write-time validation: ≤512 characters, parseable URL,
HTTPS required (HTTP allowed only for loopback), no embedded credentials.

---

## What a reviewer should know

- All logic is in one new, self-contained module with 14 unit tests
  (parse/bind policy, cookie decision, chat caps, CSP/header matrix, CORS
  match, push validation/scope, settings validation, per-repo locks,
  in-flight registry). The sandbox cannot compile (no network for cargo), so
  the tests are for the reviewer/CI; formatting is rustfmt-clean.
- No shared file was edited yet — `fixes.md` §Wiring points lists the exact
  14 integration edits for the auto-integrator, including which existing
  checks the new helpers subsume.
- Cross-lane coordination: console lane (nonce/hash styles for V2-18, SW
  caching for V2-02/V2-19), store lane (push `user_id`), supply-chain lane
  (V2-47 config-side scheme policy). All flagged in `fixes.md`.
