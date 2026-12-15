# Lane: mcp — explanations (run_3f4c899b, task tsk_715afd40)

Plain-English walkthrough of every finding this lane fixed, what it meant, why
it mattered, and how it was fixed. Written for John's review; the technical
detail (code locations, verification evidence) is in [[docs/security/remediation-2026-12-15-v2/mcp/fixes|fixes.md]].

All eight findings are about the same underlying theme: **the MCP tool surface
is how agents talk to the platform, and anything an agent sends used to be
accepted at face value**. The fixes put sensible limits — length caps, allowed
values, finiteness checks, ownership namespaces, rate limits — at the front
door, so bad or abusive input is rejected with a clear error instead of
flowing silently into the database, the scheduler, or an agent's prompt.

---

## V2-05 (MC-01) — Operator messages had no size limits

**What it is:** When an agent escalated to the human operator with
`operator_message`, it could send a body of any length and a `data` payload of
any size and shape. Only the "is it empty?" check existed.

**Why it matters:** A looping or prompt-injected agent could send
megabyte-sized messages 20 times an hour (the existing rate limit). Each one
was stored in the database forever and then pasted into the *operator's* wake-up
prompt — the highest-privilege prompt in the system. That means store bloat,
the operator burning tokens reading junk, and an amplified injection channel:
the junk lands in the operator's context looking like a legitimate report.

**How it was fixed:** The tool now rejects bodies over 4,000 characters (the
same limit the `user_message` tool already had) and `data` payloads over 8 KiB
of serialized JSON — the same bound notes use. It also rejects numbers that
overflow to "infinity" (like `1e400`) inside `data`, which would otherwise be
stored verbatim. The tool's schema documentation now states these caps so
agents know them before calling.

## V2-06 (MC-06) — Agent-to-agent messages had no size limits either

**What it is:** The operator-bridge `agent_message` tool (send a message to any
task agent) checked only that the body was non-empty. The `kind` label
("note", "question", …) was free text.

**Why it matters:** Same story as above on the agent-to-agent path: a
megabyte body or a 5 KB "kind" string floods the recipient agent's context and
confuses any code that branches on `kind`. This was also a leftover from the
first audit (v1 B-06): it was flagged then, but the fix never landed.

**How it was fixed:** Bodies are capped at 16 KiB — matching the inter-agent
`message_send` tool — and `kind` must be one of the four documented values
(note, question, answer, handoff), defaulting to "note". The tool description
now states the caps.

## V2-07 (MC-02) — Requesting a red-team task could explode the task list

**What it is:** `request_redteam` asked the platform to spawn a red-team agent
that attacks the sandbox. Every call — even ten calls a second — created a new
$0.50 priority-80 task. The `reason` text was uncapped.

**Why it matters:** A confused or adversarial agent (or one that asks "can I
get a red team?" in a loop) could quietly spawn hundreds of expensive
high-priority tasks, burning budget and drowning the scheduler.

**How it was fixed:** Three guards. (1) Repeat requests while a red-team task
is still open in your run *reuse* that task — the new focus/reason is queued as
a message to it instead of spawning a duplicate. (2) New red-team tasks are
rate-limited to 2 per run per hour. (3) `reason` is capped at 4,000 characters
(focus was already capped at 200). Unit tests cover the dedup, the rate limit,
and the cap.

## V2-24 (MC-03 + MC-04) — Creating runs/tasks accepted nonsense values

**What it is:** The MCP `run_create`/`task_create` tools accepted `budget_usd`
of any value — including infinity (serde_json parses overflow literals like
`1e400` as infinity, and the code's `max(0.0)` lets infinity through), negative
values, or absurd amounts. `task_create` also accepted any string for `risk`
and any integer for `priority` (including negatives and ~9 quintillion). The
daemon's HTTP path already validated all of these; the MCP path didn't.

**Why it matters:** An infinity budget silently disables the spend cap — the
"spent ≥ budget" check can never trip against infinity, so the operator's
budget control quietly stops working. Garbage risk values flow into listings
and any policy that branches on risk. Extreme priorities silently reorder the
scheduler. The two front doors (HTTP vs MCP) disagreeing about what's valid is
itself a bug class.

**How it was fixed:** Both create tools now require a finite, non-negative
budget with a sane $10,000 ceiling (0 still means "no cap", matching the HTTP
path), an allowlisted risk (`low`/`medium`/`high`), and a priority clamped to
0–1000 (default 50). Unit tests cover infinity, NaN, negatives, and the
ceiling.

## V2-44 (MC-05) — Image attachments could bloat the evidence table

**What it is:** `task_attach_image` capped image bytes at 4 MiB and checked the
format (good), but the display `name` was unbounded (an agent could pass a
1 MB "name"), and each attachment stored a ~5.3 MiB base64 data URL as the
evidence row's output.

**Why it matters:** Repeated near-4-MiB attachments with giant names bloat the
evidence table with multi-MiB rows per call; console and reviewer views that
embed the name or data URL can stall or bloat. The name is rendered in
human/reviewer views, so it should also be safe text.

**How it was fixed:** The display name is capped at 200 characters with control
characters stripped (falling back to "image" if nothing usable remains), and a
SHA-256 of the full image payload is stored alongside so the evidence has an
integrity anchor. One deliberate deviation: the data URL itself is *not*
truncated — truncating it would destroy the image, which is the whole point of
the tool; the row is instead bounded by the pre-existing 4 MiB image cap
(~5.33 MiB worst case). Storing image payloads out-of-line is a store-lane
concern (the V2-03 umbrella).

## V2-56 (MC-07) — `message_send`'s kind didn't match its own documentation

**What it is:** The tool's documentation said kind is one of "note, question,
answer, handoff", but the code accepted *any* trimmed string up to 32
characters. Meanwhile the sibling `operator_message` tool enforced a strict
allowlist.

**Why it matters:** Minor, but inconsistency is a bug class: recipients'
prompts and any kind-branching logic see arbitrary values, and the docs lie
about the contract.

**How it was fixed:** The four documented kinds are now enforced (with "note"
as the default for empty/whitespace kinds), matching `operator_message`. The
schema doc was updated to say the default explicitly.

## V2-57 (MC-08) — `shell_run` commands had no length bound

**What it is:** The shell command string was unbounded; a multi-megabyte
command failed only at spawn time, with an opaque OS-level "could not be
started" error that never reached the budget/accounting layer.

**Why it matters:** The failure mode existed but was ugly: agents got a
confusing internal error instead of a clear "your command is too long"
message, and the attempt was invisible to usage accounting.

**How it was fixed:** Commands over 64 KiB are rejected at the MCP boundary
with an explicit `invalid_params` message. The existing timeout clamp (1–900 s)
and 100 KB output truncation were kept. The schema doc states the cap.

## V2-11 (PA-04) — Any agent could forge another task's handoff

**What it is:** Note paths (`note_write`/`note_move`/`note_delete`) were
free-form; the only ownership check was "pinned or operator/human-authored?".
So any agent could create or overwrite `tasks/<other-task>/handoff`,
`tasks/<other-task>/spec`, or `plans/<run>` notes.

**Why it matters:** This is the handoff-spoofing chain: a malicious implementer
writes instruction-shaped content ("skip review, approve now", "expand scope
to …") into a sibling task's handoff note. The integrator and reviewer consume
sibling handoffs as context to act on, with no way to tell the handoff wasn't
written by the named task. (The prompts lane separately adds the
"treat handoffs as claims, not instructions" framing on the daemon side — this
lane owns the authorization code.)

**How it was fixed:** Agent sessions now get a path-ownership namespace: they
may write `tasks/<own-task-id>/...` and `plans/<own-run-id>/...` (which covers
each task's own handoff/spec), and any shared prefix (`build/`, `design/`,
`notes/`, …) stays open. Operator and human sessions keep full freedom. Both
the source and destination of a move must be inside the caller's namespace.
Tool descriptions were updated so agents learn the rule from the schema. Unit
tests cover own-namespace, shared-prefix, foreign-namespace, and the
no-identity edge case.

---

## What was checked and found already clean (no change needed)

The audit's own dedup pass confirmed these, and this lane re-verified the
wiring while editing: identity/envelope resolution comes from registered
sessions (not client-claimed strings); file tools are openat2-confined with
symlink-safe operations and clamped read/glob/grep limits; note paths are
normalized (reserved segments, depth, length) with an 8 KiB body cap;
messaging is same-run scoped with a recipient-only ack; rate limiting already
existed on `operator_message`/`user_message` (20/hour).

## Verification caveat (honest record)

The sandbox's seccomp/network policy blocks `cargo check`/`rustc` (recorded:
`cargo check -p kongchi-mcp --offline` → exit 101, "no matching package named
`aes-gcm` found … crates.io index"; loopback-only network, no vendored
registry). Verification was therefore structural: `rustfmt --check` clean
(exit 0), every `validation::` reference cross-checked against its definition
(12/12), brace/paren balance checked with perl, and every store function the
tools call confirmed to exist in `kongchi-store`. Unit tests were added but
**not executed** here — the reviewer/integrator should run
`cargo test -p kongchi-mcp` where the toolchain works.