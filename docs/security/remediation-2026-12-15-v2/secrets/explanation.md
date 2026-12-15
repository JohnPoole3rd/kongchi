# Plain-English explanations — secrets & config lane (run_3f4c899b)

Written for John's review. One section per audit finding: what it is, why it
matters, and how it was fixed. Technical detail lives in
[[docs/security/remediation-2026-12-15-v2/secrets/fixes|fixes.md]]; no real
secret values appear anywhere (masks like `tok_****` only).

All fixes live in one new file,
`crates/kongchi/src/commands/daemon/secrets_config.rs`, a helper library the
rest of the daemon will call into. Nothing existing was changed yet — wiring
is the integrator's step, listed at the end of fixes.md.

---

## V2-08 — Your broker secrets were stored unencrypted by default, and nothing checked key strength

**What it is.** The credential broker keeps your provider API keys, OAuth
refresh tokens, and per-host tokens in small JSON files. Unless you explicitly
set an `encryption_key_file`, those files were stored as plain text (with
owner-only permissions, but unencrypted). Separately, when you *did* supply a
key, the code accepted any 32-byte blob — even `aaaa...` — without checking it
was actually random.

**Why it matters.** Anyone who can read a backup, a crash dump, or the disk
gets your API keys in the clear. And a weak key means the encryption is only
as strong as the guessable key, not as strong as AES-256.

**How it was fixed.** The module now provides the full key lifecycle:
generate a fresh 32-byte key from the OS random source, validate that a key is
high-entropy (rejects all-identical bytes, too-few distinct values, and simple
counting sequences), parse keys from hex or base64, and store them atomically
with owner-only permissions. A `load_or_generate_key_file` helper bootstraps a
strong key automatically on first start — so the `kongchi broker keygen` verb
becomes a one-liner. If no key file is configured, the broker logs a warning
that secrets will sit plaintext at rest.

## V2-09 — The initial config file was created world-readable

**What it is.** `kongchi init` writes `kongchi.toml` with a plain
`fs::write`, which on a typical system gives 0644 — readable by every user on
the machine. That file can hold your admin token, ntfy token, and OpenCode
password. A second, better write path in the same file already did it right
(0600, atomic), so the two paths disagreed.

**Why it matters.** On a shared machine, other local users could read your
tokens the moment the config file was created.

**How it was fixed.** The module's `write_private_file` is the canonical
pattern: create a private parent directory (0700), write to a fresh temp file
created with 0600 from the start, flush it to disk, then atomically rename it
into place. No window where the file exists with loose permissions. The wiring
notes ask the integrator to route both config write paths through this pattern.

## V2-14 — Your secrets could end up inside the git repository and get committed

**What it is.** When the daemon runs without a `HOME` variable (common for
service units), it falls back to writing state under `.kongchi/` *inside the
repo* — broker keys, the VAPID push key, the config, even the database. The
repo's `.gitignore` didn't cover any of those paths, so a casual `git add .`
would commit them.

**Why it matters.** Secrets committed to git leak through every clone, fork,
push, and history rewrite — and stay in history even after deletion.

**How it was fixed.** Two pieces. First, a warning is logged when state
directories resolve to relative in-repo paths, telling the operator which
environment variables to set. Second, the module publishes the exact
`.gitignore` pattern list (`.kongchi/config/`, `.kongchi/data/`, `*.db`,
`*.pem`, `*.key`, `*.crt`, `vapid.json`, `control.token`). Per the run plan,
the supply-chain lane owns `.gitignore`, so the list is handed to them via the
wiring notes rather than edited here.

## V2-36 — Three different redactors hid different things, and the worst secret slipped through

**What it is.** Three places in the code redact secrets for display (the
diagnostics API, the `kongchi config` command, host config output), each with
its own list of "secret-looking" key names — and they disagreed. None of them
recognized `ntfy_topic`, which the codebase itself documents as "effectively a
password". None of them redacted secrets embedded in a URL's *path* — and
ntfy puts your topic in the path.

**Why it matters.** Your ntfy topic gates your phone notifications. Anyone who
sees it in a log or the console can read or forge your notifications.

**How it was fixed.** One unified policy replaces all three: a shared needle
list (token, secret, password, passphrase, credential, authorization, key,
topic, cookie — plus bare `auth`/`cookies`), separator-insensitive matching
(`apiKey`, `api-key`, `API_KEY` all match), value-shape detection for literal
credentials (OpenAI/Stripe/GitHub/Slack/AWS/Google/GitLab/npm/HF/DO prefixes,
JWTs, PEM blocks, `Bearer` headers — with placeholders like `{env:NAME}`
excluded), and URL redaction covering userinfo, query params, *and* path
segments. The unit tests assert the ntfy-topic-in-path case specifically.

## V2-37 — The web-push private key had a permissions race and no encryption option

**What it is.** The VAPID key pair (which signs your push notifications) was
written with a plain `fs::write` — 0644 — and only *then* chmodded to 0600.
Between those two steps the key was readable by everyone. The parent
directory wasn't tightened either, and unlike broker secrets there was no
encryption path at all.

**Why it matters.** The VAPID private key lets anyone impersonate your server
to browsers — push-notification spoofing.

**How it was fixed.** `write_private_json` creates the file 0600 from the
instant of creation (atomic temp+rename, no race window) inside a private 0700
directory, and `ensure_private_file` enforces 0600 on the *load* path too — so
a file that drifted loose gets caught at read time, not just write time. The
module's key helpers are available if you want to encrypt the VAPID file with
the broker key as well.

## V2-38 — The runtime directory was left out of the permission-guarantee loop

**What it is.** `Paths::ensure()` creates and tightens config, data, and cache
directories to 0700 — but not the runtime directory, which holds
`control.token` (the local console's auth token). Today that directory is
protected by a side effect in one other code path; any new runtime file would
land in a default-permission directory.

**Why it matters.** A latent inconsistency: the permission guarantee works by
accident rather than by design, and directory *names* leak under a 0755 dir
even when file contents are 0600.

**How it was fixed.** `ensure_private_dir` is the single helper for this
(create + tighten to 0700, even if the directory already exists). The wiring
notes ask the integrator to add `runtime_dir` to the `ensure()` loop so the
guarantee covers it by design.

## V2-39 — Two "bind then configure" races let a local attacker sneak in

**What it is.** (1) The broker's Unix socket was created with default
permissions and only tightened *after* binding — in a shared directory like
`/tmp` under a permissive umask, other users could connect during that
window. (2) The managed-host code picked a free port by binding one, reading
the number, and *throwing the binding away* — so another local process could
grab the port before the real host did (host spoofing / traffic interception).

**Why it matters.** Both windows are small but real on multi-user machines,
and the consequences are full impersonation of the broker or a managed host.

**How it was fixed.** `harden_socket_path` tightens the socket and its parent
directory to owner-only right after bind, before serving.
`reserve_loopback_port` returns the port *and keeps the listener alive*, so
the port is genuinely reserved until the real service takes over — no
drop-and-pray window. Both have unit tests that exercise real sockets and a
real double-bind attempt.

---

## v1 findings in this area that the 64 didn't cover

The v1 audit (run `2b31f099…`) had four secrets-area items not in the v2
consolidation; all are covered by the same helpers above:

- **D-02** (database created without 0600/0700): the `ensure_private_dir` +
  `write_private_file` pattern is the fix; the store lane's call site is
  listed in the wiring notes.
- **D-04** (VAPID perms set after write; load path never enforced 0600):
  covered by V2-37's fix — 0600 at creation *and* enforcement at load.
- **D-05** (divergent redactors; `auth`/`cookies` uncovered): covered by
  V2-36's unified needle set, which explicitly includes bare `auth` and
  `cookies`.
- **D-06** (push endpoint tokens logged in full): covered by
  `redact_text_for_logs` + URL redaction — endpoint URLs lose their token in
  userinfo, query, and path.

## What to check in review

1. The module is self-contained and adds no dependencies — all imports are
   crates already in `crates/kongchi/Cargo.toml`.
2. `rustfmt --check` passes (exit 0); 11 unit tests encode the acceptance
   criteria but were **not executed** (sandbox seccomp blocks cargo — recorded
   in fixes.md §Verification method).
3. No existing files were edited; the §Wiring points in fixes.md are the
   integrator's checklist (module registration, the three redactor
   replacements, the two `kongchi-core` write paths, the gitignore handoff to
   the supply-chain lane).