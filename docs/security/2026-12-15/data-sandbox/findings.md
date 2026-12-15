# Lane D — Sandbox isolation, secrets & data stores: findings

Run `run_2b31f0999c554c87aaff55cd27ae5d5a`, task `tsk_816cb8ec5acd47b1b688bacd8df1eec1`.
Date: 2026-12-14/15 (UTC). Base `646fa5b` (main, includes merged PWA/push backend from run_89a3b3eb).

Audit surface (per run plan): shell/file tool isolation, path traversal, permission
bits, `crates/kongchi-store` (push_subscriptions schema, telemetry retention),
secret/PII leakage in logs/reports/notes.

## Method

- Static review of `crates/kongchi-sandbox` (lib/run/landlock/seccomp/main),
  `crates/kongchi-tools` (workspace/edit/cache/budget), `crates/kongchi-mcp`
  (shell/file tool wiring), `crates/kongchi-store` (schema, retention, note
  paths, usage events), `crates/kongchi/src/commands/daemon/push.rs`,
  `daemon/diagnostics.rs`, `commands/config.rs`, `broker.rs`, `telemetry.rs`.
- Live sandbox probes inside the task sandbox (same launcher the product uses):
  write-denial, /proc masking, /dev shims, synthetic accounts, fork/thread
  behavior, network namespace.
- Cross-reference of the Dec 12 red team (run_6b2e731d, `docs/redteam/data/`,
  `docs/redteam/SUMMARY.md`, audit note `…/d-data`): fixed / regression / new.

Toolchain caveat (recorded, not claimed as test success): `cargo check -p
kongchi-store` fails in this sandbox — `error: could not execute process
'rustc -vV' (never executed) / Operation not permitted (os error 1)`; `rustc
-vV` panics installing the ctrlc handler (`PermissionDenied`). `jq`, `node
--version`, and shell-level work function. All verification below is
structural (code reading + in-sandbox probes), per the run plan's fallback.

## Findings

### D-01 — seccomp denies `clone3`; libuv-based runtimes (Node) cannot create threads (med)

- **Surface**: `crates/kongchi-sandbox/src/seccomp.rs` (`install_denylist`
  blocks `SYS_clone3` with EPERM; comment assumes "glibc falls back to
  clone on EPERM").
- **Repro** (live, this sandbox): `node -e 'console.log("plain ok")'` →
  assertion failure in `uv_thread_create` (`WorkerThreadsTaskRunner::
  DelayedTaskScheduler::Start`). `node --version` works (skips platform
  init). Shell `fork` works (`sh -c '( echo ok )'`).
- **Impact**: glibc falls back to `clone` on EPERM, but libuv calls `clone3`
  directly and fails hard. Node (and any libuv/runtime that does the same)
  is effectively broken inside the sandbox for real workloads — a sandbox
  correctness gap that pushes task workloads toward unsandboxed execution.
  Confirms prior SUMMARY item 24 with a concrete root cause.
- **Proposed fix**: move `clone3` out of the deny list (it is already in the
  experimental `ALLOWED` list in allowlist mode). Namespace-creation flags
  on clone are still enforceable via the existing clone-flag check and the
  Landlock/netns rules; `clone3`'s flags struct opacity is already accepted
  elsewhere. Re-verify with a node script + `cargo test` once the toolchain
  blocker (item 24) is fixed.

### D-02 — store DB created without restrictive permissions; holds secrets at rest (low)

- **Surface**: `crates/kongchi-store/src/store.rs` `Store::open` (~line 802):
  `create_dir_all(parent)` + `Connection::open(path)`; no permission handling.
  The DB holds `console_users.password_hash`, `console_sessions.token_hash`,
  `push_subscriptions` (endpoint + `auth` secret), notes/messages (PII). WAL
  and `-shm` side files inherit the same.
- **Repro**: start the daemon on a multi-user host; `ls -l` the DB file —
  SQLite creates it 0644 (subject to umask) inside a 0755 parent.
- **Impact**: other local users can read password/token hashes (offline
  guessing), push `auth` keys (decrypt push payloads), and note/message
  content. Single-user hosts with private homes are unaffected.
- **Proposed fix**: create the DB (and its directory) 0600/0700 — e.g.
  `OpenOptions` with `mode(0o600)` + `create_new`, chmod after open (and on
  WAL side files), or document that the data dir must be 0700 and enforce it
  in `Store::open`.

### D-03 — push_subscriptions: plaintext secrets, no retention pruning (low)

- **Surface**: `crates/kongchi-store/src/store.rs` schema (~line 764) and
  `upsert_push_subscription`/`list_push_subscriptions`/`delete_*` (~6724–6815).
- **Repro**: repeatedly POST `/api/push/subscribe` with distinct endpoint
  URLs (or simulate devices that vanish — uninstall, cache clear — without
  calling `/api/push/subscribe` delete). Rows accumulate forever; upsert
  dedupes only on exact endpoint match. No prune path exists (unlike
  messages/evidence/transcripts, which got `prune_retention` for prior D3).
- **Impact**: (a) unbounded table growth; (b) stale `auth` shared secrets and
  endpoint tokens (which embed per-device tokens) sit at rest indefinitely;
  (c) `/api/push/test` keeps probing dead endpoints (noise + wasted requests).
- **Proposed fix**: add retention pruning (delete rows whose `updated_at` is
  older than N days, or a count cap like the other tables; optionally
  auto-delete on push-service 404/410 during sends). Mask `auth` in any
  debug/list/diagnostics output (see D-05/D-06).

### D-04 — vapid.json: permissions set after write; load path never enforces 0600 (low)

- **Surface**: `crates/kongchi/src/commands/daemon/push.rs`
  `load_or_create_keypair` (~line 107–160).
- **Repro**: (a) first daemon start: `fs::write` creates `vapid.json` with
  default perms (0644 & umask) and only then `set_permissions(0600)` — a
  window where the private scalar is world-readable. (b) Pre-place a
  `vapid.json` with mode 0644 (e.g. copied in): the `path.is_file()` branch
  loads and returns it without touching permissions — no self-heal.
- **Impact**: the VAPID private key (lets an attacker impersonate the app
  server for push payloads) is exposed to other local users during the race
  window or whenever the file was seeded with loose perms.
- **Proposed fix**: create via `OpenOptions::mode(0o600)` + temp file +
  atomic rename (the pattern `broker.rs::write_secret_json` already uses),
  and re-assert 0600 on the load path.

### D-05 — redaction: two divergent secret-key lists; gaps remain (low)

- **Surface**: `daemon/diagnostics.rs` `is_secret_key`/`redact_value` vs
  `commands/config.rs` `is_secret_key`/`redact_value`.
- **Repro**: config values `{"auth": "s3cret", "cookies": "a=b",
  "credential": "x"}` — diagnostics covers token/secret/password/credential/
  authorization/key **plus** URL userinfo/query masking; config.rs covers
  key/token/secret/password/authorization only (no `credential`, no URL
  credential stripping — string values pass through untouched). Neither
  covers bare `auth` or `cookies` keys.
- **Cross-ref**: prior D4 said `x-api-key`, `auth`, `private_key`, `cookies`
  were uncovered. The `key` needle now covers `x-api-key`/`private_key`
  (**partially fixed**); `auth`/`cookies` remain open, and the two redactors
  disagree, so one surface can leak what the other redacts.
- **Impact**: secrets under those key names leak into `kongchi config` output
  and diagnostics reports (console-visible).
- **Proposed fix**: one shared redaction module (single `is_secret_key` +
  `redact_url_credentials`) used by both paths; add needles (`auth` — mind
  substring false positives like "author"; `cookie`, `apikey`,
  `private_key`); apply URL credential masking to both.

### D-06 — push endpoint URLs (with subscription tokens) logged in full (low)

- **Surface**: `daemon/web.rs` `push_test` (`tracing::debug!`/`warn!` with
  `endpoint = %subscription.endpoint`) and `daemon/push.rs` `send_push`
  error contexts (`format!("sending web push to {}", subscription.endpoint)`,
  plus up-to-200-char push-service response body embedded in the error).
- **Repro**: trigger `/api/push/test` with a failing endpoint; inspect
  daemon log lines — full URLs like
  `https://fcm.googleapis.com/fcm/send/<token>` are recorded.
- **Impact**: subscription tokens leak into log aggregators; combined with
  DB read access (D-02), an attacker can target pushes.
- **Proposed fix**: log a masked form (scheme://host + first path segment,
  or an fnv1a64 hash for correlation); keep the full URL only in the store.

### D-07 — per-PID procfs masking ineffective for all processes but the setup PID (low)

- **Surface**: `crates/kongchi-sandbox/src/run.rs` `mask_proc_files`.
- **Repro** (live, this sandbox): top-level masks work (`/proc/modules`,
  `/proc/kallsyms`, `/proc/cmdline`, `/proc/partitions`, `/proc/diskstats`
  all empty). But `/proc/mounts` is a symlink (`-> self/mounts`); the file
  binds attach the empty file only to the **setup PID's** per-PID dentries.
  Every forked child (i.e. every command, since shells fork per pipeline)
  gets fresh unmasked `/proc/<pid>/{mounts,mountinfo}`: observed full mount
  table incl. host block device (`/dev/sdb2`) and btrfs subvolume details
  while `/proc/1/mounts` was masked. The `self/*` and `thread-self/*`
  entries in the mask list are therefore near-dead code — real commands
  never resolve through the setup PID's dentries.
- **Cross-ref**: prior D1 (host worktree path via `/proc/self/mountinfo`) —
  **still open / accepted**: mount points are sandbox-relative (no host
  worktree path), but the code comment itself acknowledges descendants see
  fresh mountinfo. Information disclosure only; no filesystem access granted.
- **Impact**: host block-device/topology fingerprinting by in-sandbox
  processes.
- **Proposed fix**: accept and document (cheapest), or mount a filtered
  procfs view; at minimum drop the misleading `self/*`/`thread-self/*` mask
  entries or replace them with a mechanism that covers all PIDs.

### D-08 — sandbox rootfs temp dir is predictable (TOCTOU) (low)

- **Surface**: `crates/kongchi-sandbox/src/run.rs` `linux::run`:
  `rootfs = $TMPDIR|/tmp + "kongchi-sandbox-<pid>"` with
  `exists → remove_dir_all → create_dir_all`.
- **Repro**: a local user pre-creates `/tmp/kongchi-sandbox-<predicted-pid>`
  (dir or symlink) before the daemon spawns a command.
- **Impact**: check-then-act race in a world-writable dir. Constrained:
  rootfs becomes a tmpfs mount and its contents are disposable, so worst
  case is DoS or minor topology info leak.
- **Proposed fix**: unpredictable unique name (uuid suffix, as the tools
  crate tests do) or mkdtemp-style `O_EXCL` creation; create subdirs with
  explicit modes.

### D-09 — NIX_* env value filter misses relative values (info)

- **Surface**: `run.rs` `sanitize_extra_env`. PATH_KEYS values are filtered
  to trusted prefixes, but `NIX_*` values are only rejected when they
  contain `/work`, `/tmp`, `/home/agent`, `/dev/shm`, `../`, `./`, or start
  with an untrusted `/`. Relative values without `./` (e.g. a
  `NIX_REDIRECTS`-style `old=new` pair) pass and resolve against the task
  cwd (`/work`).
- **Impact**: limited — the env file is host-authored (trusted); this is a
  defense-in-depth gap against hand-written/stale env files.
- **Proposed fix**: for `NIX_*` values containing `=`, require each side to
  be an absolute trusted path; otherwise apply the same trusted-prefix
  policy as PATH_KEYS.

### D-10 — retention caps are global, not per-repo (info)

- **Surface**: `store.rs` `prune_retention` (agent_messages 5000,
  operator_messages 5000, user_messages 5000, evidence 2000,
  agent_transcripts 2000; usage_events 2000 with archived rows exempt).
- **Repro**: on a multi-repo deployment, drive activity in repo X; observe
  older repos' messages/evidence evicted first (the cap is per-table global,
  `ORDER BY created_at DESC LIMIT cap`).
- **Impact**: quieter repos lose telemetry/messages sooner; no correctness
  or security break.
- **Proposed fix**: consider per-(repo, table) caps, or document the global
  semantics in the retention docs. Archived usage events also have no
  time-based policy — fine if "archive = keep forever" is intended; note it.

## Prior-red-team cross-reference (run_6b2e731d, lane D)

| Prior | Status now | Evidence |
|---|---|---|
| D1 host path via mountinfo | **Open (accepted)** — masks exist but only cover the setup PID; see D-07 | live probe |
| D2 `usage_events.at` any string | **Fixed** — `record_usage_event` validates RFC3339 ("Red-team F2" comment) | code |
| D3 retention gaps | **Fixed** for messages/evidence/transcripts/usage_events via `prune_retention`; new push_subscriptions gap → D-03 | code |
| D4 redaction narrow | **Partial** — `key` needle added (covers x-api-key/private_key); `auth`/`cookies` still open; two redactors diverge → D-05 | code |
| D5 no in-sandbox toolchain | **Resolved** — cargo/rustc/nodejs/jq injected; `cargo check` still blocked by seccomp/posix_spawn (recorded above; related D-01) | live probe |
| D6 double-slash paths | **Fixed** — `normalize_note_path` rejects `//`, leading/trailing `/`, `.`/`..`; `Workspace::normalize` collapses repeated separators via `Path::components` | code |

Adjacent lane-B items verified fixed in this area: B1 (filename charset/
length validated in `workspace.rs::validate_path_component`), B2 (seccomp
dispositions for bpf/io_uring/perf_event_open/keyctl explicit in the deny
list), B5 (`file_read limit=0` rejected — paging validated 1..=10000).

## Checked and clean (positive controls)

- **File tools** (`kongchi-tools/workspace.rs`): `openat2` with
  `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`; rejects
  absolute/`..` paths and control chars; 255-byte component cap; deny list
  (`.git`, `.kongchi`, `.opencode`, `opencode.json[c]`, `.env*`); mutations
  anchored via parent fds (`unlinkat`/`renameat`/`fchmodat
  AT_SYMLINK_NOFOLLOW`) — no TOCTOU on mutations; symlink sources rejected
  for move/chmod.
- **Sandbox launcher** (`run.rs`): `unshare -Ur -C -T -m -p -n -i -u -f`;
  disposable tmpfs rootfs (NOSUID/NODEV), worktree bind RW, read-only system
  view (`bind_ro` refuses writable sources); synthetic `/etc/passwd`,
  `group`, `nsswitch`, `hosts`; `.git` pointer replaced by a 0o000 guard +
  RO bind (host gitdir path not disclosed); `.kongchi` masked RO; `/proc/sys`
  masked; device shims via inherited `/proc/self/fd/3-7` descriptors;
  fail-closed Landlock + seccomp; capabilities dropped with capget
  verification; rlimits (NOFILE 4096, CORE 0, NPROC 256, FSIZE 1 GiB,
  AS 4 GiB) — verified live (`ulimit -a` matches); loopback-only netns.
- **seccomp**: arch check + x32 deny; deny list covers mount/pivot_root/
  chroot/setns/unshare/bpf/io_uring/keyctl/ptrace/process_vm_*; clone
  namespace-flag check; experimental allowlist mode.
- **Store**: `usage_events` RFC3339 validation; retention pruning on
  append-heavy tables; `normalize_note_path` (segment charset, depth,
  length, `_playbook` reserved).
- **Broker** (`broker.rs`): request history is metadata-only (id, timestamp,
  method, path-without-query, status, durations, repo/provider/model) —
  "never the caller credential or host token"; providers/oauth files
  AES-GCM encrypted (`KONGCHI-ENC1`) with atomic 0600 temp+rename writes;
  Unix socket 0600.
- **Telemetry** (`telemetry.rs`): stores byte counts and token *estimates*
  only — no prompt text or note bodies.
- **MCP shell tool** (`kongchi-mcp/lib.rs`): fail-closed launcher discovery
  (env → sibling binary → PATH; no direct-exec fallback), timeout clamped
  1..900 s + 15 s grace, output truncation, read-cache invalidation after
  shell runs; operator bridge excluded from file/shell tools.

## Notes for the integrator

- D-01 (med) is the only non-low finding; it is a sandbox correctness fix
  with a one-line shape (allow `clone3`), but re-verify node/cargo workloads
  after the change — blocked here by the toolchain issue (item 24 of the
  prior SUMMARY).
- D-03/D-04/D-06 touch the new push surface owned by lane C
  (`tsk_02bea580199e48579b4fdf1da50e45ae`); coordinate so store-level push
  fixes don't collide with lane C's crypto/SSRF work.
- No code changes were made in this lane (report dir only), per the run
  plan's discovery-first method.