# Lane 6 — secrets & config audit (run_05a98dab67d94aaa80a1e8434101f551)

Task `tsk_a7ab7a7bf4ac4d1aaa8356306461ba11`. Lens: key generation + storage, env
handling, redaction gaps, file perms, `.gitignore` leaks. Base `02cfb91` (devshell
source `646fa5b`). **Docs-only lane** — no product code changed; this file is the only
artifact written.

Dedup vs v1 (`docs/security/2026-12-15/`) and the in-flight remediation: the
`docs/security/remediation-2026-12-15/` tree named in the run plan is **not present**
in this base (`docs/security/` contains only `2026-12-15/`), so remediation could not be
cross-checked against a §fixes list; items below are flagged new or "still open" against
the v1 lane notes (`audit/run_2b31f099…/{a,c,d,injection}`) where they overlap.

Severity scale: crit / high / med / low / info. **7 findings: 0 crit, 0 high, 2 med,
5 low.** No secrets appear verbatim in this report (names/masks only).

---

## S-01 (med) — Broker secrets default to plaintext at rest; no secure key-gen helper

**Evidence**
- `crates/kongchi-core/src/config.rs:225,253` — `BrokerConfig.encryption_key_file` is
  `Option<PathBuf>` and defaults to `None`.
- `crates/kongchi/src/broker.rs:2704-2721` (`read_secret_json`) accepts plaintext JSON
  when the file does not start with `KONGCHI-ENC1\n`; `:2723-2760` (`write_secret_json`)
  writes plaintext when `key` is `None`.
- `crates/kongchi/src/commands/broker.rs:13-19` — the only broker crypto CLI verb is
  `encrypt` (`encrypt_file`); there is **no** `keygen`/`generate-key` path.
- `crates/kongchi/src/broker.rs:2681-2702` (`load_key`) accepts any 32-byte hex/base64
  with no minimum-entropy check.

**Attack scenario.** With the default config, provider API credentials, OAuth refresh
tokens, and per-host bearer tokens are stored as plaintext JSON in
`broker-providers.json` / `broker-oauth-cache.json` / `broker-hosts.json` (mode 0600, but
unencrypted). Any local-user read, backup/snapshot, or crash-dump exposure recovers them.
Even when an operator supplies a key, nothing enforces that the key is high-entropy, so a
weak operator-chosen 32-byte value silently protects the secrets.

**Recommended fix.** Auto-generate a 32-byte key file with `OsRng` (mode 0600) on first
broker start when `encryption_key_file` is unset; add a `kongchi broker keygen` helper;
optionally make encryption the default and emit a `tracing::warn!` when running plaintext.
Add a minimum-entropy / non-repeating check in `load_key`.

---

## S-02 (med) — `KongchiConfig::write_if_missing` writes the config world-readable

**Evidence**
- `crates/kongchi-core/src/config.rs:387-397` — `write_if_missing` uses a bare
  `std::fs::write(path, text)` → default perms (typically `0644`, world-readable).
- The richer `KongchiConfig::write` (`config.rs:404-445`) does enforce `0600`
  (atomic temp + rename + `set_permissions`), but `init` calls `write_if_missing`
  (`crates/kongchi/src/commands/init.rs:22-26`), so the initial `kongchi.toml` is `0644`.
- The config can hold secrets: `broker.admin_token` (`config.rs:235`),
  `notify.ntfy_token` (`config.rs:353`), `opencode.password` (`config.rs:52`).
- `RepoConfig::write` (`config.rs:498-503`) also uses a bare `fs::write` (no `0600`);
  `repo.toml` carries the `checks` commands the verifier executes (integrity-sensitive).

**Attack scenario.** On a multi-user host, other local users read `~/.config/kongchi/kongchi.toml`
(and any secrets the operator later places there) because the creation path never sets
restrictive permissions. The two write paths also diverge, so callers that pick
`write_if_missing` silently get weaker perms than `write`.

**Recommended fix.** Make `write_if_missing` reuse the atomic `0600` path in `write()`
(or add `create_dir_all` + `OpenOptions::mode(0o600)` + `set_permissions`). Apply the same
to `RepoConfig::write`.

---

## S-03 (low/med) — `.gitignore` leaks the relative-path fallback; missing secret patterns

**Evidence**
- `crates/kongchi-core/src/paths.rs:17-33` — when `dirs::config_dir()`/`dirs::data_dir()`
  are unavailable (e.g. `HOME` unset, common for service units), `config_dir` falls back to
  the **relative** `.kongchi/config`, `data_dir` to `.kongchi/config/data`, `runtime_dir`
  to `.kongchi/config/data/run`. All broker secret files
  (`broker-hosts.json`, `broker-providers.json`, `broker-oauth-cache.json`, `vapid.json`),
  `kongchi.toml`, and the SQLite DB (`kongchi.db` — password/token hashes, notes) then land
  under `.kongchi/` **inside the repo**.
- `.gitignore` (root) ignores only `.kongchi/worktrees/` (line 7). It does **not** ignore
  `.kongchi/config/`, `.kongchi/data/`, `*.db`, `*.pem`, `*.key`, `*.crt`, `vapid.json`,
  or `control.token`.

**Attack scenario.** An operator runs the daemon without `HOME`; Kongchi writes state under
the repo's `.kongchi/`; `git add .` commits broker keys, the VAPID private key, the
admin/ntfy token config, and the database. Even with absolute default paths, the missing
`*.pem`/`*.key`/`*.crt` patterns mean operator-placed TLS key files (referenced by
`broker.tls_key_file`, `config.rs:229`) can be committed.

**Recommended fix.** Add `.kongchi/config/`, `.kongchi/data/`, `*.db`, `*.pem`, `*.key`,
`*.crt`, `vapid.json`, `control.token` to `.gitignore` (keep `.kongchi/repo.toml`
committable); and/or warn when path discovery falls back to a relative location.

---

## S-04 (low) — Redaction gaps: `ntfy_topic`, URL-path secrets, and a divergent config redactor

**Evidence**
- `crates/kongchi/src/commands/daemon/diagnostics.rs:777-789` (`is_secret_key`) needles =
  `token, secret, password, credential, authorization, key`. `ntfy_topic`
  (`crates/kongchi-core/src/config.rs:346-347`, documented "effectively a password")
  matches **none** of them, yet `/api/v1/diagnostics/config` serializes the whole config
  (`diagnostics.rs:167-183`) through `redact_value`.
- `redact_url_credentials` (`diagnostics.rs:791-823`) strips userinfo and query params but
  never redacts the URL **path**. The ntfy publish URL puts the topic in the path
  (`crates/kongchi/src/commands/daemon/notify.rs:33-51`, `url.path_segments_mut().push(topic)`).
- `crates/kongchi/src/commands/config.rs:101-106` (`is_secret_key`) =
  `key, token, secret, password, authorization` — **`credential` is missing** (diagnostics
  has it), and its `redact_value` (`:81-99`) performs **no** URL-credential redaction, so
  the `kongchi config` display path misses URL-embedded secrets and `credential`-named fields.

**Attack scenario.** The operator's ntfy topic — a bearer-style secret gating
user-attention pushes — is shown in plaintext in diagnostics/CLI output and inside
path-bearing ntfy URLs. An attacker who reads console output or logs subscribes to the
topic and reads or forges notifications. This is the concrete form of the lane-D D-05
"divergent redactors" item (still open in this base), extended to the `credential` needle
and URL-path handling.

**Recommended fix.** Add `topic` (or an explicit `ntfy_topic` rule) to the needle set;
redact secret-shaped path segments (or treat the ntfy topic as secret); unify the three
redactors (`diagnostics.rs`, `commands/config.rs`, `host_config.rs:375-402,924-956`) onto
one needle set + userinfo/query/path handling. `host_config.rs` is currently the most
complete (normalized keys + `looks_like_secret` value prefixes) and is the best base.

---

## S-05 (low) — VAPID private key never encrypted at rest; write→chmod race

**Evidence**
- `crates/kongchi/src/commands/daemon/push.rs:166-171` — `fs::write(&path, raw)` (default
  `0644`) then `set_permissions(0600)`. Between write and chmod, `vapid.json` (P-256
  private key) is world-readable if the parent dir is not private.
- `push.rs:157-160` — `load_or_create_keypair` does `create_dir_all(parent)` but never sets
  the parent to `0700`; it relies on `Paths::ensure()` having run first.
- Unlike broker secrets, the VAPID key has **no** encryption support (no
  `encryption_key_file` path in `push.rs`).

**Attack scenario.** If the VAPID keypair is generated before `ensure()`, or `config_dir`
is a shared directory, the private key is briefly world-readable. On backup/snapshot
exposure the unencrypted VAPID private key is recoverable, allowing push-notification
spoofing. Overlaps lane-D D-04 (perms race + load-path never enforcing `0600`, still open);
the "never encrypted" angle is new.

**Recommended fix.** Create with `0600` from the start (atomic temp + rename, as in
`broker.rs:2723-2760`); ensure the parent `config_dir` is `0700` before writing; optionally
encrypt `vapid.json` with the broker key when available; enforce `0600` on the load path.

---

## S-06 (low) — `Paths::ensure()` omits `runtime_dir` from the 0700 loop

**Evidence**
- `crates/kongchi-core/src/paths.rs:44-51` — the `ensure()` loop covers `config_dir`,
  `data_dir`, `cache_dir` but **not** `runtime_dir`. `runtime_dir` holds `control.token`
  (the local-console auth token).
- Currently only `write_control_token` (`crates/kongchi/src/commands/daemon/auth.rs:565-590`)
  creates/tightens `runtime_dir` to `0700`, so it is protected in practice — but any future
  runtime file written via the `ensure()` path alone would land in a default-perms (`0755`)
  directory.

**Attack scenario / impact.** Latent inconsistency in the permission guarantee for runtime
state. The `control.token` file itself is `0600`, so token *content* is safe, but directory
listing/naming leaks under a `0755` runtime dir.

**Recommended fix.** Add `runtime_dir` to the `ensure()` loop (`create_dir_all` + `0700`).

---

## S-07 (low) — Broker Unix-socket and managed-host-port bind→configure races

**Evidence**
- `crates/kongchi/src/broker.rs:499-503` — `UnixListener::bind(&path)` creates the socket
  with default perms (Linux: `0777 & ~umask`), **then** `set_permissions(0600)`. If the
  operator points `broker.bind` at a Unix socket in a shared directory (e.g. `/tmp`) under a
  permissive umask, other users can connect during the bind→chmod window. (A socket inside
  the `0700` `config_dir` is protected by the parent dir.)
- `crates/kongchi/src/commands/managed_host.rs` `free_port()` binds `127.0.0.1:0`, reads the
  port, **drops** the listener, and the opencode host later binds that port — another local
  process can hijack it in the interim (host spoofing / traffic interception). Port
  assignment is arguably lane-1 (daemon-surface) but is part of host provisioning.

**Recommended fix.** For the socket, set perms at creation (`OpenOptions` mode) or default
into a `0700` dir; for the port, hold the listener or pass the fd to the child / use a
retry-with-`SO_REUSEPORT` strategy.

---

## Verified clean (no finding)

- **Key-generation entropy**: control token = 2×UUIDv4 ≈ 244 bits
  (`auth.rs:549-551` `random_token`); session = SHA-256 of 2×UUIDv4 (`auth.rs:535-539`
  `token_hash`); host/MCP tokens = UUIDv4 simple ≈ 122 bits (`broker.rs:221,248`,
  `daemon.rs:191`); VAPID P-256 scalar via `p256` (`push.rs`). All high-entropy, OsRng/uuid.
- **Password hashing**: Argon2 default + UUIDv4 salt (`auth.rs:592-604` `hash_password`).
- **Broker secret files**: atomic temp + rename + `0600` (`broker.rs:2723-2760`);
  `ensure_private_file` enforces no group/other bits (`:2779-2792`); AES-256-GCM with a
  random nonce (`:2762-2777`).
- **Managed-host env**: `env_clear()` + minimal env set (`managed_host.rs:185-198`); host
  config carries the broker host token + MCP bearer, **not** raw provider API keys
  (`broker.rs:1010-1032` `host_config_value`; `host.rs:80-118` `apply_providers` maps
  `baseURL`→broker proxy, `apiKey`→host token); written `0600` (`managed_host.rs:265-279`
  `write_private`).
- **Sandbox env handling**: true allowlist (`run.rs:599-616` `allow_extra_env_key`) +
  path sanitization (`:630-695` `sanitize_extra_env`); env file must be outside the
  worktree, ≤256 KiB, a regular file (`:697-825` `load_extra_env`).
- **ntfy token**: used via `bearer_auth`, never logged (`notify.rs:129-151`).
- **Broker request history**: metadata only — no tokens, bodies, headers, or query strings
  (`broker.rs:414-437` `BrokerRequestRecord`; `diagnostics.rs:256-279`).

---

## Verification method (recorded, not claimed as test runs)

Sandbox seccomp blocks `cargo`/`rustc`/`nix-build`/`node` (per run playbook), so no builds
or tests were run. Analysis was structural (grep/sed/code reading). Representative commands
and what they confirmed:

- `grep -n "encryption_key_file\|load_key\|write_secret_json\|read_secret_json" crates/kongchi/src/broker.rs crates/kongchi-core/src/config.rs`
  → confirmed `encryption_key_file` defaults `None` and the plaintext/encrypted branches.
- `sed -n '360,510p' crates/kongchi-core/src/config.rs`
  → confirmed `write_if_missing` uses bare `fs::write` (no `0600`) vs `write`'s atomic `0600`.
- `grep -n "for dir in\|set_permissions(dir\|runtime_dir" crates/kongchi-core/src/paths.rs`
  → confirmed `ensure()` loop omits `runtime_dir`.
- `sed -n '750,830p' crates/kongchi/src/commands/daemon/diagnostics.rs` and
  `sed -n '75,130p' crates/kongchi/src/commands/config.rs`
  → confirmed the two redactor needle sets diverge (`credential` missing in config.rs;
  no URL redaction there) and that URL-path secrets are untouched.
- `sed -n '33,52p' crates/kongchi/src/commands/daemon/notify.rs`
  → confirmed the ntfy topic is pushed into the URL path.
- `sed -n '116,177p' crates/kongchi/src/commands/daemon/push.rs`
  → confirmed VAPID write→chmod and no encryption support.
- `sed -n '490,505p' crates/kongchi/src/broker.rs`
  → confirmed the Unix-socket bind→`set_permissions(0600)` sequence.
- `cat .gitignore` → confirmed only `.kongchi/worktrees/` is ignored; no secret patterns.

No live probes were required; all findings are static/code-path evidence.