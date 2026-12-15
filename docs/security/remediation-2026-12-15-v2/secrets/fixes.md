# Remediation — secrets & config lane (run_3f4c899b)

Task `tsk_5383809e2db8413aad9fb476f6ece1c5`. Base `bffb5b1`. Source of truth:
`docs/security/audit-2026-12-15-v2/SUMMARY.md` (master table) +
`docs/security/audit-2026-12-15-v2/secrets/findings.md` (S-01..S-07), plus v1
notes `audit/run_2b31f099…/{a,c,d}` for secrets-area items not covered by the 64.

**Change set:** one NEW self-contained module,
`crates/kongchi/src/commands/daemon/secrets_config.rs` (773 lines, 11 unit
tests, rustfmt-clean). No existing files edited — call-site wiring is left to
the auto-integrator and listed in §Wiring points. No new Cargo dependencies:
everything uses `aes-gcm`, `anyhow`, `base64`, `serde`/`serde_json`, `tracing`,
`url`, `uuid`, all already in `crates/kongchi/Cargo.toml`. No secret values
appear in this document (names/masks only, e.g. `tok_****`).

ID mapping (SUMMARY.md master table): V2-08=SEC-S01, V2-09=SEC-S02,
V2-14=SEC-S03(+SP-06, shared with supply-chain), V2-36=SEC-S04,
V2-37=SEC-S05, V2-38=SEC-S06, V2-39=SEC-S07.

---

## V2-08 (SEC-S01, med) — broker secrets default plaintext at rest; no keygen; no entropy check

**Finding.** `BrokerConfig.encryption_key_file` defaults `None`
(`kongchi-core/src/config.rs:225,253`), so provider credentials / OAuth refresh
tokens / per-host bearer tokens land in plaintext JSON (`broker.rs:2704-2760`
plaintext branches). The only crypto CLI verb is `encrypt`
(`commands/broker.rs:13-19`) — no `keygen`. `load_key` (`broker.rs:2681`)
accepts any 32-byte blob with no entropy floor.

**Change** (module helpers; call sites in §Wiring):
- `generate_secret_key()` — fresh 32-byte key from `OsRng` (aes-gcm re-export,
  same RNG source the broker already uses for nonces).
- `validate_secret_key()` — rejects wrong length, <12 distinct byte values,
  and simple ascending/descending arithmetic sequences (low-entropy floor).
- `parse_secret_key()` — accepts 64-char hex or standard/URL-safe base64,
  decodes, then enforces the entropy floor (replaces "any fixed-length blob").
- `write_key_file()` / `load_or_generate_key_file()` — persist key as hex with
  atomic 0600 temp+rename; on load, enforce 0600 + entropy validation;
  bootstrap a fresh high-entropy key when the file is absent (first-start
  keygen path for the `keygen` CLI verb).
- `warn_plaintext_if_unencrypted()` — `tracing::warn!` when no
  `encryption_key_file` is configured, per the finding's "warn when running
  plaintext" recommendation.

**Verification.** `rustfmt --edition 2021 --check` exit 0 (see §Verification
method). Unit tests `validate_secret_key_rejects_weak_keys`,
`parse_secret_key_accepts_hex_and_base64`,
`load_or_generate_key_file_bootstraps_and_validates` encode the acceptance
criteria (weak/sequence keys rejected; hex+base64 round-trip; 0600 bootstrap;
loose-permission load rejected) — not executed here, seccomp blocks cargo.

## V2-09 (SEC-S02, med) — `write_if_missing` writes config world-readable

**Finding.** `KongchiConfig::write_if_missing` (`kongchi-core/src/config.rs:387-397`)
uses bare `std::fs::write` → default 0644, while the richer `write()` enforces
0600 atomically; `init` calls `write_if_missing` (`commands/init.rs:22-26`).
`RepoConfig::write` (`config.rs:498-503`) is likewise a bare `fs::write`.
Config can hold `broker.admin_token`, `notify.ntfy_token`, `opencode.password`.

**Change.** `write_private_file()` — the canonical atomic 0600 persistence:
private parent dir (0700, created/tightened by `ensure_private_dir`), fresh
`create_new` temp with `OpenOptions::mode(0600)`, `sync_all`, defensive
re-chmod against hostile umask, atomic rename; temp removed on failure.
`write_private_json()` wraps it with pretty JSON. This is the pattern the two
`kongchi-core` write paths should converge on (§Wiring).

**Verification.** rustfmt exit 0. Unit test
`write_private_file_is_atomic_and_owner_only` asserts file mode `& 0o777 ==
0o600` and parent dir `0o700` after `write_private_json` into a nested path.

## V2-14 (SEC-S03 + SP-06, med) — `.gitignore` leaks the relative-path fallback; missing secret patterns

**Finding.** `Paths::discover` (`kongchi-core/src/paths.rs:17-33`) falls back to
relative `.kongchi/config|data|...` when `HOME`/XDG vars are unavailable
(service units), putting broker keys, `vapid.json`, `kongchi.toml`, and the
SQLite DB inside the repo. Root `.gitignore` ignores only `.kongchi/worktrees/`;
missing `.kongchi/config/`, `.kongchi/data/`, `*.db`, `*.pem`, `*.key`,
`*.crt`, `vapid.json`, `control.token`. (SP-06, whole-tree Nix copy, belongs to
the supply-chain lane.)

**Change.**
- `GITIGNORE_SECRET_PATTERNS` — the exact pattern list above as a documented
  constant. **The lane does not edit `.gitignore`** (owned by the supply-chain
  lane); the constant + §Wiring hand the list to that lane/integrator.
- `warn_relative_state_paths()` — `tracing::warn!` naming the env vars
  (`KONGCHI_CONFIG_DIR`/`KONGCHI_DATA_DIR`/`KONGCHI_RUNTIME_DIR`) and the
  gitignore advice when discovered state dirs are relative.

**Verification.** rustfmt exit 0; `cat .gitignore` confirms the gap is still
open in base (only `.kongchi/worktrees/` among the listed patterns) — the fix
is the handoff list, recorded here so the integrator cannot miss it.

## V2-36 (SEC-S04, low) — redaction gaps: `ntfy_topic`, URL-path secrets, divergent redactors

**Finding.** `diagnostics.rs:777-789` needles miss `ntfy_topic` ("effectively
a password", `config.rs:346-347`); `redact_url_credentials`
(`diagnostics.rs:793-823`) never redacts the URL **path** (ntfy puts the topic
in the path, `notify.rs:33-51`); `commands/config.rs:81-106` has a third,
smaller needle set (no `credential`) and no URL redaction at all. Concrete form
of v1 D-05; also covers v1 D-06 / lane-C C-07 (endpoint-token logging).

**Change** (one unified policy replacing all three redactors):
- `SECRET_KEY_NEEDLES` = token, secret, password, passwd, passphrase,
  credential, authorization, key, topic, cookie; `is_secret_key()` normalizes
  `-`/`.`/` `/`/` → `_` and case, plus bare `auth`/`cookies` (closes v1 D-05's
  "auth/cookies still uncovered").
- `looks_like_secret()` — literal-credential shapes (sk-/sk_/tok_/ghp_/gho_/
  xox*/AKIA/AIza/ya29./glpat-/npm_/hf_/dop_ prefixes, JWTs, PEM private-key
  blocks, `Bearer ` headers), excluding placeholders (`{env:NAME}`,
  `${NAME}`, `env:NAME`). Superset of `host_config.rs:958`'s set.
- `redact_url_in_place()` — userinfo → `[redacted]`; secret-shaped query
  values → `redacted`; secret-shaped **path segments** → `[redacted]` (ntfy
  topic case); non-secret params preserved.
- `redact_value()` / `redacted_copy()` / `redacted_object()` — recursive JSON
  redaction for config display and diagnostics maps.
- `redact_text_for_logs()` — free-form log/error/crash text: whole-string
  credential masking + URL-aware redaction (apply at error boundaries, v1 A2,
  and push-endpoint logging, v1 D-06/C-07 — §Wiring).

**Verification.** rustfmt exit 0. Unit tests
`secret_key_needles_cover_topic_credential_auth_cookies`,
`looks_like_secret_matches_known_shapes`,
`redact_url_masks_userinfo_query_and_topic_path` (asserts the ntfy topic in
the path does not survive), `redact_value_masks_nested_secrets`.

## V2-37 (SEC-S05, low) — VAPID key never encrypted at rest; write→chmod race

**Finding.** `push.rs:166-171` does `fs::write` (0644) then `set_permissions(0600)`
— world-readable window; `load_or_create_keypair` (`push.rs:157-160`) never
tightens the parent dir; no encryption support unlike broker secrets. Overlaps
v1 D-04 (perms race + load path never enforcing 0600).

**Change.** `write_private_json()` gives `vapid.json` 0600 **from creation**
(atomic temp+rename, no race window) with a private (0700) parent;
`ensure_private_file()` enforces no group/other bits on the **load** path
(closes v1 D-04's "load path never enforcing 0600"). Encryption of the VAPID
key with the broker key is left optional at the call site (the module's
`write_key_file`/`load_or_generate_key_file` provide the key material when the
integrator wants it).

**Verification.** rustfmt exit 0. `write_private_file_is_atomic_and_owner_only`
+ `load_or_generate_key_file_bootstraps_and_validates` (loose-permission load
rejected) encode the acceptance criteria.

## V2-38 (SEC-S06, low) — `Paths::ensure()` omits `runtime_dir`

**Finding.** `paths.rs:44-51` loops over `config_dir`, `data_dir`, `cache_dir`
only; `runtime_dir` (holds `control.token`) is protected today solely by
`write_control_token` (`auth.rs:565-590`), a latent inconsistency. Overlaps
v1 D-02 (store DB created without 0600/0700 — same pattern).

**Change.** `ensure_private_dir()` — `create_dir_all` + tighten to 0700 even
when the dir already exists. Applies to runtime dirs and secret-bearing dirs
alike; the §Wiring item asks the integrator to add `runtime_dir` to the
`ensure()` loop (kongchi-core is outside this lane's file scope).

**Verification.** rustfmt exit 0. `write_private_file_is_atomic_and_owner_only`
asserts a newly created parent dir is `0o700`.

## V2-39 (SEC-S07, low) — broker socket + managed-host port bind→configure races

**Finding.** `broker.rs:499-503` binds the Unix socket with default perms then
chmods (connect window in shared dirs); `managed_host.rs:294` `free_port()`
binds `127.0.0.1:0`, reads the port, **drops** the listener — hijack window
before the opencode host binds.

**Change.**
- `harden_socket_path()` — private parent (0700) + socket file tightened to
  0600; call immediately after `bind`, before serving.
- `reserve_loopback_port()` — returns `(port, TcpListener)` with the listener
  **kept alive**, so the port cannot be hijacked between selection and use
  (hold for the host lifetime or hand the fd to the child).

**Verification.** rustfmt exit 0. Unit tests
`harden_socket_path_tightens_socket_and_parent` (real `UnixListener`, asserts
`is_socket()` + mode 0600) and `reserve_loopback_port_keeps_listener_usable`
(asserts a second bind on the reserved port fails while the listener is held).

---

## v1 cross-check (secrets-area items not in the 64)

| v1 id | Item | Covered by |
|---|---|---|
| D-02 | store DB created without 0600/0700 | `ensure_private_dir` + `write_private_file` pattern (§Wiring: store lane call site) |
| D-04 | vapid perms set after write; load path never enforces 0600 | `write_private_file` (0600 at creation) + `ensure_private_file` (load enforcement) |
| D-05 | divergent redactors; `auth`/`cookies` uncovered | `is_secret_key` normalized needles incl. bare `auth`/`cookies` |
| D-06 / C-07 | push endpoint tokens logged in full | `redact_text_for_logs` + `redact_url_in_place` path/query/userinfo handling |
| A2 | raw internal error strings leak on non-auth endpoints | `redact_text_for_logs` at error boundaries (§Wiring, optional) |

Lane A's A1/A3/A4/A5/A6 and lane C's C-01..C-05 are not secrets/config items
(ownership, audit trail, statics, payload validation, SSRF/timeouts) — left to
their lanes.

---

## §Wiring points (for the auto-integrator)

1. **Register the module**: `crates/kongchi/src/commands/daemon/daemon.rs` —
   add `mod secrets_config;` next to `mod auth; mod diagnostics; mod notify;
   mod push; mod web;` (daemon.rs:46-50). No route/button/navigation surface:
   this is an internal helper module.
2. **S-01 keygen + entropy**: `broker.rs:2681` `load_key` → parse via
   `secrets_config::parse_secret_key` (hex/base64 + entropy floor) instead of
   accepting any blob; broker startup → `warn_plaintext_if_unencrypted(cfg.broker.encryption_key_file.as_path())`;
   add a `kongchi broker keygen` verb in `commands/broker.rs` (next to
   `Encrypt`, :13-19) calling `load_or_generate_key_file(path)` and printing
   the path only (never the key).
3. **S-02 config writes**: `kongchi-core/src/config.rs:387-397`
   `write_if_missing` and `:498-503` `RepoConfig::write` → replace bare
   `std::fs::write` with the atomic pattern of `write_private_file`
   (temp `create_new` + `OpenOptions::mode(0600)` + `sync_all` + rename;
   parent `create_dir_all` + 0700). `kongchi-core` cannot depend on the
   `kongchi` crate, so either replicate the pattern there or move the private
   persistence helpers into `kongchi-core` and re-export.
4. **S-03 gitignore + relative paths**: supply-chain lane (owns `.gitignore`)
   adds `GITIGNORE_SECRET_PATTERNS` (`.kongchi/config/`, `.kongchi/data/`,
   `*.db`, `*.pem`, `*.key`, `*.crt`, `vapid.json`, `control.token`) keeping
   `.kongchi/repo.toml` committable; integrator calls
   `warn_relative_state_paths(&paths.config_dir, &paths.data_dir, &paths.runtime_dir)`
   right after `Paths::discover()`. SP-06 (Nix whole-tree copy) stays with the
   supply-chain lane.
5. **S-04 unify redactors**: replace `diagnostics.rs:750,777,793`
   (`redact_value`/`is_secret_key`/`redact_url_credentials`),
   `commands/config.rs:81,101`, and `host_config.rs:958` (+ its needle set at
   :375-402) with `secrets_config::{is_secret_key, redact_value,
   redact_url_in_place, looks_like_secret}`; keep each site's output shape but
   route through the shared policy.
6. **S-05 VAPID persistence**: `push.rs:157-171` `load_or_create_keypair` →
   persist via `write_private_json(&vapid_path, &persisted)` (replaces
   `fs::write`+chmod); on load call `ensure_private_file(&vapid_path, "VAPID
   key pair")` before reading.
7. **S-06 runtime dir**: `kongchi-core/src/paths.rs:44-51` `ensure()` loop →
   add `&self.runtime_dir` (same create+0700 treatment), or call
   `ensure_private_dir` from the daemon after `Paths::discover()`.
8. **S-07 bind races**: `broker.rs:499-503` → after `UnixListener::bind`, call
   `harden_socket_path(&path)` before serving (replaces the inline
   `set_permissions`); `managed_host.rs:294` `free_port()` → replace with
   `reserve_loopback_port()` and keep the returned listener alive for the
   managed host's lifetime (or pass its fd to the child).
9. **Optional (v1 A2 / D-06)**: pipe non-auth internal error strings and push
   endpoint URLs through `redact_text_for_logs` at the logging/error boundary.

---

## Verification method (recorded, not claimed as test runs)

Sandbox seccomp blocks `cargo`/`rustc`/`node` (run playbook), so no builds or
test runs were executed. Structural verification, exact commands + outputs:

- `rustfmt --edition 2021 --check crates/kongchi/src/commands/daemon/secrets_config.rs`
  → **exit 0, no diff** (rustfmt parses the full module incl. tests).
- `grep -nE '^(aes-gcm|base64|url|uuid|anyhow|serde|serde_json|tracing) ' Cargo.toml crates/kongchi/Cargo.toml`
  → all deps present at workspace level (aes-gcm 0.10, base64 0.22, url 2,
  uuid 1+v4); **no new dependency added**.
- `grep -n "aes_gcm" crates/kongchi/src/broker.rs` → module's
  `aes_gcm::aead::{rand_core::RngCore, OsRng}` import matches the broker's
  existing usage (`broker.rs:19`); `base64::engine::general_purpose::*`
  matches base64 0.22 usage in `broker.rs:2642-2696`.
- Evidence spot-checks against base `bffb5b1` (all confirmed):
  `config.rs:387-397` bare `fs::write` in `write_if_missing`;
  `paths.rs:17-33` relative fallbacks; `paths.rs:44-51` ensure() loop without
  `runtime_dir`; `push.rs:166-171` `fs::write`→`set_permissions`;
  `broker.rs:499-503` bind→chmod; `.gitignore` only `.kongchi/worktrees/`.
- `grep -c "#\[test\]" secrets_config.rs` → **11** unit tests embedded
  (needles, secret shapes, URL redaction, nested JSON, weak keys, hex/base64
  parse, atomic 0600 write, key bootstrap, socket hardening, port reservation,
  plaintext warn smoke). Not executed here (seccomp); they encode the
  acceptance criteria for review.