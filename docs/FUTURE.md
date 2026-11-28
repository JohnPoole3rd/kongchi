# Future work

These are deliberate follow-ups, not current guarantees.

## 1. Remove the NixOS requirement from the sandbox (deferred)

**Decision:** Kongchi is NixOS-only for now. This section records the design
space if that changes; it is not active work.

The current launcher builds the sandbox system view from `/nix/store` and
`/run/current-system`, then copies the small NixOS symlinks (`/bin/sh`,
`/usr/bin/env`, `/lib64/ld-linux...`) into the disposable root. That is safe
because the Nix store is already immutable and read-only. Hosts without a Nix
store are rejected by `kongchi doctor` and by `kongchi-sandbox run` rather than
binding writable host directories.

To support a generic Linux host we need a read-only base tree that does not
depend on Nix. Candidate designs:

1. **Read-only bind mounts of the host system tree.** Bind `/usr`, `/bin`,
   `/lib`, `/lib64`, and `/etc` and force `MOUNT_ATTR_RDONLY` with
   `mount_setattr(2)`, or use an unprivileged overlay whose lower layers are the
   host paths. This must be verified to work in the target user namespace; the
   old `MS_REMOUNT|MS_BIND|MS_RDONLY` path returned `EPERM` on the development
   host.
2. **A pinned rootfs image.** Ship or build a minimal root filesystem (shell,
   coreutils, libc, language runtimes) and mount it read-only as the lower
   layer. This is still an OS-level sandbox, not a container runtime: no
   container manager, image registry, or VM is involved.
3. **OverlayFS with a disposable upper layer.** Read-only lower layers provide
   the toolchain; a per-run writable upper layer is discarded on exit.

Requirements for any replacement:

- Never bind a writable host path into the sandbox except the task worktree.
- Keep the fail-closed behavior: if the base tree or either confinement layer
  cannot be established, do not execute the command.
- Detect the host layout in `kongchi doctor` and report which base is used.
- Toolchains must be present in the read-only base. Nix currently supplies
  them; a rootfs image must expose the same commands (`bash`, `git`, `node`,
  `cargo`, etc.).
- Re-run the red-team suite against every new base layout, including host-file
  reads, writes outside `/work`, symlink/hardlink escapes, and namespace
  syscalls.

The Nix dependency is a current implementation choice, not part of the Kongchi
security model.

## 2. Central provider key / OAuth broker

Today `kongchi host config --auth-from-default` exports credentials from the
trusted default OpenCode profile with `opencode auth export`, imports them into
the dedicated host with `opencode auth import --standalone`, and deletes the
temporary export. Credentials therefore live in each host profile.

**Decision:** the broker is a local part of Kongchi that handles requests from
all OpenCode instances. See [`docs/DECISIONS.md`](DECISIONS.md).

**Implemented:** provider API proxy at `/proxy/<provider>` with bearer,
`x-api-key`, generic OAuth2, and OpenAI OAuth (Codex client, rotated refresh
tokens, account ID, required headers); per-host provider/model policy with
fail-closed model parsing; enable/disable/rotate host tokens; provider
allowlist updates; admin CLI; per-request audit; per-host and per-provider rate
limits; optional AES-256-GCM encryption; built-in TLS, optional client-
certificate mTLS, and Unix-socket transport; single-flight OAuth refresh;
header/method/path hardening; streaming; host
config writes `baseURL` overrides instead of importing provider keys.

**Still open:** OpenCode host runtime mTLS (the broker supports it; the
provider transport needs a local TLS proxy), a live OpenAI OAuth test, and
continuous broker fuzzing.

**Out of scope by decision:** Copilot OAuth, OS-keyring storage, and
provider-specific OAuth adapters other than OpenAI.

Design goals:

- A broker process owns provider API keys and OAuth refresh tokens.
- Hosts authenticate to the broker (Unix socket or local mTLS) and receive
  short-lived, host-scoped credentials or a local proxy endpoint.
- Agents never see provider credentials; they only talk to their OpenCode
  host.
- Credentials are rotated and auditable. A compromised host can be revoked
  without re-keying every provider.
- OAuth refresh happens in the broker, not in every host profile.
- The broker records which host/run/task used which provider identity.

Migration:

- Add `--broker-url` (and broker client config) to `kongchi host config`.
- Keep `--auth-from-default` only as a development fallback until the broker
  is available.
- Remove credential-copying from the host generator once the broker path is
  proven.
- Document offline behavior: hosts without broker access should fail closed
  rather than silently falling back to stale credentials.

Tests:

- Host isolation, policy denial, audit secrecy, live host/provider mutation, OAuth refresh,
  path/header/method hardening, and the live host-through-broker path are
  covered in `docs/BROKER.md` and the broker test suite.
- Audit records carry host, provider, model, status, and latency. Run/task
  identity is not in the broker audit because the proxy only knows the host;
  the controller's host assignment remains the correlation source.

## 3. Per-run resource limits

Rlimits cap file descriptors, core dumps, process count, individual file size,
and address space (4 GiB). The launcher also creates a child cgroup with
optional memory/pids/CPU limits, plus `memory.oom.group` and `cgroup.kill`. The
cgroup path is entirely optional and skips cleanly when controllers are not
delegated; `kongchi doctor` reports the reason.

Still missing:

- A real per-run disk quota. `scheduler.max_worktree_bytes` now blocks a task
  when its worktree grows past the configured size. The monitor measures it
  every `worktree_check_secs` (default 5 seconds, floor 2) and again before
  submission, but this is detection, not an enforced quota: the agent can
  overshoot between checks. A btrfs qgroup or a quota-aware host-side guard is
  still the right fix for a hard limit; both require root at setup.
- A delegated cgroup on a test host to exercise the applied path end to end
  (memory OOM, `pids.max` fork storm, `cgroup.kill` on a `setsid` child). The
  unit tests cover limit application against a fake cgroup tree; the
  dependency-free default remains rlimits.
- A bounded fork-storm and disk-fill test once a quota path exists.

## 4. Seccomp allowlist (deferred)

**Decision:** the denylist remains the chosen default. The allowlist is
opt-in/experimental (`KONGCHI_SECCOMP_ALLOWLIST=1`) and is not on the path to
becoming the default without a new decision.

It has been validated against bash, coreutils, perl, find, sed, and the
red-team suite. If it is ever promoted, the remaining work is to validate and
extend it for Node, Rust/cargo, git, and common build systems, add an audit
mode that logs denied syscalls, and keep the denylist as a backstop.

## 5. Landlock metadata gaps and read-only file integrity

Landlock does not mediate `chmod`, `chown`, or timestamp changes. The root is
now remounted read-only and the `.git` guard is a read-only bind, so system
paths fail with `EROFS`. The worktree itself remains writable by design.

Remaining work: if any additional host path is ever mounted read-write, add an
integrity check or an immutable copy so metadata changes cannot create a
write-through channel. Consider a host-side policy that rejects setuid or
capability-bearing artifacts before they are consumed.

## 6. Live inter-agent message delivery (optional)

Messaging is durable today. Messages are stored in `agent_messages`, exposed
through `message_send` / `message_inbox` / `message_ack`, and unread messages
are included in the next implementer prompt. Reviewer prompts do not include
the unread-message block. A running session is not interrupted with a live
wakeup.

If live delivery is needed later, the scheduler can deliver pending messages to
an idle session through the OpenCode prompt queue, with explicit delivery
receipts and backoff. That should be added with rate limits and a policy for
when an agent may be interrupted.
