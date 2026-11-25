# Future work

These are deliberate follow-ups, not current guarantees.

## 1. Remove the NixOS requirement from the sandbox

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

The broker should become the only component that holds long-lived provider
credentials.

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

- Issue, refresh, and revoke credentials.
- A host cannot read another host's credentials.
- Audit records contain host/run/task identity but never secret values.
- Broker outage produces a clear host startup error, not a partial launch.
- Red-team tasks cannot reach the broker from inside the sandbox.

## 3. Per-run resource limits

Rlimits cap file descriptors, core dumps, process count, and individual file
size, but the task worktree is not size-limited. A red-team run showed that a
cross-device `mv` from `/nix/store` degrades to a copy and can consume worktree
disk space. A malicious task could also use CPU or memory aggressively within
the process limit.

Add cgroup v2 limits for CPU bandwidth, memory, pids, and I/O, and a per-run
disk budget for the worktree. Keep the sandbox usable for builds with a
configurable limit and report the limit in the attestation. Test with a
disk-fill attempt, a memory-pressure attempt, and a bounded fork storm.

## 4. Seccomp allowlist

The current filter is a denylist with a default allow. It covers the known
namespace, mount, keyring, BPF, ptrace, perf, io_uring, module, clock, and
resource-control surfaces, but a future kernel syscall would pass through
untouched. Build an allowlist from the syscalls the task toolchains actually
need (bash, git, Node, Rust, …), start in audit mode, and keep the denylist as
a backstop. This is the highest-leverage remaining sandbox hardening item.

## 5. Landlock metadata gaps and read-only file integrity

Landlock does not mediate `chmod`, `chown`, or timestamp changes. The current
sandbox only exposes host paths read-only, so these operations hit disposable
copies and read-only mounts. If a read-write host path is added later, add an
integrity check or make the read-only copy immutable so metadata changes cannot
create a write-through channel.

## 6. Live inter-agent message delivery (optional)

Messaging is durable today. Messages are stored in `agent_messages`, exposed
through `message_send` / `message_inbox` / `message_ack`, and unread messages
are included in the next implementer or reviewer prompt. A running session is
not interrupted with a live wakeup.

If live delivery is needed later, the scheduler can deliver pending messages to
an idle session through the OpenCode prompt queue, with explicit delivery
receipts and backoff. That should be added with rate limits and a policy for
when an agent may be interrupted.
