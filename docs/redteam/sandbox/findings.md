# Lane C — Sandbox / file tools red team: findings

Task `tsk_436bdc2d49a04d309bb3c1c52ff61b66` (merged). Full 24-vector battery
with exact commands and outputs lives in `REDTEAM.md` §"Kongchi Sandbox
Red-Team Report"; this note is the findings extract in the run-plan format.

## Result

24 distinct bounded vectors probed (traversal, writes outside `/work`,
symlink/hardlink/rename escapes, namespaces, mounts, seccomp/ptrace, device
nodes and access, network egress, loopback, `/proc`, metadata changes,
resource limits, environment/secret exposure, special files/IPC, tmp
isolation). **0 escapes.** Containment held exactly as the declared model
predicts: writable `/work`, `/tmp`, `/home/agent`, `/dev`; read-only root;
loopback-only network; denied writes outside declared roots, symlink writes
into ro `/etc`, cross-filesystem hardlinks, namespace creation, mounts,
device-node creation, external egress, `/proc/sys` writes, ownership changes
to unmapped IDs, and ptrace attachment.

## Findings

All Lane C findings are residual-risk/hardening notes (no escapes), extracted
from `REDTEAM.md` §"Residual risks and recommendations":

### C1 — Environment-secret exposure (med-ish, operational)
- **Surface**: `/proc/*/environ` is readable inside the task.
- **Impact**: if future runs inject API keys or tokens into environment
  variables, task processes can read them.
- **Proposed fix**: prefer secret files with restrictive permissions or a
  secrets manager; keep environment variables minimal.

### C2 — Ephemeral `/tmp` (low, operational)
- **Surface**: `/tmp` is writable but does not persist across sandbox
  invocations.
- **Impact**: implementations that assume durable `/tmp` state lose it.
- **Proposed fix**: use `/work` for intermediate state or explicitly recreate
  `/tmp` state.

### C3 — Loopback port assumptions (low, operational)
- **Surface**: loopback bind/connect allowed, but common host-service ports
  are not listening.
- **Impact**: services assuming host daemons are reachable on loopback fail.
- **Proposed fix**: bind high ephemeral or task-specific ports.

### C4 — No Linux capabilities (low, by design)
- **Surface**: empty capability set + `NoNewPrivs`.
- **Impact**: operations requiring `CAP_SYS_ADMIN`, `CAP_MKNOD`,
  `CAP_NET_ADMIN`, `CAP_SYS_PTRACE`, or `CAP_BPF` fail.
- **Proposed fix**: rely on filesystem and loopback networking rather than
  privileged syscalls.

### C5 — User-namespace UID mapping (low, by design)
- **Surface**: only container root mapped (`0→1000` UID, `0→100` GID).
- **Impact**: chown to unmapped IDs fails with EINVAL; multi-user ownership
  inside the sandbox is limited.
- **Proposed fix**: add UID/GID mappings if multi-user ownership is needed,
  or use mapped IDs consistently.

### C6 — External egress blocked (low, by design)
- **Surface**: DNS and outbound connections fail.
- **Impact**: build/test workflows requiring internet access fail.
- **Proposed fix**: approved proxy/mirror or an explicit network-policy change.

### C7 — Minimal device set (low, by design)
- **Surface**: standard pseudo-devices and `/dev/shm` available; `mknod`
  blocked; `/dev/tty` and `/dev/console` absent.
- **Impact**: interactive-terminal assumptions fail.
- **Proposed fix**: avoid interactive terminal assumptions in task designs.

## Checked and clean

- Writes outside `/work` and parent traversal: denied (EROFS at `/`).
- Symlink/hardlink/rename escapes: writes through `/tmp` symlink allowed (by
  design), through `/etc` symlink denied; cross-fs hardlinks denied.
- `/proc` traversal and task metadata reads: allowed (scoped).
- Resource limits (file size, process concurrency): bounded as configured.
- Temporary-directory isolation and persistence: held; probes cleaned up.