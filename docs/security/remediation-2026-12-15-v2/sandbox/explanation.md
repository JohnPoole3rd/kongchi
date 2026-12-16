# Sandbox lane — plain-English explanations (remediation-2026-12-15-v2)

For John's review. One entry per audit finding in the sandbox-isolation area:
what it is, why it matters, how it was fixed. Finding ids are the v2 audit's
master ids (V2-29…V2-35, V2-58, V2-59); the audit's own lane file calls them
SBX-S01…S09.

---

## V2-29 — The sandbox forgot the old "umount" command (low)

**What it is.** The sandbox has a security filter (seccomp) that forbids
programs inside it from certain kernel actions, like changing mounts. The
filter blocked the modern "mount" and "umount2" commands, but missed the
older, legacy "umount" command that still exists on 64-bit Intel/AMD
machines.

**Why it matters.** A program inside the sandbox could give itself extra
powers, then use the forgotten legacy command to tear down its own sandbox
mounts (the work folder, temp folder, etc.). It couldn't escape to the host,
but it could run against a different, less-isolated view of the filesystem —
the "mounts are locked down" guarantee had a hole.

**How it was fixed.** The legacy `umount` command was added to the blocked
list, right next to the modern ones (only on architectures that have it —
ARM chips don't). While in the same file, thread-creation via the newer
`clone3` command was softened to "not available" (instead of "denied"), so
runtimes like Node.js fall back to the older, still-filtered `clone` command
instead of crashing — this also closes the older v1 audit's "node crashes"
finding.

## V2-30 — Kernel detail files were readable inside the sandbox (low)

**What it is.** Linux exposes system information through `/proc` files:
memory size, CPU layout, PCI devices, kernel ring buffer, and a control file
(`sysrq-trigger`) that can force host-wide actions like an immediate reboot.
The sandbox masked some of these, but eleven important ones were left open.

**Why it matters.** Two problems: (1) a sandboxed program could fingerprint
the host — RAM size, disk/CPU/PCI layout — which helps an attacker plan a
targeted attack or craft believable prompt-injection payloads. (2) The files
that were only protected by file permissions could be re-protected *worse*:
a program could simply grant itself permissions and then read or even write
`sysrq-trigger`, a one-step way to reboot the host.

**How it was fixed.** All eleven files (`sysrq-trigger`, `kmsg`, `slabinfo`,
`vmallocinfo`, `allocinfo`, `iomem`, `ioports`, `zoneinfo`, `buddyinfo`,
`meminfo`, `interrupts`) are now masked with empty files before the sandbox
starts, so every program inside sees nothing. The write-block on `/proc`
stays as a second layer of defense.

## V2-31 — Build environment variables leaked the host's private paths (low)

**What it is.** Variables starting with `NIX_` (the Nix package manager's
settings) were passed into the sandbox without checking their values for
host-specific paths. Example found during the audit: a value containing
`/home/john/.local/share/kongchi/nix/devshell-worktrees/...`.

**Why it matters.** It's a disclosure, not a break-in: the task (or any
injected build step) learns the host username and deployment layout. That
information makes later, targeted attacks easier and can end up quoted back
in generated content.

**How it was fixed.** Every `NIX_*` value is now checked token by token:
plain flags (`-O2`, `-static`) are fine, but anything path-like must be a
trusted absolute system path (`/nix/store/...`, `/usr/...`, etc.). A relative
or host-specific path drops the whole variable — fail closed. Unit tests were
added for both the passing and failing cases.

## V2-32 — Sandboxed programs could outlive their sandbox (low)

**What it is.** When a sandboxed command times out or is cancelled, the
launcher kills its process group (and its cgroup when one is available). But
a program that "daemonizes" itself — detaches and forks a child that
survives the parent — escapes that kill on hosts without cgroup support,
which is the common case for unprivileged deployments.

**Why it matters.** Every task could leave immortal orphan processes behind.
Run enough tasks and the host slowly fills with zombie sandboxes — a
resource-exhaustion denial of service that accumulates silently.

**How it was fixed.** Three layers, because Linux's "kill yourself when your
parent dies" setting (`PR_SET_PDEATHSIG`) only covers the process it is set
on — it survives that process's own startup, but it is *not* passed on to
the children it later forks:

1. The sandboxed process is told "when your parent dies, kill yourself" —
   this covers the sandboxed process itself.
2. The sandboxed process is made a "child subreaper", so programs the task
   spawns that outlive their parents (daemonized ones) get collected into the
   sandbox's process tree instead of being adopted by the system init — they
   stay visible to the cleanup layer below.
3. A small watchdog process (built with the same sandbox restrictions) is
   forked before the task command starts and outlives it. When the sandboxed
   process dies for any reason — timeout, cancel, crash, or normal exit — the
   watchdog kills every remaining process in the sandbox's isolated process
   namespace. This is the layer that catches detached/daemonized descendants
   escaping the normal "kill the whole process group" cleanup, on hosts
   without cgroup support.

The existing group-kill and cgroup-kill paths still apply; the watchdog is
the fallback that makes the cleanup guarantee hold on hosts without
cgroups.

## V2-33 — The sandbox claimed a security level it didn't enforce (low)

**What it is.** The code declares "this sandbox needs Landlock security
version 6 or newer" (Landlock is the kernel feature that restricts
filesystem access), and the startup check enforces it. But the actual
sandbox-creation routine accepted version 1 and older, quietly skipping the
newer protections (socket and signal scoping).

**Why it matters.** On older kernels, sandboxes would silently run with less
protection than advertised — a fail-open gap between what's documented and
what's deployed.

**How it was fixed.** The sandbox-creation routine now refuses to run when
the kernel's Landlock version is below the declared minimum, matching the
existing "refuse to run unsandboxed" behavior when Landlock is missing
entirely.

## V2-34 — The "is this mount read-only?" check could be fooled (low)

**What it is.** Before binding a host folder read-only into the sandbox, the
launcher checks whether the host folder is already mounted read-only, by
parsing the kernel's mount list (`/proc/self/mountinfo`). The parser didn't
undo the kernel's escape sequences (e.g. `\040` for a space) in mount-point
names, and the matching could mis-classify a writable source as read-only.

**Why it matters.** If a host-writable folder is placed into the sandbox
thinking it's read-only, task writes land on real host files — the sandbox's
"your writes stay inside" promise gets weaker than documented.

**How it was fixed.** The parser now unescapes mount-point names properly,
compares them path-component by path-component (so `/nix/store-x` can never
match `/nix/store`), picks the deepest covering mount, and fails closed
(refuses read-only) when the mount list can't be parsed at all. Unit tests
cover the escape sequences.

## V2-35 — A symlinked `.git` slipped past the git guard (low)

**What it is.** The sandbox hides the repository's `.git` pointer so tasks
can't corrupt host repository metadata. It handled `.git` as a file or as a
directory — but some worktree tools create `.git` as a *symlink*, which
matched neither case and was left in place.

**Why it matters.** The symlink's target string (potentially an absolute host
gitdir path) stays visible to the task, and writes through the link aren't
contained by the guard — the "hide the host gitdir" intent is silently
skipped.

**How it was fixed.** A symlink branch was added: the link is removed and
replaced with the same read-only, unreadable guard file used for the `.git`
file case, so the target is never exposed and writes can't follow the link.

## V2-58 — Deep folders were skipped during cleanup (info)

**What it is.** Before the sandbox starts, the launcher "sanitizes" the
worktree: it strips executable-elevation bits (setuid/setgid) and file
capability markers from files, so a task can't leave a booby-trapped file
that a host process later runs with extra privileges. This cleanup silently
stopped after 64 levels of folder depth.

**Why it matters.** A file deeper than 64 levels kept its elevated bits —
exactly the risk the cleanup exists to prevent, just hidden by depth.

**How it was fixed.** The cleanup was rewritten as an explicit-stack walk
with no depth cap: every file at any depth gets its capability markers
removed and setuid/setgid bits stripped; symlinks are skipped so link loops
can't arise.

## V2-59 — "Timed out" looked just like exit code 124 (info)

**What it is.** When a sandboxed command exceeds its time limit, the launcher
returns exit code 124 — and the tooling reports that as "timed out". But a
task command can also legitimately exit with 124 on its own (for example,
`exit 124`), and those get mis-reported as sandbox timeouts.

**Why it matters.** No isolation impact — but agents and operators
mis-diagnose their own runs ("did my program fail, or did the sandbox kill
it?"), which wastes debugging time and can hide real failures.

**How it was fixed.** Timeouts are now also reported out-of-band: the
launcher writes a small "timed_out after Ns" report file (path configurable
via `KONGCHI_SANDBOX_TIMEOUT_FILE`) before returning the legacy 124 code.
Callers can check the report file to tell a true timeout from a legitimate
124 exit. The 124 code itself is kept for backward compatibility. Switching
the MCP shell tool's `timed_out` flag to read the report file is a one-line
change in the MCP lane (noted for the integrator).

## Bonus lens item — daemon-side path safety (no single V2 id)

**What it is.** The task spec's lens list (path traversal, TOCTOU races,
temp-file predictability) also applies to the daemon's own file/shell tools,
where task-supplied paths arrive as strings.

**How it was fixed.** A new std-only module
`crates/kongchi/src/commands/daemon/sandbox_hardening.rs` provides:
`normalize_under` (lexical cleanup *before* use — joins relative paths onto
the workspace root, resolves a relative root against the working directory
first, collapses `.`/`..`, fails closed on escape),
`resolve_and_check` (the TOCTOU-safe check — canonicalizes, following
symlinks, then re-verifies the result is still under the workspace; callers
re-check after destructive operations), and `unique_child` (unpredictable
names for daemon-created files, so a local attacker can't pre-create or
symlink the path). Seven unit tests included. Wiring into `daemon.rs` and the
tool handlers is left to the auto-integrator and documented in `fixes.md`
§Wiring points, per the run plan.

---

## Verification honesty note

This sandbox has loopback-only network and no vendored Cargo registry, so
`cargo check`/`cargo test` cannot complete here (exact commands and outputs
are in `fixes.md` §Verification log). Verification performed: rustfmt-clean
on all five touched Rust files, structural greps confirming every fix is
present, and new unit tests added for the path-policy and mountinfo
parsers. The integrator should run `cargo check -p kongchi-sandbox` and
`cargo test -p kongchi-sandbox -p kongchi` where the registry is reachable.