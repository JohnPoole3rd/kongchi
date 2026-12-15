# Lane 5 — sandbox isolation: findings (audit-2026-12-15-v2)

Run `run_05a98dab67d94aaa80a1e8434101f551`, task `tsk_a7eb0ea8adb0434192eedf6ccaa7a909`.
Lens: path traversal, symlink/TOCTOU, seccomp gaps, env leakage, /work boundary.
Base: run branch off `02cfb91` (worktree as dispatched). Scope: this report dir only.

Method: code reading of `crates/kongchi-sandbox/{lib,run,landlock,seccomp,main}.rs`,
call-site review (`crates/kongchi-mcp/src/lib.rs` shell tool, `crates/kongchi-nix/src/lib.rs`
env-file writer, `crates/kongchi/src/commands/daemon.rs`), plus live probes inside this
task's own sandbox (the product launcher). Exact probe commands and outputs are in the
verification log at the end. Per the run plan, `cargo`/`rustc`/`node` build paths remain
seccomp/toolchain-limited; no compile/test success is claimed.

Dedup: v1 audit (`audit/run_2b31f0999c554c87aaff55cd27ae5d5a/d`,
`docs/security/2026-12-15/data-sandbox/findings.md`) and `docs/SANDBOX.md` were read
first. Items already found there (D-01 clone3, D-07 per-PID proc masks, D-08 predictable
rootfs temp dir, D-09 NIX_* relative values) are not re-reported except where this pass
shows the gap is incomplete or concretely exploitable (S-03). The plan's referenced
`docs/security/remediation-2026-12-15/` directory does not exist in this snapshot —
only `docs/security/2026-12-15/` — so no in-flight remediation was visible to check.

## Findings

### S-01 — seccomp deny list misses legacy `SYS_umount` (low)

- **Evidence**: `crates/kongchi-sandbox/src/seccomp.rs:112-113` blocks `SYS_mount` and
  `SYS_umount2`, but the legacy `SYS_umount` (x86_64 syscall 160) is absent from the
  `blocked` list. `capset`/`capget` are allowed (`seccomp.rs:352-353`), so a task can
  re-acquire capabilities after the setup-time `drop_capabilities()`
  (`run.rs:540-600`).
- **Attack scenario**: sandboxed code calls `capset` (grants itself `CAP_SYS_ADMIN`
  within its user namespace), then invokes the legacy `umount(2)` syscall to dismantle
  sandbox mounts (`/work` RW bind, `/tmp`, `/dev`, `/dev/shm`). No host escape — namespaces,
  Landlock, and the root RO remount still apply — but the "mount family is denied"
  guarantee (`docs/SANDBOX.md:157-158`) is incomplete, and a task can degrade its own
  isolation topology (e.g. unmount `/work` and continue running against a different view).
- **Fix**: add `libc::SYS_umount` to the deny list next to `SYS_umount2`. One line;
  re-run the seccomp red-team probes.

### S-02 — unmasked `/proc` kernel-info files; DAC-only gating is re-acquirable (low)

- **Evidence**: `crates/kongchi-sandbox/src/run.rs:1095-1119` (`mask_proc_files`) masks
  `modules, kallsyms, cmdline, partitions, diskstats, kcore, mountinfo, mounts` (+
  `self/`, `thread-self/` variants). Not in the list: `sysrq-trigger`, `kmsg`, `slabinfo`,
  `vmallocinfo`, `allocinfo`, `iomem`, `ioports`, `zoneinfo`, `buddyinfo`, `meminfo`,
  `interrupts`. Live probe in this sandbox: `iomem`, `ioports`, `zoneinfo`, `buddyinfo`,
  `meminfo`, `interrupts` are readable **now** (host RAM 24476492 kB, CPU count, PCI/IO
  layout); `kmsg`/`slabinfo`/`vmallocinfo`/`allocinfo`/`sysrq-trigger` are gated only by
  DAC (mode `0400`/`0200`, owner `nobody`) because the task runs as capability-less root.
  But `capset` is allowed (S-01 evidence), so a task can trivially re-acquire
  `CAP_DAC_OVERRIDE` and read/write all of them. Writes to `/proc` are currently blocked
  by the Landlock READ_ONLY rule on `/proc` (`run.rs` `child_setup` landlock call,
  `landlock.rs:36`), which is the only thing standing between a task and
  `/proc/sysrq-trigger` (host-wide kernel actions: `b` = immediate reboot, `u` =
  remount-ro, etc. — handled kernel-side, not namespaced).
- **Attack scenario**: (a) passive fingerprinting: read `/proc/meminfo`, `/proc/iomem`,
  `/proc/interrupts` for host sizing/topology; (b) after `capset`, read host kernel ring
  buffer (`/proc/kmsg`) and slab/vmalloc internals; (c) if the Landlock `/proc` rule is
  ever widened to allow writes (or a future ABI path skips it), `sysrq-trigger` becomes a
  host-DoS lever with no further step.
- **Fix**: extend `mask_proc_files` with `sysrq-trigger`, `kmsg`, `slabinfo`,
  `vmallocinfo`, `allocinfo`, `iomem`, `ioports`, `zoneinfo`, `buddyinfo` (or replace the
  curated list with a filtered procfs view); keep `/proc` Landlock rule write-denied as
  defense-in-depth.

### S-03 — `NIX_*` env values leak host paths to the task (low; concretizes v1 D-09)

- **Evidence**: `crates/kongchi-sandbox/src/run.rs:678-690` (`sanitize_extra_env`) drops
  `NIX_*` values only when they contain `/work`, `/tmp`, `/home/agent`, `/dev/shm`,
  `../`, `./`, or start with an untrusted `/`. Live `env` inside this sandbox shows the
  gap firing: `NIX_LDFLAGS=-rpath /home/john/.local/share/kongchi/nix/devshell-worktrees/<hash>/outputs/out/lib`
  — a relative/mixed value that passes the filter and discloses the host username and
  deployment layout to task code.
- **Dedup**: v1 D-09 (info) flagged exactly this filter shape ("relative values without
  `./` pass") but the proposed fix was not implemented and no concrete leak instance was
  recorded. This is that gap with a real host-path disclosure — treat as the concrete
  instance, not a new class.
- **Attack scenario**: minimal — disclosure. Task code (or any injected build step) learns
  host account names and repo/devshell layout, useful for targeted later attacks or
  prompt-injection payloads that reference real host paths.
- **Fix**: apply the PATH_KEYS trusted-prefix policy to `NIX_*` values too: for values
  containing `=`, require each side to be an absolute trusted path; otherwise require a
  trusted prefix (extend `trusted_extra_env_path` to accept `/home/<launcher-user>/`
  roots or rewrite them to sandbox-relative paths).

### S-04 — timeout/cleanup relies on process-group kill; daemonized descendants orphaned when cgroups unavailable (low)

- **Evidence**: `crates/kongchi-sandbox/src/run.rs:160-176` — on timeout the launcher
  writes `cgroup.kill` **if** a cgroup was applied, else falls back to `kill(-pid,
  SIGKILL)` (process group). `prepare_cgroup` degrades silently to rlimits when
  controllers are not delegated (`run.rs:213-236`, `warn_cgroup`). `child_setup` sets no
  `PR_SET_PDEATHSIG`, and the MCP call site uses `.kill_on_drop(true)`
  (`crates/kongchi-mcp/src/lib.rs:1194`), so an MCP-side cancel kills only the launcher
  process, not the double-forked task tree. `docs/SANDBOX.md:84` acknowledges
  `cgroup.kill` is what reaches `setsid` descendants — i.e. without cgroups it does not.
- **Attack scenario**: a task command daemonizes (`setsid` + double-fork) or simply
  outlives the launcher (MCP cancel). On a host without cgroup delegation (common
  unprivileged deployment — the documented degradation path), the sandboxed process keeps
  running forever; each task can accumulate such orphans without bound (`RLIMIT_NPROC`
  is per-uid and, per `docs/SANDBOX.md:76-77`, unreliable inside a user namespace).
  Resource-exhaustion DoS across tasks.
- **Fix**: add `PR_SET_PDEATHSIG` (SIGKILL) in `child_setup` before exec, or kill the
  whole PID namespace (signal the namespace's PID 1) on timeout/error, or make cgroup
  limits a hard requirement with a documented fallback that includes namespace-wide kill.

### S-05 — Landlock minimum ABI declared but not enforced on the run path (low)

- **Evidence**: `crates/kongchi-sandbox/src/lib.rs:17` sets `MIN_LANDLOCK_ABI = 6` and
  `probe()` enforces it (`required_ok`), but `landlock::restrict` (`landlock.rs:110-175`)
  only requires `abi >= 1`; on ABI 1–5 hosts it silently drops the
  `SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL` scoping (`landlock.rs:130-135`) instead of
  failing closed.
- **Attack scenario**: on an older-kernel host (Landlock ABI 3–5), sandboxes run without
  abstract-unix-socket/signal scoping. Mitigated but not eliminated by the private
  netns/pidns; a same-namespace process could still reach sandbox abstract sockets
  unscoped. Fail-open relative to the declared minimum.
- **Fix**: enforce `MIN_LANDLOCK_ABI` in `run`/`restrict` (fail closed, matching the
  "refusing to run unsandboxed" posture already used for absent Landlock), or lower the
  declared minimum with a documented rationale.

### S-06 — read-only bind check uses string-prefix path matching (low)

- **Evidence**: `crates/kongchi-sandbox/src/run.rs:1235-1253` (`source_is_read_only`)
  compares with `canonical.starts_with(mount_point)` — Rust `Path::starts_with` is
  component-wise for `/`-separated paths, but the mount-point field is taken verbatim from
  `/proc/self/mountinfo` and the comparison happens on `Path`, so a mount point like
  `/nix/store-x` will not match `/nix/store`… however the inverse false positive is real:
  mount point `/a` (ro) matches source `/abc/x` only if `/abc` is itself unmounted; if the
  true covering mount is missing from the parsed set (e.g. >6 fields edge cases, escaped
  spaces via `\040`), a writable source can be classified read-only. The mountinfo parser
  also splits on plain `' '` and does not unescape `\040`/`\040`-style octal escapes in
  mount points (`fields[4]`), so a host mount point containing a space (e.g.
  `/run/user/1000\040x`) mis-parses.
- **Attack scenario**: `bind_ro` ("refusing to bind … the source mount is writable")
  places a host-writable path into the sandbox system view as if read-only; task writes
  land on host files. Partially mitigated by the Landlock READ_ONLY rule on `/`, but the
  mount-layer guarantee is weaker than documented.
- **Fix**: parse mountinfo with unescaping (`\040` → space etc.) and compare with
  component-wise `Path::starts_with`; fail closed on parse anomalies.

### S-07 — `.git` symlink case unhandled by the git-metadata guard (low)

- **Evidence**: `crates/kongchi-sandbox/src/run.rs:1265-1296` (`protect_git_metadata`)
  handles `.git` as a regular file (pointer guard) or directory (tmpfs), but a `.git`
  **symlink** matches neither branch and is left in place. Live probe confirms the file
  branch works (`/work/.git` shows mode `----------` guard in this sandbox), but nothing
  covers `lrwxrwxrwx .git -> …`.
- **Attack scenario**: a worktree/tooling that materializes `.git` as a symlink (some
  worktree managers do) keeps the symlink in the sandbox: its target string (potentially an
  absolute host gitdir path) is disclosed, and writes through the symlink stay inside
  `/work` unless the target is a sandbox-visible path — the guard's "hide host gitdir"
  intent is silently skipped.
- **Fix**: handle the symlink branch too — replace with a tmpfs mount or a regular guard
  file (same as the file case) so the target string is never exposed.

### S-08 — worktree sanitization silently stops at depth 64 (info)

- **Evidence**: `crates/kongchi-sandbox/src/run.rs:386-388` (`sanitize_entry`) returns
  without action past `depth > 64`; setuid/setgid bits and `security.capability` xattrs
  deeper than 64 levels survive host-side sanitization (`sanitize_worktree`).
- **Impact**: a task can leave a setuid file deep in the worktree that a host process
  later executes with elevated bits — the exact class F-01 (docs/SANDBOX.md F-01 note)
  addressed, just at depth.
- **Fix**: iterative (stack-based) traversal without a depth cap, or raise the cap and
  document it.

### S-09 — timeout sentinel `124` collides with legitimate task exit codes (info)

- **Evidence**: launcher returns `Ok(124)` on timeout (`crates/kongchi-sandbox/src/run.rs:175`);
  MCP maps `"timed_out": exit_code == 124` (`crates/kongchi-mcp/src/lib.rs:1238`). A task
  command that legitimately exits 124 (e.g. `exit 124`, coreutils `timeout 124`) is
  reported as a sandbox timeout.
- **Impact**: correctness/observability only — agents may mis-diagnose their own runs; no
  isolation impact.
- **Fix**: communicate timeout out-of-band (e.g. a status line on stderr, or a
  `--timeout-report` file) instead of overloading the exit code.

## Checked and clean (positive controls, this pass)

- **Env-file trust boundary** (`run.rs:695-780`, `load_extra_env`): absolute-path
  requirement, outside-worktree check (pre- and post-canonicalize), regular-file check
  pre-open and post-open, `O_NOFOLLOW` final component, 256 KiB cap (read bounded by
  `take(MAX+1)` then re-check), key charset validation, allowlisted keys only
  (`run.rs:596-616`), NUL rejected in values, `sanitize_extra_env` second-layer path
  policy. Writer side (`crates/kongchi-nix/src/lib.rs:789-805`): temp+rename, 0600,
  200 KiB cap, content-hash filename. Unit tests at `run.rs:1596-1733` cover loader
  hooks, task-writable paths, symlinks, FIFOs, relative/empty paths, size bound.
- **Task env after exec** (`run.rs:820-865`): only sanitized extras + `PATH/HOME/TMPDIR/
  LANG/TERM` defaults; live `env` confirms no host secrets (tokens/keys) reach the task.
- **Device shims** (`run.rs:1030-1060`): five host device descriptors inherited without
  `CLOEXEC` (intentional, documented `docs/SANDBOX.md:228-233`); Landlock device rule
  narrowed to read/write/truncate/ioctl (`landlock.rs:73-83`).
- **Fail-closed ordering** (`run.rs:500-540`): rlimits → `PR_SET_NO_NEW_PRIVS` → Landlock
  → seccomp → capability drop (capget-verified) → chdir `/work` → execve. Landlock/seccomp
  install failure aborts the run.
- **Seccomp header** (`seccomp.rs:92-107`): arch equality check kills non-x86_64/aarch64;
  x32 bit-30 denied with ENOSYS; denylist returns EPERM (fallable), allowlist mode
  opt-in via `KONGCHI_SECCOMP_ALLOWLIST`.
- **Live seccomp probes** (this sandbox): `mount --bind` → EPERM; `unshare -m` → EPERM;
  `/proc/sys` masked to empty; `/proc/modules|cmdline|kallsyms` masked to empty.
- **Git guard** (live): `/work/.git` is the mode-`000` pointer guard (host gitdir path
  not readable); `.kongchi` mask path present in code (`run.rs:1070-1090`).
- **Path/traversal posture**: worktree bound RW at `/work` only; synthetic
  passwd/group/nsswitch/hosts; root remounted RO after `pivot_root`
  (`run.rs:1140-1165`); `/work` boundary enforced by Landlock writable rules.

## Verification log (exact commands run in this sandbox)

| Command | Result |
|---|---|
| `ls -la /proc/sysrq-trigger /proc/kmsg /proc/slabinfo /proc/sched_debug /proc/vmallocinfo /proc/iomem /proc/ioports` | all present except `sched_debug`; modes: sysrq-trigger `--w-------`, kmsg/slabinfo/vmallocinfo `-r--------`, iomem/ioports `-r--r--r--`, owner `nobody:nogroup` |
| `echo s > /proc/sysrq-trigger` (as capability-less root) | `Permission denied` (DAC; Landlock also denies /proc writes) |
| `head -c 200 /proc/kmsg` | `Permission denied` (DAC) |
| `id` | `uid=0(root) gid=0(root) groups=0(root),65534(nogroup)` |
| `cat /proc/meminfo /proc/iomem /proc/interrupts /proc/zoneinfo /proc/buddyinfo \| head` | readable: MemTotal 24476492 kB, PCI/IO layout, node/zone data — host fingerprinting live |
| `cat /proc/modules; cat /proc/cmdline; cat /proc/kallsyms \| head` | empty (masked) — exit 0 |
| `ls /proc/sys` | empty (masked) |
| `mkdir -p /tmp/x && mount --bind /tmp /tmp/x` | `permission denied` (seccomp EPERM) |
| `unshare -m true` | `Operation not permitted` (seccomp) |
| `umount /tmp` | `must be superuser` — inconclusive for the legacy-syscall gap (capless root + util-linux umount2 preference); gap established from code (S-01) |
| `env \| sort` | task env = sanitized extras + defaults; `NIX_LDFLAGS` carries host path (S-03 evidence); no secrets |
| `ls -ld /dev/shm /home/agent /tmp /work` | `drwxrwxrwt` tmpfs mounts as designed |
| `ls -la /work` | `.git` shows `----------` (guard), confirms protect_git_metadata file branch |

Toolchain caveat (unchanged from v1): `cargo check`/`rustc`/`nix build` are seccomp-
blocked in this environment; all verification above is structural + in-sandbox probes.

## Notes for the integrator

- S-01/S-02 are the cheapest wins (deny-list entry + mask-list extension); S-03 is the
  v1 D-09 follow-up with a concrete instance; S-04 is the only resource-DoS-class item.
- No crit/high found this pass; no sandbox escape observed in live probes.
- Cross-lane: S-09 touches the MCP shell tool (lane 4 territory) but is filed here
  because the sentinel originates in the sandbox launcher.