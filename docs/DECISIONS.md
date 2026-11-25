# Decisions

Status of the product and architecture decisions discussed for Kongchi.

## Confirmed

| # | Decision | Notes |
| --- | --- | --- |
| 2 | **Local credential broker inside Kongchi** | The broker is part of Kongchi, not a separate service. OpenCode instances ask Kongchi for credentials. The remaining design choice is token vending versus an API proxy; see below. |
| 4 | **Budget is a hard block** | A task or run that exceeds its budget is stopped and marked blocked. No automatic override. |
| 5 | **Red-team cadence** | Reviewing agents can request a red-team run when they see fit; additionally, run a red-team check per release. |
| 7 | **Resource limits** | Best-effort rlimits and cgroups are accepted for now. Disk quota and cgroup delegation are not blocking. |
| 9 | **Concurrency** | Measure actual usage before raising the default above 4. Scale per host after measurement. |
| 10 | **License** | GPL-3.0-or-later. Already set in `Cargo.toml` and `LICENSE`. |
| 11 | **Data retention** | Keep local run/task/evidence/review/message records and landing records indefinitely by default. Do not auto-delete. Add an explicit `kongchi prune` later if privacy requirements demand it. Secrets are never stored by Kongchi; auth exports are deleted after import. |

## Open

### 1. Sandbox base: NixOS-only or generic Linux

**Current:** the launcher builds the root from `/nix/store` and
`/run/current-system`; it rejects non-NixOS hosts.

**Options:**

- **NixOS-only.** Keep the current immutable, read-only system view. Lowest
  risk and least work. Limits Kongchi to NixOS hosts.
- **Pinned rootfs image.** Ship a small read-only root filesystem containing
  the toolchains. Reproducible and distribution-independent, but needs an image
  build/update pipeline and a larger artifact.
- **Host read-only binds.** Bind the host `/usr`, `/bin`, `/lib`, `/etc` and
  force them read-only. Cheapest portability attempt, but host updates leak in,
  `mount_setattr`/remount behavior varies, and the host tree is not hermetic.
  Not recommended.

**Important:** a generic base does **not** by itself fix real `/dev` device
nodes or cgroup delegation. Device-node creation is still restricted by the
unprivileged user namespace; cgroup limits still depend on host delegation.

**Recommendation:** stay NixOS-only until the broker and orchestration are
stable. If portability becomes a requirement, build a pinned rootfs image
rather than binding the host tree.

### 3. Landing authority

**Current:** approved tasks merge into the run branch; landing is an explicit
`POST /runs/{id}/land` or `kongchi land`. Landing is a CAS update from the run
branch to the target branch and writes a `0600` landing record.

**Options:**

- **Manual land (current).** Final human control. Simple.
- **Auto-merge, manual land.** Integrate approved tasks into the run branch
  automatically; a human still promotes the run branch to the target.
- **Auto-land low-risk runs.** Land automatically when risk is low, checks are
  green, review approved, budget is within limits, and no red-team high finding
  exists.

**What auto-land needs:** a policy engine for risk/approval/red-team gates,
rebase-and-reverify when the target branch moves (the CAS protects against
overwriting, but it does not rebase), a rollback plan, and an audit trail of
who/what approved the landing.

**Recommendation:** manual land now; auto-merge/manual land next; auto-land only
after the policy engine and rollback story exist.

### 6. Seccomp default: denylist or allowlist

**Denylist (current default):** default allow, explicit deny. Best
compatibility; a future/unknown syscall passes through unless its number is
added.

**Allowlist (opt-in):** default deny with `ENOSYS` for unknown syscalls. Unknown
surfaces are closed by default, but every syscall a toolchain uses must be
listed. An allowlist is still not complete containment: `ioctl`, `prctl`,
`socket`, `clone`, and similar multiplexed calls need argument filtering, and
Landlock/namespaces still do most of the work.

**Current state:** allowlist mode is `KONGCHI_SECCOMP_ALLOWLIST=1`; validated
against bash, coreutils, perl, find, sed, and the red-team suite. Node, Rust,
cargo, git, Python, and Go are not yet in the matrix.

**Decision needed:** which toolchains must Kongchi support? If it is only
shell/coreutils plus the demo's Node tests, the matrix is small. If agents
build arbitrary Rust/Node/Python repositories, the allowlist needs a broader
validation pass.

**Recommendation:** keep the denylist default; add a toolchain matrix; switch
the default to the allowlist once the matrix is green.

### 8. Verifier and integrator roles

**Current:** verification is deterministic and controller-run. The
`kongchi-verifier` and `kongchi-integrator` agents exist in the host config but
are not dispatched by the scheduler. Implementer, reviewer, red-team, and
architect have workflows.

**Options:**

- **Keep controller verification + explicit landing; remove the unused agents.**
  Simplest and most trustworthy.
- **Keep them as manual/experimental agents.** Useful for special cases, but
  they need documentation so they are not mistaken for automatic stages.
- **Build workflows:**
  - Verifier adjudicates ambiguous/flaky failures, but the controller still
    runs the checks and owns the evidence.
  - Integrator reviews the combined run diff for conflicts/API drift before an
    automatic merge, but does not own landing.

**Recommendation:** keep controller verification and explicit landing. Either
remove the unused agents or mark them manual. If verification becomes flaky,
add a verifier adjudicator; if auto-merge is added, add an integrator review
before merge, not landing authority.

## Broker design details still to decide

The broker is confirmed as a local part of Kongchi. Remaining choices:

1. **Token vending or API proxy.**
   - *Token vending:* the broker issues short-lived provider tokens; OpenCode
     hosts import them. Simpler, but tokens exist on hosts.
   - *API proxy:* OpenCode points its provider base URL at the broker; keys
     never leave the broker. Stronger isolation, more provider-specific work
     (streaming, auth, TLS).
2. **Host authentication.** Per-host bearer token over a Unix socket is the
   simplest; mTLS is stronger if hosts run on other machines.
3. **OAuth refresh.** The broker owns refresh tokens and refreshes access
   tokens; hosts never see refresh tokens.
4. **Audit and revocation.** Record host/run/task identity per issuance; revoke
   a host without re-keying providers.
5. **Offline behavior.** A host that cannot reach the broker should fail closed
   rather than use stale credentials.

**Recommendation:** start with token vending over a local Unix socket and
per-host bearer tokens; move to an API proxy only if keys-on-host is
unacceptable.
