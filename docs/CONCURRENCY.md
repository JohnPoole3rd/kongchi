# Concurrency measurement

Measured on the development host with the Orbit Dodge demo repo. The goal was
to validate that the scheduler and one OpenCode host can sustain 30–60 live
agent sessions, and to find where the limit is.

## Setup

- One `kongchi daemon` (scheduler, MCP, and credential broker).
- One `opencode serve` host, all providers routed through the broker to
  DeepSeek Flash.
- Repo: a clone of `/home/john/kongchi-demo` (Orbit Dodge), no `.kongchi`
  checks configured.
- `max_concurrent = 60`, `auto_review = false`, `auto_merge = false`.
- Host: 24 GB RAM, 6 GB swap, NixOS.

Each task was synthetic: append one numbered line to `README.md`, then (for
the sustained run) run `sleep 100` through `kongchi_shell_run`. No game code
was changed and nothing was merged.

## After parallel dispatch

The scheduler now dispatches up to `max_concurrent` ready tasks at once. A fresh
60-task burst (60 drafts flipped to `ready` in one batch) produced:

| Metric | Value |
| --- | --- |
| Tasks | 60 |
| Peak concurrent agents | **59** |
| All submitted | 105 s |
| Model spend | $0.142 |
| Dispatch failures | 0 |

The first attempt at this burst exposed two bugs, both fixed:

- the OpenCode client's 10 s timeout tripped while 60 prompts started at once;
  `create_session`/`prompt` now allow 60/120 s
- a failed dispatch left the task in `assigned` with no retry; failures now
  restore the previous task state, and the scheduler requeues any `assigned`
  task with no live implementer

## Results

### Short tasks (append a README line only)

| Metric | Value |
| --- | --- |
| Tasks | 60 |
| Peak concurrent agents | **16** |
| All submitted | 76 s |
| Model spend | $0.0857 |
| Errors | 0 |

Dispatch is sequential at roughly **1.1 s per task** (worktree creation,
session creation, prompt). These tasks finished in ~15–20 s, so the queue
drained faster than it filled.

> The scheduler now dispatches up to `max_concurrent` ready tasks in parallel,
> so this ramp is historical. The numbers below are the pre-change baseline;
> re-measure on the target host before raising the default.

### Sustained tasks (append a line + `sleep 100`)

| Metric | Value |
| --- | --- |
| Tasks | 60 |
| Peak concurrent agents | **60** |
| Time at 60 | ~52 s (t≈51–103 s) |
| Time at ≥30 / ≥50 | ~108 s / ~74 s |
| All submitted | 163 s |
| Model spend | $0.0748 |
| Errors | 0 |

Ramp-up while dispatching 60 sessions:

```text
t=0s    running=8    ready=51
t=20s   running=31   ready=28
t=41s   running=52   ready=8
t=51s   running=60   ready=0
t=103s  running=60
t=113s  running=51   submitted=9
t=163s  running=0    submitted=60
```

### Resources at 60 concurrent sessions

| Metric | Value |
| --- | --- |
| OpenCode host | ~1.45 GB RSS, ~85% of one core |
| `kongchi` daemon | ~63 MB RSS, ~14% of one core |
| Sandbox processes | ~121 |
| System memory | 4.3 GB used of 24 GB, no swap pressure |
| Broker requests | 200/200 status `200`, avg latency 456 ms |
| Daemon warnings | 0 |

Total spend for pilot + both runs: about **$0.16** for 122 sessions.

## Conclusions

- 60 concurrent agent sessions work on one host with ample headroom.
- The scheduler enforces `max_concurrent` exactly.
- With parallel dispatch, a 60-task burst reaches 59/60 concurrent immediately;
  the session limit is now the practical bound. The earlier sequential numbers
  remain the baseline.
- The broker handled the concurrent request burst without errors.
- The default remains 8; raise `max_concurrent` per host after measuring that
  host, keeping task and run budgets in place.

## Not covered

- Real feature work on Orbit Dodge with verification and review enabled.
- Provider rate limits beyond DeepSeek Flash.
- Multiple OpenCode hosts (the scheduler currently dispatches to one host).
- Long-running tasks near the 1800-second monitor timeout.
