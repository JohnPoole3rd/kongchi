# Persistent run mode

Persistent mode is a new run mode modeled after ChatGPT's persistent
tasks: a long-running run that keeps working toward its goal until an
end time, and can be wrapped up early by the user.

## Mode and data model

`mode` gains a third value alongside `auto` and `plan_approval`:

- `auto` — created in `running`, dispatched normally, lands when a
  human lands it. Unchanged.
- `plan_approval` — created in `plan_review`, waits for plan approval.
  Unchanged.
- `persistent` — created in `running` like `auto`, and additionally
  requires an end time (`ends_at`). The scheduler keeps the run
  working until `ends_at`, then wraps it up.

`runs` gains one column:

```sql
ends_at TEXT  -- nullable RFC3339 (millis, UTC), set via ensure_column
```

`ends_at` is optional for `auto` / `plan_approval` runs (when set, it
gets the same deadline behavior) and required for `persistent` runs.
It must parse as RFC3339 and be in the future at creation time.

`Run` / `NewRun` gain `ends_at: Option<String>`; every runs SELECT /
INSERT (`create_run`, `get_run`, `list_runs`, `active_runs`,
`map_run`) carries the column.

## Lifecycle

1. **Working** (`now < ends_at`): identical to `auto` — ready tasks
   dispatch, reviews and merges proceed, the operator may add tasks.
2. **Wrap-up** (`ends_at` reached, or the user triggers an early
   wrap-up): each scheduler tick for the run:
   - cancels tasks that have not started (`draft`, `ready`,
     `blocked`) — idempotent;
   - stops dispatching new tasks;
   - keeps processing in-flight work (verification, review, merge,
     integration task).
3. **Completion**: once no unfinished tasks remain, the run stays
   `running` and is handed to the user — it is never merged
   automatically. The console marks it land-ready (normal landing
   gates apply when the user lands it) and the user approves landing
   with the usual Land action; nothing reaches the target branch
   without that approval.

Budget exhaustion still skips the run independently of the deadline.

## Early wrap-up

`POST /api/v1/runs/{id}/wrap-up` — available for any run that is not
`done`, `cancelled`, or `deleting` (idempotent):

1. cancels all not-started tasks (`draft`, `ready`, `blocked`);
2. sets `ends_at` to now, which puts the run into the wrap-up phase
   (stop dispatching new work, let in-flight work finish, then wait
   for the user to approve landing when it completes).

The store gets two helpers: `set_run_ends_at(run_id, ends_at)` and
`cancel_unstarted_tasks(run_id)` (also clears dispatch state for the
cancelled tasks, mirroring `cancel_task`).

## API surface

- `POST /api/v1/runs`: accepts `mode: "persistent"` and `ends_at`
  (required for persistent, validated as future RFC3339; optional for
  other modes).
- `POST /api/v1/runs/{id}/wrap-up`: the early wrap-up action above.
- `GET /api/v1/ui/runs`: each run includes `mode` and `ends_at` so
  the console can render the deadline.
- MCP `run_create`: `mode` accepts `persistent`; new optional
  `ends_at` argument with the same validation.
- CLI `kongchi run create`: new `--ends-at` flag; `--mode` help lists
  `persistent`.

## UI surface

- **New run modal** (`openNewRun`): mode dropdown gains `persistent`;
  selecting it reveals a required "Ends at" `datetime-local` input,
  submitted as RFC3339.
- **Run card** (`renderRunCard`): persistent runs show
  `persistent · until <time>` (or `persistent · wrapping up` once
  `ends_at` has passed); running persistent runs gain a
  **Wrap up** button wired through the existing `runAction` pattern
  (`POST /api/v1/runs/{id}/wrap-up`, toast + silent refresh).
- **Run details modal** (`openRunDetails`): adds an "Ends at" row
  when set.

## Scheduler changes

Inside the per-run loop of `scheduler_tick`:

- parse `ends_at`; when `now >= ends_at` (or set by wrap-up):
  - `cancel_unstarted_tasks` (idempotent),
  - skip the dispatch step for the run,
  - keep verification / auto-merge / auto-review / integration steps.
- a wrapping-up run is never landed by the scheduler: once its work
  is complete it simply stays `running`, land-ready, until the user
  approves landing with the normal Land action.

`land_run` is refactored so the handler stays thin and the landing
core is a separate `land_run_inner` step.

## Tests

- **Store**: persistent run round-trip with `ends_at`; legacy-DB
  migration adds the column; `cancel_unstarted_tasks` cancels only
  `draft` / `ready` / `blocked` and clears dispatch state.
- **Daemon handlers**: `create_run` accepts persistent + ends_at,
  rejects persistent without ends_at, rejects a past ends_at;
  `wrap-up` cancels not-started tasks, sets ends_at, is idempotent,
  and conflicts on terminal runs.
- **Scheduler**: a persistent run past its deadline stops dispatching
  and cancels not-started tasks, but is never merged automatically —
  it stays `running` and land-ready until the user approves landing.
- **MCP / CLI**: `run_create` persistent arguments and validation;
  `--ends-at` flag parsing.
- **UI endpoints**: `/api/v1/ui/runs` surfaces `mode` and `ends_at`.

## Out of scope

- The operator agent does not get new persistent-specific prompts;
  deadline awareness rides on the existing run/task tools.
- No automatic task generation for persistent runs — the operator
  keeps creating tasks until wrap-up, same as today.
- Recurring / scheduled persistent runs (ChatGPT-style cron) are not
  part of this mode.
