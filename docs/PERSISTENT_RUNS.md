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
3. **Completion**: once no unfinished tasks remain and the normal
   landing gates pass (redteam gate when configured, integration
   gate), the scheduler auto-lands the run (`done` + landing
   bundle), reusing the same logic as the human `land` action. If
   gates do not pass, the run stays `running` and is handed to a
   human, who sees the usual landing blockers and the Land / Cancel
   actions.

Budget exhaustion still skips the run independently of the deadline.

## Early wrap-up

`POST /api/v1/runs/{id}/wrap-up` — available for any run that is not
`done`, `cancelled`, or `deleting` (idempotent):

1. cancels all not-started tasks (`draft`, `ready`, `blocked`);
2. sets `ends_at` to now, which puts the run into the wrap-up phase
   (stop dispatching new work, let in-flight work finish, auto-land
   when it completes).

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
- after the other steps, when the run is in wrap-up and
  `unfinished_tasks` is empty and the landing gates pass, call the
  extracted `land_run_inner` (the `land_run` handler body, reused by
  both the HTTP handler and the scheduler); gate failures simply
  leave the run for a human.

`land_run` is refactored so the handler stays thin and the core is
callable from the scheduler.

## Tests

- **Store**: persistent run round-trip with `ends_at`; legacy-DB
  migration adds the column; `cancel_unstarted_tasks` cancels only
  `draft` / `ready` / `blocked` and clears dispatch state.
- **Daemon handlers**: `create_run` accepts persistent + ends_at,
  rejects persistent without ends_at, rejects a past ends_at;
  `wrap-up` cancels not-started tasks, sets ends_at, is idempotent,
  and conflicts on terminal runs.
- **Scheduler**: a persistent run past its deadline stops dispatching,
  cancels not-started tasks, and auto-lands once work completes;
  gate failures leave the run running.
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
