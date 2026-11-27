# Area E — Runs-tab New run / Add task / Details UI logic

Task: `tsk_732d605880ca4933bbe86e7505ba4bd5`  
Run: `run_97fcf7f1af464639bd4e5b932ecad1a8`  
Branch: `agent-coordination`

## Paths touched
- `crates/kongchi/src/commands/daemon/web/app.js` (production UI logic)
- `audit/run_97fcf7f1af464639bd4e5b932ecad1a8/ui-repro.mjs` (DOM-stub regression harness)

No server route, Rust, or prompt files changed.

## Confirmed defects, expected vs observed

1. **Default Add-task budget blocked the form**
   - Expected: Add task defaults to budget `0.25` and Save posts it.
   - Observed: `fieldText` rendered number inputs with `step="1", min="0"`; `0.25` is `stepMismatch`, so the browser blocks submit and `openModal.onsubmit` never runs.
   - Fix: added a `step` argument to `fieldText`; run/task budget fields pass `"any"`, other integer fields keep `"1"`.

2. **Enter in New run / Add task discarded input**
   - Expected: Enter submits the form with Save.
   - Observed: Cancel was the first default-submit button (`type` omitted), so implicit Enter submission activated Cancel and `openModal` closed the dialog without saving.
   - Fix: Cancel/Close are `type="button"` with an explicit `close()` handler; Save is `type="submit"`.

3. **Queue failure duplicated the task on retry**
   - Expected: If POST creates the task but PATCH `state:"ready"` fails, retrying Save retries only the queue operation.
   - Observed: every Save re-POSTed `/api/v1/runs/{id}/tasks`, creating a second draft task.
   - Fix: `openAddTask` keeps `createdTask` in the modal closure and skips POST once creation succeeded.

4. **Task Details never rendered evidence output**
   - Expected: evidence shows `output_tail` from the API `Evidence` payload.
   - Observed: UI read `item.output`, which does not exist, so the section always showed `(no output)`. It also made 4 requests although `/packet` already returns task, changeset, evidence, and reviews.
   - Fix: Details consumes the packet payload and renders `item.output_tail`.

5. **No per-run Details entry on the Runs tab**
   - Expected (run plan): per-run `Details` entry using `GET /api/v1/runs/{id}` plus tasks.
   - Observed: run cards only exposed Add task/Delete; no run detail surface.
   - Fix: added a `Details` button to every run card and `openRunDetails`, which reads the bare Run from `GET /api/v1/runs/{id}` and tasks from `GET /api/v1/runs/{id}/tasks` (confirmed with area D; also accepts `{run,tasks}` if a caller pre-joins them).

6. **Details could show another run / stale data**
   - Expected: Details shows only the requested run; a late response cannot overwrite a newer selection.
   - Observed: two overlapping fetches could resolve out of order and replace the modal.
   - Fix: `detailRequestSeq` guard, response id check, loading modal, and error close/toast.

7. **Add-task role list omitted the documented red-team role**
   - Expected: operators can create `role: "redteam"` tasks (README).
   - Observed: select offered implementer/architect/integrator only.
   - Fix: added `redteam`. (Coordination note sent to area D to keep that role valid.)

8. **Late Add task after an integrator exists**
   - Expected (area C + operator follow-up): once a run has an integrator task in any state other than `cancelled`, the Runs-tab Add task control is hidden with a visible reason; a server 409 `integration_closed` must preserve the user's input.
   - Observed: Add task stayed enabled, so a late code task could be created but never integrated.
   - Fix: `renderRuns` probes `GET /api/v1/runs/{id}/tasks` for runs that have tasks, records the integrator state, and `renderRunCard` replaces Add task with "Integration started — start a new run to add work". `openAddTask` also handles 409 `integration_closed`: it marks the run, refreshes the list, keeps the modal and input open, and lets the server message toast.

## Repro

Harness loads `app.js` in a Node `vm` with a minimal DOM, stubs `fetch`, and drives the real handlers (`openNewRun`, `openAddTask`, `openTaskDetails`, `openRunDetails`). It does not reimplement UI logic.

After fix:

```sh
node --check crates/kongchi/src/commands/daemon/web/app.js
node audit/run_97fcf7f1af464639bd4e5b932ecad1a8/ui-repro.mjs crates/kongchi/src/commands/daemon/web/app.js
```

Observed after (Node 24.22.2, absolute binary path used in the sandbox; 10 checks):

```text
PASS numeric fields allow fractional budgets
PASS modal Cancel is not a submit button
PASS Add task submits default 0.25 budget and queues once
PASS Add task retry after queue failure does not duplicate the task
PASS Details renders evidence output_tail
PASS Add task offers the documented red-team role
PASS Run Details shows only the selected run
PASS Run Details ignores an out-of-order response from another run
PASS Add task is hidden once Details shows an integrator
PASS Add task 409 integration_closed preserves input and closes the control
ALL UI CHECKS PASSED
```

Pre-fix snapshot (`app.js` copied before these edits; the two integration-gate checks were added after the operator follow-up): 7 failing checks:

```text
FAIL numeric fields allow fractional budgets: run budget step must accept fractions ('1' !== 'any')
FAIL modal Cancel is not a submit button: Cancel must not be the implicit Enter submitter (null !== 'button')
FAIL Add task retry after queue failure does not duplicate the task (2 !== 1)
FAIL Details renders evidence output_tail: evidence output_tail must be shown
FAIL Add task offers the documented red-team role: missing 'redteam'
FAIL Run Details shows only the selected run: context.openRunDetails is not a function
FAIL Run Details ignores an out-of-order response from another run: context.openRunDetails is not a function
```

## Suite note

`cargo test -p kongchi --offline --no-run` cannot resolve dependencies in this sandbox (`no matching package named 'aes-gcm' found ... crates.io index`); the workspace is not vendored and only loopback network is allowed. This is an environment limitation, not a test failure. No Rust files were changed by this task.
