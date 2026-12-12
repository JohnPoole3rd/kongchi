# Operator console

The daemon serves a local web console at the root URL:

```sh
kongchi daemon
# http://127.0.0.1:8787/
```

The console is **loopback only**. If the daemon binds to a non-loopback
address, the web routes are not mounted at all and a warning is logged. This is
deliberate: the UI can read state, write configuration, and drive the operator
agent, so it should not be exposed on a network without an authentication
layer.

## Users and authentication

The console requires a password sign-in. On first start, the daemon writes a
`0600` control token to `<runtime_dir>/control.token`; the setup screen asks for
that code before it creates the first administrator. The same token is used by
local CLI commands, so it is an administrator credential: keep it private.

There are two permission levels:

- **Administrator** — manage console users, grant or revoke repository access,
  change global settings, view diagnostics/usage/archive, add or remove
  repositories, edit repository settings, and approve repository devshells.
- **User** — use the normal console workflow only inside repositories an
  administrator has granted. Users cannot see other repositories in the
  overview, run lists, search, tasks, inbox, agents, notes, git, or files, and
  direct run/task/session API requests are checked against the same grant.

Users have a name, a display color, and an optional administrator tag. Passwords
are stored as Argon2id hashes. Sessions are random 256-bit tokens stored hashed
in SQLite and sent as an `HttpOnly`, `SameSite=Strict` cookie with a 12-hour
lifetime. The console invalidates sessions when a user is disabled, deleted, or
has their password reset. The local CLI authenticates with the `0600` control
token instead of a browser session.

Administrator actions are written to a bounded audit table. Operator messages
are prefixed with `[name]` before they reach the operator, and the
**Settings → Users → Recent actions** list shows the user, action, repository,
status, and time for console mutations.

## Tabs

Diagnostics, Usage, and Settings are administrator-only. Regular users see the
other tabs, scoped to the repositories an administrator has granted.

- **Overview** — counts for active agents, inbox, tasks, and spend; an active
  agent table; up to eight recent runs with status, spend, and land/plan
  actions; and up to twelve recent tasks. Plan approvals are available here.
- **Runs** — every run for the selected repository with its target branch,
  landing readiness, and blocking tasks. **New run** creates a run without the
  CLI (goal, base branch, mode, risk, budget). Each open run has **Add task**
  (title, files/scope, role, risk, priority, budget, optional immediate queue),
  and task cards expose **Details** with the change set, evidence, reviews,
  agent messages, and the task's owned files. Plan-approval runs expose
  **Open planner**, an editable task graph. It lays out tasks by dependency
  depth, draws every edge, flags overlapping file scopes, shows the repository
  checks, and expands the architect's `plans/<run-id>` note. Selecting a task
  edits its title, priority, budget, and owned files and checks its
  dependencies; **Approve plan** stays disabled while the plan has blocking
  issues, such as no tasks, and otherwise releases every draft task to the
  scheduler. **Open run** opens a full run workspace for any state: a live
  dependency graph, run health, a selectable task table with bulk queue, retry,
  retry-review, merge, and cancel actions, an activity timeline, and the plan
  note. **Environment** shows the active Nix source, lets the operator edit
  run packages and build a pinned package environment, and shows detected
  repository devshell revisions with **Approve**, **Reject**, and **Retry**
  controls. A devshell revision is hashed from the run's base commit; any
  change to the tracked Nix files creates a new revision that a human must
  approve before it is captured or used. Unapproved or failed devshells fall
  back to operator packages and then the baseline. **Health** explains
  scheduler pauses, agent-slot saturation, budget stops, unmet dependencies,
  scope waits, and retry backoff. **Report** builds a landing review with task
  states, reviews, check counts, spend, and a copyable/downloadable Markdown
  run report; **Duplicate** copies the plan,
  tasks, dependencies, scopes, and plan/spec notes into a new plan-approval run.
  Task details add structured review findings, **Create follow-up task**,
  **Nudge agent**, and **Re-run checks**. Run and task links are deep-linkable
  through `#runs/<id>` and `#tasks/<id>`. Overlapping file
  scopes in the same run are serialized: the later task waits until the owner
  merges or is cancelled, and the Runs view shows `waiting on …`. When no checks are
  configured or detected, the card
  shows **unverified**: review can continue, but automatic merge is blocked
  until a human merges it or adds checks. A run whose tasks are all merged or cancelled has a **Land**
  button. Landing updates the target branch,
  writes the landing record, then deletes the run’s task branches, its run
  branch, and its worktrees. Landed runs show **Clean up branches (N)** only
  while that run still has branches; after cleanup the action is replaced by
  “no branches left”. Each run also has an **×** delete action that removes
  the run, its tasks, branches, worktrees, and landing bundle. Deletion is
  refused while any of that run's agents are active. Branches left by runs
  that no longer exist in the database are listed as orphan branches and can
  be removed from the same tab.
- **Search** — searches run goals, task titles, note paths/bodies, review
  notes and findings, agent messages, and changed file paths. It searches all
  repositories by default, with a **This repository only** filter. Selecting a
  result switches to the owning repository and opens the run workspace, task
  details, note, or file history. `Ctrl/Cmd+K` opens Search.
- **Git** — a read-only branch and commit browser for the selected repository.
  The left rail shows local branches and a lane graph of recent commits, with a
  **Changes** view for runs and task change sets. Selecting a branch, commit,
  run, task, or changed file opens its diff on the right using the same
  line-numbered diff style as playbook proposals. Inbox change-set files and
  run/task diff buttons open directly in this tab.
- **Notes** — the repository playbook plus shared agent notes. Operator
  proposals appear here and require explicit human **Approve** or **Reject**.
  Worker and reviewer prompts automatically receive the approved playbook and
  bounded slices of `plans/<run-id>`, `tasks/<task-id>/spec`, and a
  pinned-note index; worker prompts also receive unread agent messages.
  Reviewer prompts additionally receive the current task's handoff, and an
  integrator additionally receives sibling task handoffs. Red-team prompts
  receive none of these. Injected note slices are cut at a byte cap and marked
  as truncated. Shared notes use implicit folders in the note path
  (`build/commands`, `tasks/tsk_…/handoff`). Agents write non-pinned notes; the
  operator and human can pin, edit, move, and delete any note. Notes never
  enter the repository.
- **Inbox** — plan-approval runs and draft, changes requested, blocked,
  submitted/reviewing, and approved tasks. Each card shows the latest review,
  the change-set head and files, images attached by agents with
  `task_attach_image`, and actions: queue a draft, retry, approve,
  approve + merge, merge, cancel. A draft task blocks landing until it is
  queued or cancelled, so it always appears here. Pending operator playbook
  changes appear as normal inbox cards in the repository group, showing a
  unified diff against the current playbook plus **Approve** / **Reject**
  actions. Blocked tasks with a change set also offer **Retry
  review**, which requeues the existing change set without rerunning the
  implementer. Review notes render as Markdown. A merge conflict shows its conflicted files on the card. While a
  conflict is being resolved the card says so and hides approve/merge; if
  resolution fails it says manual resolution is required, and the resolver
  task appears as a blocked task to retry.
- **Agents** — a live network graph of active agents and inter-agent message
  links, with a pulse when a new message is sent, plus recent sessions. The
  session list shows recent sessions for the selected repository, paged at 20
  per page, with **Inspect**, **Context**, **Transcript**, and **Stop** actions.
  **Context** shows the exact labeled prompt sections the agent received, with
  byte and estimated-token counts for each section. **Transcript** shows the
  OpenCode message stream captured before the session was deleted, including
  assistant text and tool calls/results.
- **Diagnostics** — doctor output, host info and config, the sandbox probe,
  broker history, and external host-config generation. Agent sessions live in
  the Agents tab.
- **Usage** — total spend, run and task counts, spend by repository, broker
  request/error counts, and provider traffic. Model spend is recorded in USD.
- **Operator** — the repo-scoped operator chat. The operator plans and
  delegates but has no file or shell tools; it ends its turn after acting and
  is woken when an agent messages it or a task becomes `blocked`. Blocked-task
  notifications are sent once per block, so the operator can retry, cancel, or
  adjust the task without polling.
- **Settings** — administrator only. Sub-tabs for **General**, **Models**,
  **Providers**, **Broker clients**, **Repository**, **Users**, and
  **Advanced**. Users creates accounts, sets names/colors/passwords and the
  administrator tag, grants repository access, and shows recent attributed
  actions. General covers the
  managed OpenCode restart, automation toggles, a live **Pause/Resume**
  dispatch gate, desktop-notification permission, parallel agent sessions, and
  a **Restart Kongchi** action. Restart is refused while agents or an operator
  turn are active. Models sets role models and applies immediately to new
  runs, dispatches, and chat turns; providers/API keys/OAuth and
  broker clients are managed live; Repository edits that repo’s
  `.kongchi/repo.toml` and offers **Preflight**, which checks the git root,
  config, base branch, configured checks, OpenCode host, and sandbox probe.
  Advanced holds scheduler timing and sandbox limits; broker networking lives
  under Broker clients. New runs also show the repository preflight before
  creation.
- **Repository sidebar** — one entry per repository. A repository is always
  selected; the first repository is selected automatically. Selecting a repo
  filters the inbox, runs, and overview, scopes the operator, and pre-selects
  that repo’s settings. The selection is kept in `?repo=` so a reload stays on
  the same repository. Each row has a **×** control that removes it from the
  sidebar; the repository and its runs stay on disk. Add the same path again
  to bring it back. A removed repository stays hidden even though its runs
  still exist.

Settings tabs are deep-linkable (`#settings/hosts`, `#settings/providers`, …).
The header shows managed OpenCode status (including “restart needed”), broker
and MCP state, and the inbox count. One five-second cycle refreshes the visible
tab (Overview, Runs, Search, Git, Notes, Inbox, Agents, Diagnostics, Usage,
Operator, or Settings). It pauses while the page is hidden, an action or chat
turn is busy, or a modal is open. Selecting a tab (or clicking the active tab) refreshes
immediately, and the Overview, Runs, Git, Usage, and Archive Refresh buttons
request an on-demand refresh. The Agents tab defaults to active sessions; “show all”
includes recent inactive sessions. Usage provides telemetry windows, review
churn, provider traffic, and an on-demand archive view that is loaded separately
from the five-second poll.

## Agent activity

The Agents tab shows the task pipeline, recent OpenCode sessions, and recent
inter-agent messages. Messages are the durable `message_send` exchanges scoped
to the selected repository, with sender/recipient roles and task titles.

## Operator bridge

The **Operator** top tab opens the operator for the selected repository.
Each repository has its own `kongchi-operator` session, chat history, and
workspace. The operator tab always follows the selected repository.

Chat accepts image attachments when the selected model supports vision; images
are sent to OpenCode as data URLs. **New chat** clears the repository’s
operator session and history.

The operator has a restricted MCP toolset, scoped to its repository:

- `operator_context` — confirm the bound repository and counts
- `operator_inbox` / `operator_ack` — read and acknowledge agent messages
- `agent_message` — message a task agent
- `run_list`, `run_get`, `run_create`
- `task_list`, `task_create`, `task_update_state`
- `review_inbox`

`run_create` defaults to the bound repo, and every tool rejects runs or tasks
from another repository. The operator can turn a conversation into runs and
tasks, inspect status, and retry or hold work. It cannot edit code. Operator
tools are only enabled for the session recorded in `operator_sessions`; other
agent sessions receive an error if they try to call them.

The managed OpenCode profile includes the operator agent. Kongchi starts its MCP
server automatically, like the broker, and gives managed OpenCode a generated
token, so chat works without `--mcp-root`/`--mcp-token`. External hosts can be
given a fixed token with `--mcp-token` and regenerated with
`kongchi host config ... --model-operator <model>`. If no host is running, the
chat panel reports it instead of failing silently.

## Active delegation

Task agents can send structured messages to the repository operator with
`operator_message` (`report`, `question`, `escalation`, `handoff`, or `note`).
The message can include a JSON `data` payload. Messages are stored in
`operator_messages`; a background
waker starts the operator turn for the affected repository, then the operator
reads/acks messages and can create or adjust follow-up tasks. Agent messages
are rate-limited to 20 per task per hour.

The operator can message a task agent with `agent_message`. Agent-to-operator
messages are durable and persisted with the operator reply.

## Managed OpenCode host

By default the daemon starts and supervises `opencode serve` on a free loopback
port with a dedicated broker-backed profile under
`<data_dir>/opencode-host`. The profile uses a broker host named
`kongchi-managed`, gets its provider `baseURL` overrides from the broker, and
keeps the real credentials out of OpenCode.

The General settings tab shows the mode, current endpoint, last error, and a
**Restart OpenCode** button. Set **Parallel agents** there to cap concurrent
OpenCode sessions; that limit applies immediately. Advanced → Sandbox shows
whether cgroup limits are active, disabled, or configured but unavailable. Adding, editing, or deleting a provider restarts the
host automatically when no task agents or operator turn are active; otherwise
the host is marked stale so a restart does not kill in-flight work.

To attach to an external host instead, set `[opencode] external = true` and
configure `server`/`password_file`. That path still requires the host profile to
use the broker.

## Providers, API keys, and OAuth

The **Providers** settings tab writes the broker providers file
(`broker-providers.json` by default, encrypted when `encryption_key_file` is
set). Secret fields are never returned to the browser; blank secret inputs keep
the existing value. The provider form supports `bearer`, `x-api-key`, generic
`oauth`, and `openai-oauth`. Upstream and OAuth URLs may use `http` or `https`
on any host.

Saving, editing, or deleting a provider is validated, persisted atomically, and
applied to the running broker immediately. No daemon restart is needed.

## Broker clients

The **Broker clients** tab creates client tokens, shows each client’s enabled state,
provider/model policy, and admin flag, and supports enable/disable, rotate, and
delete. A new or rotated token is shown once; copy it into the OpenCode client
(`kongchi host config --broker-url ... --broker-token ...`). The tab also shows
the external-client setup command.

The broker itself is always on; there is no enabled switch. A fresh install
starts with empty clients and providers, and the console is the supported way to
add them. The managed OpenCode process uses the `kongchi-managed` client
automatically.

## Security notes

- Web routes and the control API are mounted only when the daemon’s bound
  address is loopback. A non-loopback bind keeps `/health` and the
  bearer-authenticated MCP routes, and returns 404 for the rest of the API.
  Console requests still require a session (or the local control token), and
  administrator-only routes check the user record. The loopback request guard
  still applies to MCP, so a remote MCP client needs an authenticated tunnel or
  reverse proxy that presents a loopback `Host`.
- The console is password-protected, but it is still loopback-only. Do not
  place it behind a plain reverse proxy without TLS and an additional access
  layer. The session cookie is not marked `Secure` for plain loopback HTTP; if
  it is proxied over HTTPS, terminate TLS in front of the daemon and keep the
  daemon itself on loopback.
- The control token in `<runtime_dir>/control.token` is a local administrator
  credential. It is mode `0600`; do not copy it into the browser, logs, or a
  shared account. The first-run setup screen requires it.
- Approving a repository devshell runs repository shell hooks as the daemon
  user. Only administrators can approve devshells, and the run's base commit is
  still hashed and revision-bound.
- The loopback request guard applies to the whole daemon API, not only the
  console routes: a loopback `Host` (or `localhost`), a matching loopback
  `Origin` when one is sent, `Sec-Fetch-Site: same-origin`/`none`, and
  `content-type: application/json` on mutations. This blocks cross-site simple
  requests and DNS-rebinding attempts; it is not a substitute for
  authentication if the daemon is exposed.
- MCP session registration only accepts a task's own worktree or an operator
  workspace. Other paths are rejected.
- The provider and host tables are mutable live from the console. Changes are
  validated and written atomically, and secrets are never returned to the
  browser.
- Repository settings can add check commands that run in the sandbox. They are
  trusted local operator input.
- The operator can create tasks with any budget up to its task defaults. Budget
  limits and review gates still apply.
