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

## Tabs

- **Overview** — active agents, tasks needing attention, recent runs and
  tasks, spend, and broker activity. Runs can be approved and landed here.
- **Inbox** — changes requested, blocked, submitted/reviewing, and approved
  tasks. Each card shows the latest review, the change-set head and files, and
  actions: retry, approve, approve + merge, merge, cancel.
- **Agents** — active and recent OpenCode sessions with role, state, task, and
  host.
- **Usage** — spend by repository, run counts, and broker request/error
  counts. Kongchi records model spend in USD; token counts are not stored.
- **Settings** — sub-tabs for **Global**, **Providers & keys**, **Broker hosts**,
  and **Repo settings**. Global covers `kongchi.toml` values, sandbox/tmpfs
  limits, broker limits, and model selection; providers/API keys/OAuth and
  broker hosts are managed live; repo settings edit that repo’s
  `.kongchi/repo.toml`.
- **Repo tabs** — one tab per repository, plus “All repos”. Selecting a repo
  filters the inbox and pre-selects that repo’s settings.

Settings tabs are deep-linkable (`#settings/hosts`, `#settings/providers`, …).
The header shows the configured OpenCode host, broker state, a live-refresh
timestamp, and the inbox count. The console refreshes every five seconds except
while a modal, an action, or the operator chat is active.

## Operator bridge

The **Operator** button opens a chat with the `kongchi-operator` agent. It is a
normal OpenCode session with a restricted MCP toolset:

- `run_list`, `run_get`, `run_create`
- `task_list`, `task_create`, `task_update_state`
- `review_inbox`

The operator can turn a conversation into runs and tasks, inspect status, and
retry or hold work. It cannot edit code. Operator tools are only enabled for
the chat session recorded in `operator_sessions`; other agent sessions receive
an error if they try to call them.

Generate or regenerate a host so it includes the operator agent:

```sh
kongchi host config --dir <host> ... \
  --model-implementer deepseek/deepseek-flash \
  --model-reviewer deepseek/deepseek-flash \
  --model-operator deepseek/deepseek-flash
```

The daemon must run with MCP enabled (`--mcp-root` and `--mcp-token`) for chat
to work. If no OpenCode host is configured, the chat panel reports the missing
host instead of failing silently.

## Providers, API keys, and OAuth

The **Providers & keys** settings tab writes the broker providers file
(`broker-providers.json` by default, encrypted when `encryption_key_file` is
set). Secret fields are never returned to the browser; blank secret inputs keep
the existing value. The provider form supports `bearer`, `x-api-key`, generic
`oauth`, and `openai-oauth`.

Saving, editing, or deleting a provider is validated, persisted atomically, and
applied to the running broker immediately. No daemon restart is needed.

## Broker hosts

The **Broker hosts** tab creates host tokens, shows each host’s enabled state,
provider/model policy, and admin flag, and supports enable/disable, rotate, and
delete. A new or rotated token is shown once; copy it into the host
(`kongchi host config --broker-url ... --broker-token ...`). The tab also shows
the exact host setup command.

The broker itself is always on; there is no enabled switch. A fresh install
starts with empty hosts and providers, and the console is the supported way to
add them.

## Security notes

- Web routes are mounted only when the daemon’s bound address is loopback.
- The console uses the same unauthenticated loopback API as the rest of the
  daemon. Do not place it behind a plain reverse proxy without authentication.
- Console requests must present a loopback `Host` (or `localhost`), a matching
  loopback `Origin` when one is sent, `Sec-Fetch-Site: same-origin`/`none`, and
  `content-type: application/json` on mutations. This blocks cross-site simple
  requests and DNS-rebinding attempts; it is not a substitute for
  authentication if you expose the console.
- The provider and host tables are mutable live from the console. Changes are
  validated and written atomically, and secrets are never returned to the
  browser.
- Repository settings can add check commands that run in the sandbox. They are
  trusted local operator input.
- The operator can create tasks with any budget up to its task defaults. Budget
  limits and review gates still apply.
