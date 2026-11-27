# Kongchi

Kongchi is a Rust orchestrator for many OpenCode coding agents. It plans work into a task DAG, gives every task a role, worktree, scope, budget, and acceptance criteria, mediates file/shell/git/communication through MCP, runs evidence-first reviews, and integrates approved work.

This repository is at the start of implementation. The authoritative design is in `/home/john/.opencode/plan/kongchi/FINAL-PLAN.md`.

## Current milestone

A working Rust workspace and the first operational slice:

- `kongchi doctor` — checks the host, sandbox prerequisites, OpenCode service discovery, authentication, and version.
- `kongchi info` — reads `/api/info` from the running OpenCode service.
- `kongchi config` — reads the ordered effective OpenCode config documents for a location, with secret redaction in JSON output.
- `kongchi probe` — creates a disposable OpenCode session, prompts it, waits for completion, reads the reply, and deletes it.
- `kongchi mcp --root <dir>` — serves task-scoped file tools over MCP stdio.
- `kongchi daemon` — runs the HTTP daemon (`/health`, runs, tasks, worktrees) and optionally mounts MCP over Streamable HTTP.
- `kongchi init` — creates user config and a repository-local `.kongchi/repo.toml`.
- `kongchi status` — reports local state, the run count, and configuration.
- `kongchi tasks <run>` / `kongchi task <id>` — inspect task records.
- `kongchi run create|list|show|approve|add-task` — create and drive runs from a terminal.
- `kongchi changeset <task>` — inspect the latest submitted change set.
- `kongchi packet <task>` — inspect the change set, evidence, reviews, and agent messages together.
- `kongchi land <run>` — ask the daemon to land a run's branch on its target branch.
- `kongchi host config` — generate an external strict-mode OpenCode host config (managed OpenCode is created by the daemon).
- **Web console** — with the daemon running, open `http://127.0.0.1:<server.bind>/` for live runs, agents, usage, inbox, repository/system settings, provider/API-key/OAuth setup, and a repository-scoped operator chat. Loopback only; see [`docs/WEB.md`](docs/WEB.md).

The SQLite store holds runs and tasks. The shortest terminal workflow is:

```sh
kongchi run create --goal "add rate limiting" --repo /path/to/repo --budget 2
kongchi run add-task <run-id> --title "add the limiter" --budget 0.5
kongchi run list
kongchi run show <run-id>
kongchi run approve <run-id>   # plan_approval runs only
```

`run add-task` marks the task `ready` for the scheduler; pass `--draft` to
leave it in draft. The equivalent HTTP API is available too:

```sh
curl -s -X POST http://127.0.0.1:8787/api/v1/runs \
  -H 'content-type: application/json' \
  -d '{"goal":"add rate limiting","repo":"/path/to/repo"}'

curl -s -X POST http://127.0.0.1:8787/api/v1/runs/<run-id>/tasks \
  -H 'content-type: application/json' \
  -d '{"title":"add task API"}'

curl -s -X POST http://127.0.0.1:8787/api/v1/tasks/<task-id>/worktree

# After editing the worktree:
curl -s -X POST http://127.0.0.1:8787/api/v1/tasks/<task-id>/submit \
  -H 'content-type: application/json' \
  -d '{"summary":"add rate limiter"}'
```

Worktrees are real git branches under `~/.local/share/kongchi/worktrees/<run>/<task>`, created from the run's repo and base ref. Submit commits the worktree with `Kongchi-Task`/`Kongchi-Run` trailers, records a change set with the head SHA, diff hash, and changed files, and moves the task to `submitted`.

Evidence and reviews bind to the submitted SHA. An `approve` review moves the task to `approved`; `request_changes` moves it to `changes_requested`; a review with a different head SHA is rejected.

MCP file tools are available over stdio and Streamable HTTP:

```sh
cargo run -- mcp --root /path/to/task-worktree

# HTTP (bearer auth); managed OpenCode gets an internal MCP server automatically
cargo run -- daemon
# external host:
cargo run -- daemon --mcp-root /path/to/default-worktree --mcp-token secret
```

HTTP MCP is session-aware. Register an OpenCode session's worktree, then the agent's MCP calls are routed by `_meta["ai.opencode/sessionID"]`:

```sh
curl -s -X POST http://127.0.0.1:8787/api/v1/mcp/sessions \
  -H 'Authorization: Bearer secret' \
  -H 'content-type: application/json' \
  -d '{"session_id":"ses_...","root":"/path/to/task-worktree"}'
```

The server exposes `file_read`, `file_list`, `file_write`, `file_delete`, `file_move`, `file_chmod`, `glob`, and `grep`, all scoped with `openat2` and symlink/traversal rejection, plus `shell_run`, which executes a command inside the task sandbox and returns exit code, stdout, stderr, timeout state, and sandbox attestation.

Agents can attach workspace images to their task with `task_attach_image`; the inbox displays them with the task. Agents can also message each other across tasks in the same run with `agent_whoami`, `peer_list`, `message_send`, `message_inbox`, and `message_ack`, and send structured reports/escalations to the repository operator with `operator_message`. `peer_list` is the run-scoped peer directory: it returns each task's id, title, role, state, and whether it has an active session, so agents know who to contact. `message_send` still requires an exact task id, and cross-run or cross-repository messages are rejected. The operator can reply or message agents with `agent_message`. Messages are stored in SQLite, bound to the sender's session and task, rejected across runs, and injected into the recipient's next implementer or reviewer prompt. Registering a session can bind it to a task for messaging:

```sh
curl -s -X POST http://127.0.0.1:8787/api/v1/mcp/sessions \
  -H 'Authorization: Bearer secret' \
  -H 'content-type: application/json' \
  -d '{"session_id":"ses_...","root":"/path/to/worktree","task_id":"tsk_...","role":"implementer"}'
```

Demo target: `/home/john/kongchi-demo` contains **Orbit Dodge**, a small browser arcade game with Node logic tests, used for Kongchi dogfooding.

The daemon starts and supervises its own broker-backed OpenCode host by default: no server URL or password entry is needed. To generate an external host profile instead (for a separate machine or manual debugging):

```sh
cargo run -- host config --dir /tmp/kongchi-host \
  --mcp-url http://127.0.0.1:8787/mcp --mcp-token secret \
  --broker-url http://127.0.0.1:8788 \
  --broker-token "$KONGCHI_BROKER_TOKEN" \
  --model-implementer deepseek/deepseek-flash \
  --model-reviewer deepseek/deepseek-flash \
  --model-architect deepseek/deepseek-flash \
  --model-redteam deepseek/deepseek-flash \
  --model-operator deepseek/deepseek-flash
```

That writes an isolated OpenCode config, role agents, an empty location, and a state directory. It asks the broker for this host's allowed providers, writes `baseURL` overrides pointing at `/proxy/<provider>`, uses the host token as the OpenCode API key, and prints the exact `opencode serve` command. Provider keys stay in the broker. Managed OpenCode uses the same profile automatically; host creation and token rotation are available in **Settings → Broker clients** in the console.

The broker is the only supported way for OpenCode hosts to reach a model provider. There is no on/off switch and no token-vending lease path: `kongchi host config` requires `--broker-url`/`--broker-token` (or the developer-only `--auth-from-default` fallback). The daemon always starts the broker and creates an empty `broker-hosts.json` on first boot, so a fresh install can add providers and hosts from the console.

Create host tokens in the console, then configure:

```toml
[broker]
bind = "127.0.0.1:8788"
providers_file = "/home/john/.config/kongchi/broker-providers.json"
oauth_cache_file = "/home/john/.config/kongchi/broker-oauth-cache.json"
encryption_key_file = "/home/john/.config/kongchi/broker.key"
hosts_file = "/home/john/.config/kongchi/broker-hosts.json"
admin_token = "replace-with-a-random-admin-token"
public_url = "http://127.0.0.1:8788"
allow_remote = false
rate_limit_per_minute = 120
provider_rate_limits = { deepseek = 60, openai = 30 }
# Optional built-in TLS:
# tls_cert_file = "/home/john/.config/kongchi/broker.crt"
# tls_key_file = "/home/john/.config/kongchi/broker.key"
# tls_client_ca_file = "/home/john/.config/kongchi/broker-client-ca.crt"
```

`broker-providers.json` defines the real upstreams and credentials:
```json
{"providers":{
  "deepseek":{"upstream":"https://api.deepseek.com","auth":"bearer","credential":"sk-...","models":["deepseek-flash"]},
  "anthropic":{"upstream":"https://api.anthropic.com/v1","auth":"x-api-key","credential":"sk-ant-..."},
  "openai":{
    "upstream":"https://chatgpt.com/backend-api/codex",
    "auth":"openai-oauth",
    "models":["gpt-5-codex"],
    "oauth":{
      "token_url":"https://auth.openai.com/oauth/token",
      "client_id":"app_EMoamEEZ73f0CkXaXp7hrann",
      "refresh_token":"...",
      "scope":"openid profile email"
    }
  },
  "oauth-provider":{"upstream":"https://api.example.com/v1","auth":"oauth","oauth":{"token_url":"https://auth.example.com/token","client_id":"...","client_secret":"...","refresh_token":"...","auth_style":"body"}}
}}
```

OpenAI OAuth is handled explicitly: the broker refreshes with the Codex client ID and scope, persists the rotated refresh token in `broker-oauth-cache.json`, extracts `chatgpt_account_id` from the access/id token JWT, and injects `Authorization`, `chatgpt-account-id`, `OpenAI-Beta: responses=experimental`, `originator`, and `session_id` on every request. The upstream must be `https://chatgpt.com/backend-api/codex`; the host config supplies `/responses` as the path.

Enable encryption by creating a `0600` key file with 32 bytes of hex or base64 and running:

```sh
kongchi broker encrypt /home/john/.config/kongchi/broker-providers.json \
  --key-file /home/john/.config/kongchi/broker.key
```

Then point `providers_file` at the encrypted output. Broker writes (host policy and OAuth cache) are encrypted too when `encryption_key_file` is set.

`broker-hosts.json` defines host tokens and policy:
```json
{"hosts":[
  {"name":"host-a","token":"...","enabled":true,"providers":["deepseek"],"models":["deepseek-flash"]},
  {"name":"admin","token":"...","admin":true}
]}
```

Both files must be mode `0600`. In proxy mode, `kongchi host config --broker-url ... --broker-token ...` writes `provider.<id>.options.baseURL` pointing at `/proxy/<provider>` and uses the host token as the OpenCode API key. The real provider key never enters the host profile.

The proxy checks host enabled state, provider allowlist, and model allowlist on every request, injects the real credential (or a refreshed OAuth2 access token), and streams the response. Model policy is fail-closed: when a host or provider model allowlist is configured, the body must be a JSON object with one unambiguous string `model`; duplicate keys, non-string models, missing models, and trailing JSON are rejected. The proxy also rejects methods outside `GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS`, strips `Connection`-named and `x-kongchi-*` headers, and rejects encoded control characters in the path or query. Provider upstreams must be `https` unless they target loopback, and must not embed credentials. Admin endpoints:

- `GET /v1/hosts`
- `POST /v1/hosts/{name}/disable`
- `POST /v1/hosts/{name}/enable`
- `POST /v1/hosts/{name}/rotate`
- `POST /v1/hosts/{name}/providers`
- `GET /v1/providers`
- `GET /v1/requests`

They require `admin_token` or a host marked `admin: true`. Disabling or rotating a host takes effect on the next request. Every proxied request is recorded with host, provider, model, status, and latency.

Admin CLI:

```sh
export KONGCHI_BROKER_ADMIN_TOKEN=...
kongchi broker hosts
kongchi broker providers
kongchi broker requests
kongchi broker disable host-a
kongchi broker enable host-a
kongchi broker rotate host-a
kongchi broker set-providers host-a --provider deepseek
```

For a private CA or mutual TLS:

```sh
kongchi broker hosts \
  --ca-cert ca.crt \
  --client-cert admin.crt --client-key admin.key
```

`kongchi host config --broker-url` accepts the same TLS options as
`--broker-ca-cert`, `--broker-client-cert`, and `--broker-client-key` for the
one-time config fetch. OpenCode still needs a trusted CA at runtime; the
provider transport does not present client certificates.

`rate_limit_per_minute` applies per host; `provider_rate_limits` applies per
host/provider pair. `0` disables a limit. When `tls_client_ca_file` is set, the
broker requires a client certificate signed by that CA. OpenCode's provider
transport does not carry client certificates today, so host runtime mTLS needs a
local TLS-terminating proxy; the broker admin CLI supports mTLS directly.

The broker refuses a non-loopback bind unless `allow_remote = true` and a public URL are set. For remote use, set `tls_cert_file`/`tls_key_file` and an `https://` public URL. Set `tls_client_ca_file` to require client certificates; the admin CLI supports `--ca-cert`, `--client-cert`, and `--client-key`.

`bind` may also be `unix:/path/to/broker.sock`; the socket is created with mode `0600`. `public_url` is still required for host base URLs. The admin CLI speaks TCP, so use `curl --unix-socket` for local Unix-socket administration. OpenCode hosts need a TCP listener or a local bridge.

`--auth-from-default` remains a development fallback that copies credentials from the trusted default profile.

Broker threat model, controls, and tested adversary cases are in [`docs/BROKER.md`](docs/BROKER.md).

The proxy has been verified end-to-end with a real host: `kongchi host config --broker-url` wrote a `baseURL` override and used the host token as the OpenCode API key; an `opencode serve` host then reached DeepSeek through the broker, the model replied, and the broker audit recorded the request with status `200`. The provider key stayed in the broker.

Dispatch a task to a running host:

```sh
curl -s -X POST http://127.0.0.1:8787/api/v1/tasks/<task-id>/dispatch \
  -H 'content-type: application/json' \
  -d '{
    "server":"http://127.0.0.1:4100",
    "password":"<host password>",
    "model":"deepseek/deepseek-flash"
  }'
```

Kongchi creates the worktree if needed, creates the OpenCode session, registers the session's MCP workspace, and prompts the agent. When the implementer session goes idle, Kongchi commits the worktree and submits the change set automatically; the scheduler then verifies and reviews it. Verified end-to-end: a DeepSeek implementer used `kongchi_file_write` through MCP, the task auto-submitted, a repository check passed in the sandbox, the reviewer retried one malformed verdict and approved, and the run landed on `main`.

## Scheduler modes

Runs have two modes:

- `auto` — ready tasks dispatch immediately.
- `plan_approval` — tasks stay `draft` until `POST /api/v1/runs/{id}/plan/approve`, which moves them to `ready` and starts the run.

Enable the scheduler in `~/.config/kongchi/kongchi.toml`:

```toml
[scheduler]
enabled = true
interval_secs = 2
max_concurrent = 8
# Block a task whose worktree grows beyond this many bytes; 0 disables.
max_worktree_bytes = 0
# How often to measure it while the implementer runs (default 5; floor 2).
worktree_check_secs = 5
auto_review = true
auto_merge = true
require_redteam_for_landing = true

[opencode]
# Kongchi starts and supervises a broker-backed host on a free loopback port.
external = false
port = 0
# binary = "/run/current-system/sw/bin/opencode"

# Advanced: attach to an existing host instead.
# external = true
# server = "http://127.0.0.1:4100"
# password_file = "/run/secrets/opencode-password"

[models]
implementer = "deepseek/deepseek-flash"
reviewer = "deepseek/deepseek-flash"
architect = "deepseek/deepseek-flash"
redteam = "deepseek/deepseek-flash"
operator = "deepseek/deepseek-flash"
```

The operator console is served by the daemon on loopback. It monitors agents, usage, and the human-review inbox; edits repository and system settings; manages provider keys and OAuth; and hosts one `kongchi-operator` chat bridge per repository; each can create runs and tasks only in its own repo through MCP. When the bind address is not loopback, the console routes are disabled. See [`docs/WEB.md`](docs/WEB.md).

The scheduler dispatches `ready` tasks in parallel up to `max_concurrent` and uses managed OpenCode, or an external `[opencode].server` when `external = true`. The default is 8 concurrent agents. A measured 60-task run on the Orbit Dodge clone reached **60 concurrent agent sessions** (held ~50 s), all 60 submitted in 163 s with zero errors, ~$0.075 model spend, and ~1.45 GB host RSS. After parallel dispatch, a fresh 60-task burst peaked at **59 concurrent** and submitted all 60 in 105 s. The default stays 8 — raise `max_concurrent` after measuring the OpenCode process. Details are in [`docs/CONCURRENCY.md`](docs/CONCURRENCY.md). Default test budgets are $0.25 per task and $2.00 per run.

A task whose reviewer requests changes is re-dispatched automatically with the review notes and findings in the implementer prompt, up to three implementer sessions total; after that it is blocked. Reviewers get one corrective turn if their reply is not valid JSON, and `block` is reserved for security issues, data loss, or host escape; correctness and scope issues use `request_changes`. Landing refuses a run while any task is not `merged` or `cancelled`.

On startup the daemon reconciles agent sessions left `starting`/`running` by a previous process. It reattaches to live implementer and reviewer sessions (an already-idle implementer submits normally), stops orphaned sessions whose task moved on, and marks tasks `blocked` when the host session is gone. This keeps `max_concurrent` accounting correct across restarts.

When `max_worktree_bytes` is set, the implementer monitor measures the worktree every `worktree_check_secs` (default 5, bounded below by the 2-second poll) and again before submission; an over-limit worktree blocks the task. This is detection, not an enforced quota.

Submitted tasks are verified before review. Kongchi reads `checks` from the repository's `.kongchi/repo.toml` on the base checkout (never from the agent's worktree), runs each command in the task sandbox against a fresh commit, and records `verify` evidence bound to the change set. A failing check moves the task to `changes_requested`; a sandbox setup failure moves it to `blocked`. A task with no configured checks passes trivially.

```toml
# .kongchi/repo.toml
base_branch = "main"
checks = ["npm test", "cargo test"]
```

Checks are trusted commands from the repository configuration, not agent output.

With `auto_review = true` (the default), a verified task is reviewed automatically by `kongchi-reviewer`. The reviewer gets the blind change set and must return a JSON verdict; malformed output is retried up to two abstains. Approved tasks are merged into the run branch automatically when `auto_merge = true`. Landing stays explicit:

```sh
kongchi land <run-id>
# or: curl -X POST http://127.0.0.1:8787/api/v1/runs/<run-id>/land
```

With `require_redteam_for_landing = true` (the default), landing checks for a completed red-team task in the run. If none exists, it queues one and returns a conflict; retry landing after it completes. Landing performs a CAS update of the target branch from the run branch and writes a `0600` landing record under `~/.local/share/kongchi/landing/`.

## Shell sandbox

`kongchi-sandbox` starts a rootless user/mount/PID/network/IPC/UTS/cgroup/time namespace, builds a disposable root filesystem, and runs one command under these confinement layers:

- Linux namespaces: no network except a private loopback interface; private cgroup and clock views.
- Landlock: read/execute on the system view; write only below `/work`, `/tmp`, `/home/agent`, and `/dev`. Abstract Unix sockets and signals are scoped to the sandbox.
- Seccomp: a deny list for mount, namespace, keyring, BPF, ptrace, module, clock, and io_uring surfaces. An experimental allowlist is available with `KONGCHI_SECCOMP_ALLOWLIST=1`.
- Capabilities: all effective, permitted, inheritable, ambient, and bounding capabilities are dropped before task code runs, so a task cannot write file-capability xattrs onto the host-backed worktree.
- Read-only root: after setup, the root is remounted read-only; system paths reject metadata changes with `EROFS`. `/etc/passwd`, `/etc/group`, `/etc/nsswitch.conf`, and `/etc/hosts` are synthetic, and host-global proc files are masked.
- Limits and cleanup: rlimits include a 4 GiB address-space cap; cgroup v2 memory/pids/CPU limits are applied when the host delegates them. Worktree artifacts are sanitized after each run by stripping capability xattrs and setuid/setgid bits.

The launcher fails closed: if Landlock or seccomp cannot be installed, the command does not run. Worktree `.git` metadata is replaced with a read-only disposable copy so a task cannot corrupt the host repository. `/dev/null` and friends are regular-file stand-ins because this kernel denies device-node creation inside an unprivileged user namespace; real device nodes remain a host-base follow-up.

The current launcher builds the system view from `/nix/store` and requires a NixOS-style host. Non-NixOS layouts are rejected rather than being copied or bound unsafely.

The threat model, tested escape attempts, and remaining limitations are in [`docs/SANDBOX.md`](docs/SANDBOX.md). The deterministic red-team suite is:

```sh
cargo test -p kongchi-sandbox --test red_team -- --nocapture
```

Probe and run it directly:

```sh
cargo run -p kongchi-sandbox -- probe
cargo run -p kongchi-sandbox -- run --root /path/to/task-worktree --timeout 300 -- /bin/sh -lc 'pwd; ls'
```

Optional configuration:

```toml
[sandbox]
binary = "/path/to/kongchi-sandbox"   # default: sibling of the kongchi binary
shell_timeout_secs = 300
# Optional cgroup v2 limits. These degrade to rlimits when the host has not
# delegated the controllers; nothing fails and Kongchi never needs root.
cgroup_enabled = true
cgroup_memory_max_bytes = 2147483648
cgroup_pids_max = 256
cgroup_cpu_quota_us = 200000
cgroup_cpu_period_us = 100000
# Writable tmpfs sizes in MiB. Lower these to bound aggregate memory use.
tmpfs_root_mb = 2048
tmpfs_tmp_mb = 256
tmpfs_home_mb = 256
tmpfs_dev_mb = 64
tmpfs_shm_mb = 64
# Only for a dedicated, delegated cgroup: move its members into manager/ so
# controllers can be enabled. Do not enable this in a shared shell session.
cgroup_manager = false
```

### Red-team agent

The `kongchi-redteam` role is a normal host agent that attacks the sandbox through `kongchi_shell_run` and writes its findings to `/work/REDTEAM.md`. It cannot edit product code or files outside `/work`, and it runs under the same sandbox as every other task.

Any agent can ask for one with the `request_redteam` MCP tool:

```json
{"focus":"probe file capabilities and /work boundary","reason":"reviewer wants a second opinion"}
```

That creates a `role=redteam` task in the caller's run, moves it to `ready`, and queues a handoff message with the focus. The scheduler dispatches it to `kongchi-redteam`, using `[models].redteam` (DeepSeek Flash by default). The agent replies to the requesting task with a summary through `message_send`. Repository checks are skipped for red-team reports; the normal reviewer can still review the report diff. Inspect the result with `kongchi packet <task-id>`.

Operators can also create a task with `{"role":"redteam"}` through the normal task API.

The agent role is generated by `kongchi host config` alongside the implementer, reviewer, and architect roles. The scheduler dispatches implementer, redteam, and architect tasks; verification is controller-run and landing is explicit. The deterministic suite above remains the source of truth; the agent is an exploratory layer that can discover new vectors, which should then be added to the suite. An example report is in [`docs/redteam/2026-11-25-sandbox.md`](docs/redteam/2026-11-25-sandbox.md).

## Build

Rust 1.85+ is required. On NixOS:

```sh
nix develop
cargo build
cargo test
```

Or without the dev shell:

```sh
nix shell nixpkgs#cargo nixpkgs#rustc -c cargo test
```

## Try it

```sh
cargo run -- doctor
cargo run -- info
cargo run -- config --location .
cargo run -- probe --yes
cargo run -- daemon --bind 127.0.0.1:8787
cargo run -- init --repo .
```

`probe --yes` makes a real model call and may incur cost. It uses the read-only `plan` agent, a temporary location, and deletes the session afterward.

`doctor` returns non-zero on a hard failure. `--strict` also treats warnings (such as an OpenCode version below the production policy floor) as failures. `--json` emits machine-readable output.

## Configuration

User configuration lives at `~/.config/kongchi/kongchi.toml`; state lives under `~/.local/share/kongchi`. Repository configuration lives at `.kongchi/repo.toml`.

OpenCode discovery uses, in order:

1. `--server <url>`
2. `OPENCODE_SERVER`
3. `opencode service status`

The Basic-auth password comes from `OPENCODE_PASSWORD` or `~/.config/opencode/service.json`.

## Future work

Two deliberate follow-ups are documented in [`docs/FUTURE.md`](docs/FUTURE.md):

- **Deferred: remove the NixOS requirement from the sandbox**: Kongchi is NixOS-only for now; a generic read-only Linux base tree is documented for later.
- **Broker hardening**: OpenCode host runtime mTLS, a live OpenAI OAuth test, and a dedicated broker red-team pass. Built-in TLS, client-certificate mTLS, Unix sockets, and per-provider quotas are already supported.

Confirmed decisions and the remaining open questions are tracked in [`docs/DECISIONS.md`](docs/DECISIONS.md).

## License

Kongchi is licensed under the GNU General Public License, version 3 or later. See [`LICENSE`](LICENSE).
