const state = {
  tab: "overview",
  repo: "",
  repos: [],
  overview: null,
  autoMerge: true,
  chatOpen: false,
  chatBusy: false,
  timer: null,
};

const $ = (id) => document.getElementById(id);
const view = $("view");

function h(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else if (key === "html") node.innerHTML = value;
    else if (key.startsWith("on") && typeof value === "function") {
      node.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (key === "checked") node.checked = Boolean(value);
    else if (key === "value") node.value = value;
    else node.setAttribute(key, value);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    headers: { "content-type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const text = await response.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = { raw: text }; }
  if (!response.ok) {
    const message = data?.error?.message || data?.message || response.statusText;
    throw new Error(`${response.status}: ${message}`);
  }
  return data;
}

let toastTimer = null;
function toast(message, error = false) {
  const node = $("toast");
  node.textContent = message;
  node.className = `toast${error ? " error" : ""}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => node.classList.add("hidden"), 4200);
}

const fmtUSD = (value) => `$${Number(value || 0).toFixed(4)}`;
const fmtTime = (value) => {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
};
const short = (text, max = 90) => {
  const value = String(text ?? "");
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
};

function chip(value) {
  return h("span", { class: `chip ${String(value).toLowerCase()}`, text: value });
}

function card(label, value, sub, hot = false) {
  return h("div", { class: `card${hot ? " hot" : ""}` },
    h("div", { class: "label", text: label }),
    h("div", { class: "value", text: value }),
    sub ? h("div", { class: "sub", text: sub }) : null,
  );
}

function section(title, body, actions = null) {
  return h("section", { class: "section" },
    h("div", { class: "section-head" }, h("h2", { text: title }), actions || h("span")),
    h("div", { class: "section-body" }, body),
  );
}

function table(headers, rows) {
  if (!rows.length) return h("div", { class: "empty", text: "Nothing here." });
  return h("table", {},
    h("thead", {}, h("tr", {}, ...headers.map((header) => h("th", { text: header })))),
    h("tbody", {}, ...rows.map((cells) => h("tr", {}, ...cells.map((cell) => h("td", {}, cell instanceof Node ? cell : String(cell ?? "—")))))),
  );
}

function buildButton(label, fn, cls = "btn small") {
  return h("button", { class: cls, type: "button", onclick: fn, text: label });
}

/* ------------------------------------------------------------- navigation */

const TABS = ["overview", "inbox", "agents", "usage", "settings"];
const initialTab = location.hash.replace("#", "");
if (TABS.includes(initialTab)) state.tab = initialTab;

document.querySelectorAll("#main-tabs .tab").forEach((tab) => {
  tab.classList.toggle("active", tab.dataset.tab === state.tab);
  tab.addEventListener("click", () => {
    state.tab = tab.dataset.tab;
    location.hash = state.tab;
    document.querySelectorAll("#main-tabs .tab").forEach((item) => item.classList.toggle("active", item === tab));
    refresh();
  });
});

window.addEventListener("hashchange", () => {
  const next = location.hash.replace("#", "");
  if (!TABS.includes(next) || next === state.tab) return;
  state.tab = next;
  document.querySelectorAll("#main-tabs .tab").forEach((item) =>
    item.classList.toggle("active", item.dataset.tab === next),
  );
  refresh();
});

$("add-repo").addEventListener("click", () => openAddRepo());
$("chat-toggle").addEventListener("click", () => toggleOperator(true));
$("chat-close").addEventListener("click", () => toggleOperator(false));
$("chat-form").addEventListener("submit", sendChat);

async function toggleOperator(open) {
  state.chatOpen = open;
  $("operator").classList.toggle("hidden", !open);
  if (open) await loadChat();
}

/* ------------------------------------------------------------------- data */

async function refresh() {
  try {
    state.overview = await api("/api/v1/ui/overview");
    state.autoMerge = Boolean(state.overview.scheduler?.auto_merge);
    state.repos = state.overview.repos || [];
    renderRepoTabs();
    renderHeader();
    if (state.tab === "settings") {
      if (!document.querySelector("#modal[open]")) await renderSettings();
      return;
    }
    if (state.tab === "overview") renderOverview();
    else if (state.tab === "inbox") await renderInbox();
    else if (state.tab === "agents") await renderAgents();
    else if (state.tab === "usage") await renderUsage();
  } catch (error) {
    view.replaceChildren(section("Error", h("div", { class: "empty", text: error.message })));
  }
}

function renderHeader() {
  const overview = state.overview;
  if (!overview) return;
  $("inbox-badge").textContent = String(overview.counts?.inbox ?? 0);
  $("host-status").textContent = overview.host ? `host: ${overview.host}` : "host: not configured";
  $("host-status").title = overview.host || "Set [opencode].server in Settings";
}

function renderRepoTabs() {
  const bar = $("repo-tabs");
  bar.replaceChildren();
  const all = h("button", {
    class: `repo-tab${state.repo ? "" : " active"}`,
    type: "button",
    text: "All repos",
    onclick: () => selectRepo(""),
  });
  bar.append(all);
  for (const repo of state.repos) {
    bar.append(h("button", {
      class: `repo-tab${state.repo === repo.path ? " active" : ""}`,
      type: "button",
      text: repo.name,
      title: repo.path,
      onclick: () => selectRepo(repo.path),
    }));
  }
}

function selectRepo(path) {
  state.repo = path;
  renderRepoTabs();
  refresh();
}

function repoQuery() {
  return state.repo ? `?repo=${encodeURIComponent(state.repo)}` : "";
}

/* --------------------------------------------------------------- overview */

function renderOverview() {
  const overview = state.overview;
  if (!overview) return;
  const scheduler = overview.scheduler || {};
  const counts = overview.counts || {};
  const body = h("div", { class: "view" },
    h("div", { class: "grid cols-4" },
      card("Active agents", counts.active_agents ?? 0, `max ${scheduler.max_concurrent ?? "—"}`, true),
      card("Needs human", counts.inbox ?? 0, "reviews, blocks, landings"),
      card("Tasks", counts.tasks ?? 0, `${counts.runs ?? 0} runs`),
      card("Spend", fmtUSD(overview.spend_usd), `${overview.broker?.requests ?? 0} broker requests`),
    ),
    section("Recent runs", table(
      ["Run", "Repo", "State", "Spend", ""],
      (overview.recent_runs || []).map((run) => [
        h("span", { class: "mono", text: short(run.id, 22), title: run.id }),
        short(run.repo, 40),
        chip(run.state),
        fmtUSD(run.spent_usd),
        h("div", { class: "actions" },
          run.state === "plan_review" ? buildButton("Approve plan", () => runAction(run.id, "approve-plan")) : null,
          run.state === "done" ? h("span", { class: "dim", text: "landed" }) : buildButton("Land", () => runAction(run.id, "land")),
        ),
      ]),
    )),
    section("Recent tasks", table(
      ["Task", "Role", "State", "Spend", "Run"],
      (overview.recent_tasks || []).map((task) => [
        h("span", { title: task.title, text: short(task.title, 70) }),
        task.role,
        chip(task.state),
        fmtUSD(task.spent_usd),
        h("span", { class: "dim mono", title: task.run_id, text: short(task.run_id, 18) }),
      ]),
    )),
  );
  view.replaceChildren(body);
}

async function runAction(runId, action) {
  try {
    if (action === "land") await api(`/api/v1/runs/${runId}/land`, { method: "POST" });
    if (action === "approve-plan") await api(`/api/v1/runs/${runId}/plan/approve`, { method: "POST" });
    toast("Run updated");
    refresh();
  } catch (error) {
    toast(error.message, true);
  }
}

/* ------------------------------------------------------------------ inbox */

async function renderInbox() {
  const data = await api(`/api/v1/ui/inbox${repoQuery()}`);
  const items = data.tasks || [];
  const body = h("div", { class: "view" },
    h("div", { class: "grid cols-4" },
      card("Waiting on you", items.length, "changes, blocks, reviews", items.length > 0),
      card("Changes requested", items.filter((item) => item.task.state === "changes_requested").length, "implementer will retry"),
      card("Blocked", items.filter((item) => item.task.state === "blocked").length, "needs a decision"),
      card("Awaiting review", items.filter((item) => ["submitted", "reviewing", "approved"].includes(item.task.state)).length, "scheduler is working"),
    ),
    section("Needs human", h("div", {}, ...items.map(taskCard))),
  );
  view.replaceChildren(body);
}

function taskCard(item) {
  const task = item.task;
  const review = item.latest_review;
  const changeset = item.changeset;
  const canRetry = ["changes_requested", "blocked"].includes(task.state);
  const canApprove = Boolean(changeset) && !["merged", "cancelled"].includes(task.state);
  const actions = h("div", { class: "actions" },
    canRetry ? buildButton("Retry", () => taskAction(task.id, "retry")) : null,
    canApprove ? buildButton("Approve", () => taskAction(task.id, "approve", changeset.head_sha)) : null,
    canApprove ? buildButton("Approve + merge", () => taskAction(task.id, "approve-merge", changeset.head_sha)) : null,
    task.state === "approved" ? buildButton("Merge", () => taskAction(task.id, "merge")) : null,
    buildButton("Cancel", () => taskAction(task.id, "cancel"), "btn small danger"),
  );
  return h("article", { class: "task-card" },
    h("div", { class: "task-head" },
      h("div", {},
        h("div", { class: "task-title", text: task.title }),
        h("div", { class: "task-meta" },
          chip(task.state),
          h("span", { text: task.role }),
          h("span", { text: short(item.repo || "—", 48) }),
          h("span", { text: fmtUSD(task.spent_usd) }),
          h("span", { text: short(task.id, 20) }),
        ),
      ),
      h("div", { class: "dim nowrap", text: fmtTime(task.updated_at) }),
    ),
    h("div", { class: "task-body" },
      review ? h("div", { class: "review-note", text: `[${review.verdict}] ${review.notes || "(no notes)"}` }) : h("div", { class: "dim", text: "No review yet." }),
      changeset ? h("div", { class: "files", text: `head ${short(changeset.head_sha, 12)} · ${(changeset.files || []).join(", ")}` }) : null,
      actions,
    ),
  );
}

async function taskAction(taskId, action, head) {
  try {
    if (action === "retry") {
      await api(`/api/v1/tasks/${taskId}`, { method: "PATCH", body: JSON.stringify({ state: "ready" }) });
    } else if (action === "cancel") {
      await api(`/api/v1/tasks/${taskId}`, { method: "PATCH", body: JSON.stringify({ state: "cancelled" }) });
    } else if (action === "approve" || action === "approve-merge") {
      await api(`/api/v1/tasks/${taskId}/reviews`, {
        method: "POST",
        body: JSON.stringify({
          head_sha: head,
          reviewer: "operator-web",
          verdict: "approve",
          confidence: 1.0,
          notes: "Approved from the Kongchi console",
          findings: [],
        }),
      });
      if (action === "approve-merge" && !state.autoMerge) {
        await new Promise((resolve) => setTimeout(resolve, 150));
        await api(`/api/v1/tasks/${taskId}/merge`, { method: "POST" });
      }
    } else if (action === "merge") {
      await api(`/api/v1/tasks/${taskId}/merge`, { method: "POST" });
    }
    toast("Task updated");
    refresh();
  } catch (error) {
    toast(error.message, true);
  }
}

/* ----------------------------------------------------------------- agents */

async function renderAgents() {
  const data = await api("/api/v1/ui/agents");
  const sessions = data.sessions || [];
  const body = h("div", { class: "view" },
    h("div", { class: "grid cols-3" },
      card("Active agents", data.active ?? 0, "starting or running", true),
      card("Sessions", sessions.length, "recent activity"),
      card("Reviewers", sessions.filter((item) => item.session.role === "kongchi-reviewer").length, "recent review runs"),
    ),
    section("Agent sessions", table(
      ["Role", "State", "Task", "Host", "Started"],
      sessions.map((item) => [
        item.session.role,
        chip(item.session.state),
        h("span", { title: item.task?.title || item.session.task_id, text: short(item.task?.title || item.session.task_id, 52) }),
        short(item.session.host || "—", 34),
        fmtTime(item.session.created_at),
      ]),
    )),
  );
  view.replaceChildren(body);
}

/* ------------------------------------------------------------------ usage */

async function renderUsage() {
  const data = await api("/api/v1/ui/usage");
  const body = h("div", { class: "view" },
    h("div", { class: "grid cols-4" },
      card("Total spend", fmtUSD(data.total_spend_usd), "all runs", true),
      card("Runs", data.runs ?? 0, "recorded"),
      card("Broker requests", data.broker?.requests ?? 0, `${(data.broker?.providers || []).join(", ") || "no provider traffic"}`),
      card("Broker errors", data.broker?.errors ?? 0, "status >= 400"),
    ),
    section("Spend by repo", table(
      ["Repo", "Runs", "Tasks", "Spend"],
      (data.repos || []).map((repo) => [
        repo.repo,
        repo.runs,
        repo.tasks,
        h("span", { class: "num", text: fmtUSD(repo.spend_usd) }),
      ]),
    )),
  );
  view.replaceChildren(body);
}

/* --------------------------------------------------------------- settings */

async function renderSettings() {
  const [settingsData, providerData] = await Promise.all([
    api("/api/v1/ui/settings"),
    api("/api/v1/ui/providers"),
  ]);
  const settings = settingsData.settings || {};
  const scheduler = settings.scheduler || {};
  const models = settings.models || {};
  const sandbox = settings.sandbox || {};
  const broker = settings.broker || {};
  const form = h("div", {},
    h("div", { class: "grid cols-2" },
      settingsSection("Scheduler", [
        fieldText("scheduler-enabled", "Enabled", scheduler.enabled, "checkbox"),
        fieldText("scheduler-interval", "Interval seconds", scheduler.interval_secs, "number"),
        fieldText("scheduler-max", "Max concurrent", scheduler.max_concurrent, "number"),
        fieldText("scheduler-auto-review", "Auto review", scheduler.auto_review, "checkbox"),
        fieldText("scheduler-auto-merge", "Auto merge", scheduler.auto_merge, "checkbox"),
        fieldText("scheduler-redteam", "Require red-team to land", scheduler.require_redteam_for_landing, "checkbox"),
        fieldText("scheduler-worktree-bytes", "Worktree byte cap (0 off)", scheduler.max_worktree_bytes, "number"),
        fieldText("scheduler-worktree-secs", "Worktree check seconds", scheduler.worktree_check_secs, "number"),
      ]),
      settingsSection("Models", [
        fieldText("model-implementer", "Implementer", models.implementer),
        fieldText("model-reviewer", "Reviewer", models.reviewer),
        fieldText("model-architect", "Architect", models.architect),
        fieldText("model-redteam", "Red-team", models.redteam),
        fieldText("model-operator", "Operator bridge", models.operator),
      ]),
      settingsSection("OpenCode host", [
        fieldText("opencode-server", "Server URL", settings.opencode?.server),
        fieldText("opencode-password", "Server password (blank keeps existing)", "", "password"),
      ]),
      settingsSection("Sandbox", [
        fieldText("sandbox-timeout", "Shell timeout seconds", sandbox.shell_timeout_secs, "number"),
        fieldText("sandbox-cgroup", "Cgroup limits", sandbox.cgroup_enabled, "checkbox"),
        fieldText("sandbox-memory", "Memory max bytes", sandbox.cgroup_memory_max_bytes, "number"),
        fieldText("sandbox-pids", "Pids max", sandbox.cgroup_pids_max, "number"),
        fieldText("sandbox-cpu-quota", "CPU quota us", sandbox.cgroup_cpu_quota_us, "number"),
        fieldText("sandbox-cpu-period", "CPU period us", sandbox.cgroup_cpu_period_us, "number"),
        fieldText("sandbox-tmp", "Tmpfs /tmp MiB", sandbox.tmpfs_tmp_mb, "number"),
        fieldText("sandbox-home", "Tmpfs home MiB", sandbox.tmpfs_home_mb, "number"),
      ]),
      settingsSection("Broker", [
        fieldText("broker-enabled", "Enabled", broker.enabled, "checkbox"),
        fieldText("broker-bind", "Bind", broker.bind),
        fieldText("broker-public", "Public URL", broker.public_url),
        fieldText("broker-allow-remote", "Allow remote", broker.allow_remote, "checkbox"),
        fieldText("broker-rate", "Per-host requests/min", broker.rate_limit_per_minute, "number"),
        fieldText("broker-provider-rate", "Per-provider limits (name=value per line)", toLines(broker.provider_rate_limits), "textarea"),
      ]),
    ),
    h("div", { class: "form-actions" },
      buildButton("Save global settings", saveSettings, "btn orange"),
      h("span", { class: "hint", text: "Saved to kongchi.toml. Restart the daemon to apply." }),
    ),
  );

  const providerList = h("div", {},
    h("div", { class: "actions", style: "margin-bottom:10px" },
      buildButton("+ Add provider", () => openProvider()),
    ),
    table(
      ["Provider", "Auth", "Upstream", "Models", "Secret"],
      (providerData.providers || []).map((provider) => [
        h("strong", { text: provider.id }),
        provider.auth || "bearer",
        short(provider.upstream || "—", 42),
        (provider.models || []).join(", ") || "—",
        h("div", { class: "actions" },
          h("span", {
            class: `chip ${provider.has_credential || provider.oauth?.has_refresh_token ? "approved" : "blocked"}`,
            text: provider.has_credential || provider.oauth?.has_refresh_token ? "set" : "missing",
          }),
          buildButton("Edit", () => openProvider(provider)),
          buildButton("Delete", () => deleteProvider(provider.id), "btn small danger"),
        ),
      ]),
    ),
    h("p", { class: "hint", text: `File: ${providerData.file}${providerData.encrypted ? " (encrypted)" : ""}. Changes apply after a daemon restart.` }),
  );

  const repo = state.repos.find((entry) => entry.path === state.repo);
  let repoSettings = null;
  if (repo) {
    const data = await api(`/api/v1/ui/repos/settings?path=${encodeURIComponent(repo.path)}`);
    const current = data.settings || {};
    repoSettings = settingsSection(`Repo settings · ${repo.name}`, [
      fieldText("repo-base", "Base branch", current.base_branch),
      fieldText("repo-checks", "Checks (one command per line)", toLines(current.checks), "textarea"),
      fieldText("repo-paths", "Writable paths (one per line)", toLines(current.paths), "textarea"),
      fieldText("repo-deny", "Denied paths (one per line)", toLines(current.deny_paths), "textarea"),
      h("div", { class: "form-actions" },
        buildButton("Save repo settings", saveRepoSettings, "btn orange"),
        buildButton("Remove from console", removeRepo, "btn small danger"),
      ),
    ]);
  } else {
    repoSettings = section("Repo settings", h("div", { class: "empty", text: "Select a repo tab to edit its .kongchi/repo.toml." }));
  }

  view.replaceChildren(
    h("div", { class: "view" },
      section("Global settings", form),
      section("Providers, API keys, and OAuth", providerList),
      repoSettings,
      section("Files and state", table(["Item", "Path"], [
        ["Config", settingsData.config_path],
        ["Config dir", settings.paths?.config_dir],
        ["Data dir", settings.paths?.data_dir],
      ])),
    ),
  );
}

function settingsSection(title, fields) {
  return h("section", { class: "section" },
    h("div", { class: "section-head" }, h("h3", { text: title })),
    h("div", { class: "section-body" }, h("div", { class: "form-grid one" }, ...fields)),
  );
}

function fieldText(id, label, value, type = "text") {
  if (type === "checkbox") {
    return h("label", { class: "check" },
      h("input", { id, type: "checkbox", checked: Boolean(value) }),
      label,
    );
  }
  if (type === "textarea") {
    return h("div", { class: "field" },
      h("label", { for: id, text: label }),
      h("textarea", { id, text: value ?? "" }),
    );
  }
  return h("div", { class: "field" },
    h("label", { for: id, text: label }),
    h("input", { id, type, value: value ?? "" }),
  );
}

const toLines = (value) => {
  if (Array.isArray(value)) return value.join("\n");
  if (value && typeof value === "object") {
    return Object.entries(value).map(([key, item]) => `${key}=${item}`).join("\n");
  }
  return value ?? "";
};
const lines = (id) => ($(id)?.value || "").split("\n").map((line) => line.trim()).filter(Boolean);
const val = (id) => $(id)?.value ?? "";
const num = (id) => Number($(id)?.value || 0);
const checked = (id) => Boolean($(id)?.checked);

async function saveSettings() {
  const providerLimits = {};
  for (const line of lines("broker-provider-rate")) {
    const [name, value] = line.split("=").map((part) => part.trim());
    if (name && value && Number.isFinite(Number(value))) providerLimits[name] = Number(value);
  }
  const payload = {
    scheduler: {
      enabled: checked("scheduler-enabled"),
      interval_secs: num("scheduler-interval"),
      max_concurrent: num("scheduler-max"),
      auto_review: checked("scheduler-auto-review"),
      auto_merge: checked("scheduler-auto-merge"),
      require_redteam_for_landing: checked("scheduler-redteam"),
      max_worktree_bytes: num("scheduler-worktree-bytes"),
      worktree_check_secs: num("scheduler-worktree-secs"),
    },
    models: {
      implementer: val("model-implementer"),
      reviewer: val("model-reviewer"),
      architect: val("model-architect"),
      redteam: val("model-redteam"),
      operator: val("model-operator"),
    },
    sandbox: {
      shell_timeout_secs: num("sandbox-timeout"),
      cgroup_enabled: checked("sandbox-cgroup"),
      cgroup_memory_max_bytes: num("sandbox-memory"),
      cgroup_pids_max: num("sandbox-pids"),
      cgroup_cpu_quota_us: num("sandbox-cpu-quota"),
      cgroup_cpu_period_us: num("sandbox-cpu-period"),
      tmpfs_tmp_mb: num("sandbox-tmp"),
      tmpfs_home_mb: num("sandbox-home"),
    },
    broker: {
      enabled: checked("broker-enabled"),
      bind: val("broker-bind"),
      public_url: val("broker-public"),
      allow_remote: checked("broker-allow-remote"),
      rate_limit_per_minute: num("broker-rate"),
      provider_rate_limits: providerLimits,
    },
    opencode: {
      server: val("opencode-server"),
      password: val("opencode-password"),
    },
  };
  try {
    await api("/api/v1/ui/settings", { method: "PUT", body: JSON.stringify(payload) });
    toast("Settings saved — restart the daemon to apply");
  } catch (error) {
    toast(error.message, true);
  }
}

async function saveRepoSettings() {
  if (!state.repo) return;
  const payload = {
    path: state.repo,
    base_branch: val("repo-base"),
    checks: lines("repo-checks"),
    paths: lines("repo-paths"),
    deny_paths: lines("repo-deny"),
  };
  try {
    await api("/api/v1/ui/repos/settings", { method: "PUT", body: JSON.stringify(payload) });
    toast("Repo settings saved");
  } catch (error) {
    toast(error.message, true);
  }
}

async function removeRepo() {
  if (!state.repo) return;
  if (!confirm(`Remove ${state.repo} from the console? The files are not touched.`)) return;
  try {
    await api(`/api/v1/ui/repos?path=${encodeURIComponent(state.repo)}`, { method: "DELETE" });
    state.repo = "";
    toast("Repository removed from the console");
    await refresh();
  } catch (error) {
    toast(error.message, true);
  }
}

/* -------------------------------------------------------------- providers */

function openProvider(provider = null) {
  const oauth = provider?.oauth || {};
  const fields = [
    fieldText("provider-name", "Provider id (deepseek, openai, …)", provider?.id || ""),
    fieldText("provider-upstream", "Upstream URL", provider?.upstream || ""),
    h("div", { class: "field" },
      h("label", { text: "Auth style" }),
      h("select", { id: "provider-auth" },
        ...["bearer", "x-api-key", "oauth", "openai-oauth"].map((auth) =>
          h("option", { value: auth, selected: (provider?.auth || "bearer") === auth, text: auth }),
        ),
      ),
    ),
    fieldText("provider-credential", "API key (blank keeps existing)", "", "password"),
    fieldText("provider-models", "Models (comma separated)", (provider?.models || []).join(", ")),
    fieldText("provider-token-url", "OAuth token URL", oauth.token_url || ""),
    fieldText("provider-client-id", "OAuth client id", oauth.client_id || ""),
    fieldText("provider-client-secret", "OAuth client secret (blank keeps existing)", "", "password"),
    fieldText("provider-refresh", "Refresh token (blank keeps existing)", "", "password"),
    fieldText("provider-scope", "OAuth scope", oauth.scope || ""),
    h("div", { class: "field" },
      h("label", { text: "OAuth auth style" }),
      h("select", { id: "provider-oauth-style" },
        ...["body", "basic"].map((style) =>
          h("option", { value: style, selected: (oauth.auth_style || "body") === style, text: style }),
        ),
      ),
    ),
  ];
  openModal(provider ? `Edit ${provider.id}` : "Add provider", fields, async () => {
    const name = val("provider-name").trim();
    const models = val("provider-models").split(",").map((item) => item.trim()).filter(Boolean);
    const hasOauth = ["oauth", "openai-oauth"].includes(val("provider-auth"));
    const payload = {
      upstream: val("provider-upstream").trim(),
      auth: val("provider-auth"),
      credential: val("provider-credential") || null,
      models,
      oauth: hasOauth ? {
        token_url: val("provider-token-url") || null,
        client_id: val("provider-client-id") || null,
        client_secret: val("provider-client-secret") || null,
        refresh_token: val("provider-refresh") || null,
        scope: val("provider-scope") || null,
        auth_style: val("provider-oauth-style"),
      } : null,
    };
    await api(`/api/v1/ui/providers/${encodeURIComponent(name)}`, { method: "PUT", body: JSON.stringify(payload) });
    toast("Provider saved — restart the daemon to apply");
    await renderSettings();
  });
}

async function deleteProvider(name) {
  if (!confirm(`Remove provider ${name}?`)) return;
  try {
    await api(`/api/v1/ui/providers/${encodeURIComponent(name)}`, { method: "DELETE" });
    toast("Provider removed — restart the daemon to apply");
    await renderSettings();
  } catch (error) {
    toast(error.message, true);
  }
}

function openAddRepo() {
  openModal("Add repository", [
    fieldText("repo-path", "Absolute path to a git repository", ""),
  ], async () => {
    const data = await api("/api/v1/ui/repos", {
      method: "POST",
      body: JSON.stringify({ path: val("repo-path").trim() }),
    });
    toast("Repository added");
    state.repo = data.repo?.path || "";
    await refresh();
  });
}

function openModal(title, fields, onSubmit) {
  const form = $("modal-form");
  form.replaceChildren(
    h("h2", { text: title }),
    h("div", { class: "form-grid one" }, ...fields),
    h("div", { class: "form-actions" },
      h("button", { class: "btn ghost", value: "cancel", text: "Cancel" }),
      h("button", { class: "btn orange", value: "save", text: "Save" }),
    ),
  );
  form.onsubmit = async (event) => {
    event.preventDefault();
    const submitter = event.submitter;
    if (!submitter || submitter.value !== "save") {
      $("modal").close();
      return;
    }
    submitter.disabled = true;
    try {
      await onSubmit();
      $("modal").close();
    } catch (error) {
      toast(error.message, true);
    } finally {
      submitter.disabled = false;
    }
  };
  $("modal").showModal();
}

/* -------------------------------------------------------------------- chat */

async function loadChat() {
  try {
    const data = await api("/api/v1/ui/chat");
    const log = $("chat-log");
    log.replaceChildren();
    if (data.warning) {
      log.append(h("div", { class: "msg assistant" }, h("span", { class: "role", text: "system" }), data.warning));
    }
    for (const message of data.messages || []) appendChat(message.role, message.text);
    if (!(data.messages || []).length) {
      appendChat("system", "Ask for a status summary, a run plan, or task changes. The operator can create runs and tasks.");
    }
    log.scrollTop = log.scrollHeight;
  } catch (error) {
    appendChat("system", error.message);
  }
}

function renderInline(parent, text) {
  const pattern = /(\*\*[^*]+\*\*|`[^`]+`)/g;
  let last = 0;
  let match;
  while ((match = pattern.exec(text)) !== null) {
    if (match.index > last) parent.append(text.slice(last, match.index));
    const token = match[0];
    if (token.startsWith("**")) parent.append(h("strong", { text: token.slice(2, -2) }));
    else parent.append(h("code", { text: token.slice(1, -1) }));
    last = match.index + token.length;
  }
  if (last < text.length) parent.append(text.slice(last));
}

function renderMarkdown(text) {
  const fragment = document.createDocumentFragment();
  const lines = String(text ?? "").split("\n");
  for (const line of lines) {
    if (!line.trim()) {
      fragment.append(h("div", { class: "md-gap" }));
      continue;
    }
    const heading = line.match(/^(#{1,4})\s+(.*)$/);
    if (heading) {
      const node = h(heading[1].length <= 2 ? "h3" : "h4", { class: "md-h" });
      renderInline(node, heading[2]);
      fragment.append(node);
      continue;
    }
    const bullet = line.match(/^\s*[-*]\s+(.*)$/);
    if (bullet) {
      const node = h("div", { class: "md-li" });
      node.append("• ");
      renderInline(node, bullet[1]);
      fragment.append(node);
      continue;
    }
    const numbered = line.match(/^\s*(\d+)\.\s+(.*)$/);
    if (numbered) {
      const node = h("div", { class: "md-li" });
      node.append(`${numbered[1]}. `);
      renderInline(node, numbered[2]);
      fragment.append(node);
      continue;
    }
    const node = h("div");
    renderInline(node, line);
    fragment.append(node);
  }
  return fragment;
}

function appendChat(role, text) {
  const log = $("chat-log");
  const body = h("div", { class: "msg-body" });
  if (role === "user") body.append(text);
  else body.append(renderMarkdown(text));
  log.append(h("div", { class: `msg ${role}` },
    h("span", { class: "role", text: role }),
    body,
  ));
  log.scrollTop = log.scrollHeight;
}

async function sendChat(event) {
  event.preventDefault();
  if (state.chatBusy) return;
  const input = $("chat-input");
  const message = input.value.trim();
  if (!message) return;
  input.value = "";
  appendChat("user", message);
  state.chatBusy = true;
  $("chat-send").disabled = true;
  const pending = h("div", { class: "msg assistant" }, h("span", { class: "role", text: "operator" }), "working…");
  $("chat-log").append(pending);
  $("chat-log").scrollTop = $("chat-log").scrollHeight;
  try {
    const data = await api("/api/v1/ui/chat", { method: "POST", body: JSON.stringify({ message }) });
    pending.remove();
    appendChat("assistant", data.reply || "(no reply)");
    refresh();
  } catch (error) {
    pending.remove();
    appendChat("system", error.message);
  } finally {
    state.chatBusy = false;
    $("chat-send").disabled = false;
    input.focus();
  }
}

/* -------------------------------------------------------------------- boot */

refresh();
if (location.hash === "#operator") {
  toggleOperator(true);
}
state.timer = setInterval(() => {
  if (document.hidden) return;
  if (state.tab === "settings") return;
  refresh();
}, 5000);
