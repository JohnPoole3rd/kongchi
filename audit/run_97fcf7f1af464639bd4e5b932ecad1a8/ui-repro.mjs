import vm from "node:vm";
import fs from "node:fs";
import assert from "node:assert/strict";

const appPath = process.argv[2] || "crates/kongchi/src/commands/daemon/web/app.js";
const source = fs.readFileSync(appPath, "utf8");

class FakeNode {
  constructor(tag = "div") {
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this.attrs = new Map();
    this.listeners = new Map();
    this._text = "";
    this.className = "";
    this.checked = false;
    this.value = "";
    this.dataset = {};
    this.style = {};
    this.disabled = false;
    this._open = false;
    this.isFragment = this.tagName === "#FRAGMENT";
    this.classList = {
      _set: new Set(),
      add: (...n) => n.forEach((x) => this.classList._set.add(x)),
      remove: (...n) => n.forEach((x) => this.classList._set.delete(x)),
      contains: (n) => this.classList._set.has(n),
      toggle: (n, force) => {
        const on = force === undefined ? !this.classList._set.has(n) : Boolean(force);
        if (on) this.classList._set.add(n); else this.classList._set.delete(n);
        return on;
      },
    };
  }
  append(...kids) {
    for (const kid of kids) {
      if (kid === null || kid === undefined) continue;
      if (kid instanceof FakeNode && kid.isFragment) this.children.push(...kid.children);
      else this.children.push(kid);
    }
    return this;
  }
  appendChild(kid) { return this.append(kid); }
  removeChild(kid) { this.children = this.children.filter((c) => c !== kid); return kid; }
  replaceChildren(...kids) { this.children = []; this._text = ""; return this.append(...kids); }
  setAttribute(key, value) { this.attrs.set(key, String(value)); }
  getAttribute(key) { return this.attrs.has(key) ? this.attrs.get(key) : null; }
  hasAttribute(key) { return this.attrs.has(key); }
  removeAttribute(key) { this.attrs.delete(key); }
  addEventListener(type, fn) { if (!this.listeners.has(type)) this.listeners.set(type, []); this.listeners.get(type).push(fn); }
  removeEventListener(type, fn) { const l = this.listeners.get(type) || []; this.listeners.set(type, l.filter((x) => x !== fn)); }
  focus() {}
  remove() {}
  querySelector() { return null; }
  querySelectorAll() { return []; }
  get textContent() {
    if (this._text) return this._text;
    return this.children.map((c) => (c instanceof FakeNode ? c.textContent : String(c))).join("");
  }
  set textContent(v) { this._text = String(v); this.children = []; }
  get innerHTML() { return this._text; }
  set innerHTML(v) { this._text = String(v); this.children = []; }
  get open() { return this._open; }
  set open(v) { this._open = Boolean(v); }
  showModal() { this._open = true; }
  close() { this._open = false; }
  get offsetHeight() { return 0; }
  get scrollHeight() { return 0; }
  get scrollTop() { return 0; }
  set scrollTop(_v) {}
  requestSubmit() { if (this.onsubmit) this.onsubmit({ preventDefault() {}, submitter: null }); }
}

const fixed = new Map();
for (const id of ["view", "add-repo", "repo-tabs", "inbox-badge", "host-status", "broker-status", "mcp-status", "refresh-status", "toast", "chat-log", "chat-input", "chat-send", "chat-previews", "operator-status", "operator-status-text", "operator-actions"]) {
  fixed.set(id, new FakeNode("div"));
}
const modal = new FakeNode("dialog");
const modalForm = new FakeNode("form");
fixed.set("modal", modal);
fixed.set("modal-form", modalForm);

function walk(node, visit) {
  if (!(node instanceof FakeNode)) return;
  visit(node);
  for (const c of node.children) walk(c, visit);
}
function byId(id) {
  if (fixed.has(id)) return fixed.get(id);
  let found = null;
  walk(modalForm, (n) => { if (!found && n.getAttribute("id") === id) found = n; });
  if (found) return found;
  walk(fixed.get("view"), (n) => { if (!found && n.getAttribute("id") === id) found = n; });
  return found;
}

const document = {
  body: new FakeNode("body"),
  hidden: false,
  activeElement: null,
  getElementById: byId,
  createElement: (tag) => new FakeNode(tag),
  createTextNode: (text) => { const n = new FakeNode("#text"); n._text = String(text); return n; },
  createDocumentFragment: () => new FakeNode("#fragment"),
  createElementNS: (_ns, tag) => new FakeNode(tag),
  querySelectorAll: () => [],
  querySelector: () => null,
  addEventListener: () => {},
  removeEventListener: () => {},
};
const location = { hash: "#runs", search: "?repo=/repo", href: "http://127.0.0.1:8787/?repo=/repo", reload: () => {} };
const window = { addEventListener: () => {}, scrollY: 0, scrollTo: () => {}, innerWidth: 1200, innerHeight: 800 };
let fetchImpl = async () => { throw new Error("offline"); };
const fetch = (...args) => fetchImpl(...args);
const navigator = {};

const context = vm.createContext({
  document, location, window, navigator, fetch, Node: FakeNode,
  console, URL, URLSearchParams, setTimeout, clearTimeout, setInterval: () => 1,
  clearInterval: () => {}, requestAnimationFrame: (fn) => fn(), confirm: () => true,
  alert: () => {},
});
vm.runInContext(source, context, { filename: appPath });

const flush = async () => { for (let i = 0; i < 8; i += 1) await new Promise((r) => setTimeout(r, 0)); };
await flush();

function findTag(node, tag) {
  let out = null;
  walk(node, (n) => { if (!out && n.tagName === tag.toUpperCase()) out = n; });
  return out;
}
function allText(node) { return node.textContent; }
function jsonResponse(value, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: status === 200 ? "OK" : "Error",
    text: async () => (value === undefined ? "" : JSON.stringify(value)),
  };
}
function formButtons() {
  return modalForm.children
    .filter((c) => c instanceof FakeNode && c.className === "form-actions")
    .flatMap((c) => c.children);
}

const failures = [];
async function check(name, fn) {
  modal.close();
  try { await fn(); console.log(`PASS ${name}`); }
  catch (error) { failures.push(`${name}: ${error.message}`); console.log(`FAIL ${name}: ${error.message}`); }
}

await check("numeric fields allow fractional budgets", async () => {
  fetchImpl = async () => {
    return jsonResponse({ settings: { base_branch: "main" } });
  };
  vm.runInContext('state.repo = "/repo"', context);
  await context.openNewRun();
  const runBudget = byId("run-budget");
  assert.ok(runBudget, "run budget exists");
  assert.equal(runBudget.getAttribute("step"), "any", "run budget step must accept fractions");
  assert.equal(runBudget.getAttribute("min"), "0");
  modal.close();
  await context.openAddTask({ id: "run_step" });
  const taskBudget = byId("task-budget");
  assert.ok(taskBudget, "task budget exists");
  assert.equal(taskBudget.getAttribute("step"), "any", "task budget step must accept 0.25");
  assert.equal(taskBudget.getAttribute("min"), "0");
  modal.close();
});

await check("modal Cancel is not a submit button", () => {
  context.openModal("Test", [], async () => {});
  const buttons = formButtons();
  assert.equal(buttons.length, 2);
  assert.equal(buttons[0].textContent, "Cancel");
  assert.equal(buttons[0].getAttribute("type"), "button", "Cancel must not be the implicit Enter submitter");
  assert.equal(buttons[1].textContent, "Save");
  assert.equal(buttons[1].getAttribute("type"), "submit");
  modal.close();
});

await check("Add task submits default 0.25 budget and queues once", async () => {
  let postCount = 0;
  let patchCount = 0;
  let posted = null;
  fetchImpl = async (url, options = {}) => {
    if (url === "/api/v1/runs/run_x/tasks" && options.method === "POST") {
      postCount += 1;
      posted = JSON.parse(options.body);
      return jsonResponse({ id: "tsk_new", state: "draft" }, 201);
    }
    if (url === "/api/v1/tasks/tsk_new" && options.method === "PATCH") {
      patchCount += 1;
      return jsonResponse({ id: "tsk_new", state: "ready" });
    }
    return jsonResponse({ repos: [], counts: {}, scheduler: {}, active_agents: [], recent_runs: [], recent_tasks: [] });
  };
  await context.openAddTask({ id: "run_x" });
  byId("task-title").value = "do the thing";
  byId("task-role").value = "implementer";
  byId("task-risk").value = "medium";
  byId("task-priority").value = "50";
  byId("task-budget").value = "0.25";
  byId("task-queue").checked = true;
  await modalForm.onsubmit({ preventDefault() {}, submitter: formButtons()[1] });
  await flush();
  assert.equal(postCount, 1, "task created once");
  assert.equal(patchCount, 1, "task queued once");
  assert.equal(posted.budget_usd, 0.25);
});

await check("Add task retry after queue failure does not duplicate the task", async () => {
  let postCount = 0;
  let patchCount = 0;
  fetchImpl = async (url, options = {}) => {
    if (url === "/api/v1/runs/run_y/tasks" && options.method === "POST") {
      postCount += 1;
      return jsonResponse({ id: "tsk_retry", state: "draft" }, 201);
    }
    if (url === "/api/v1/tasks/tsk_retry" && options.method === "PATCH") {
      patchCount += 1;
      if (patchCount === 1) throw new Error("network down");
      return jsonResponse({ id: "tsk_retry", state: "ready" });
    }
    return jsonResponse({ repos: [], counts: {}, scheduler: {}, active_agents: [], recent_runs: [], recent_tasks: [] });
  };
  await context.openAddTask({ id: "run_y" });
  byId("task-title").value = "retry me";
  byId("task-role").value = "implementer";
  byId("task-budget").value = "0.25";
  byId("task-queue").checked = true;
  await modalForm.onsubmit({ preventDefault() {}, submitter: formButtons()[1] });
  await flush();
  console.log("after first submit post/patch", postCount, patchCount, "modalOpen", modal.open);
  await modalForm.onsubmit({ preventDefault() {}, submitter: formButtons()[1] });
  await flush();
  console.log("after second submit post/patch", postCount, patchCount, "modalOpen", modal.open);
  assert.equal(postCount, 1, "second attempt must not create a duplicate task");
  assert.equal(patchCount, 2, "queue is retried");
});

await check("Details renders evidence output_tail", async () => {
  fetchImpl = async (url) => {
    console.log("DETAILS FETCH", url);
    if (url === "/api/v1/tasks/tsk_d/packet") {
      return jsonResponse({
        task: { id: "tsk_d", title: "details", role: "implementer", state: "submitted", spent_usd: 0, budget_usd: 1 },
        changeset: null,
        evidence: [{ name: "cargo test", exit_code: 0, output_tail: "EVIDENCE-TAIL-OK" }],
        reviews: [],
        messages: [],
      });
    }
    return jsonResponse({ error: { message: "not found" } }, 404);
  };
  await context.openTaskDetails("tsk_d");
  await flush();
  console.log("DETAILS TEXT:", JSON.stringify(allText(modalForm)));
  assert.match(allText(modalForm), /EVIDENCE-TAIL-OK/, "evidence output_tail must be shown");
});

await check("Add task offers the documented red-team role", async () => {
  await context.openAddTask({ id: "run_role" });
  const role = byId("task-role");
  const values = role.children.map((option) => option.value);
  assert.deepEqual(values, ["implementer", "architect", "integrator", "redteam"]);
  modal.close();
});

await check("Run Details shows only the selected run", async () => {
  const runA = { id: "run_a", goal: "Alpha goal", repo: "/repo", base_branch: "main", state: "running", mode: "auto", risk: "low", budget_usd: 2, spent_usd: 0.5, created_at: "now", updated_at: "now" };
  const runB = { id: "run_b", goal: "Beta goal", repo: "/repo", base_branch: "main", state: "running", mode: "auto", risk: "low", budget_usd: 2, spent_usd: 0.25, created_at: "now", updated_at: "now" };
  const taskA = { id: "tsk_a", title: "Alpha task", role: "implementer", state: "ready" };
  const taskB = { id: "tsk_b", title: "Beta task", role: "architect", state: "merged" };
  fetchImpl = async (url) => {
    if (url === "/api/v1/runs/run_a") return jsonResponse(runA);
    if (url === "/api/v1/runs/run_a/tasks") return jsonResponse([taskA]);
    if (url === "/api/v1/runs/run_b") return jsonResponse({ run: runB, tasks: [taskB] });
    return jsonResponse({ error: { message: "not found" } }, 404);
  };
  await context.openRunDetails({ id: "run_a" });
  assert.match(allText(modalForm), /Alpha goal/);
  assert.match(allText(modalForm), /Alpha task/);
  assert.doesNotMatch(allText(modalForm), /Beta/);
  modal.close();
  await context.openRunDetails({ id: "run_b" });
  assert.match(allText(modalForm), /Beta goal/);
  assert.match(allText(modalForm), /Beta task/);
  assert.doesNotMatch(allText(modalForm), /Alpha/);
  modal.close();
});

await check("Run Details ignores an out-of-order response from another run", async () => {
  const runA = { id: "run_a", goal: "Alpha goal", repo: "/repo", base_branch: "main", state: "running", mode: "auto", risk: "low", budget_usd: 2, spent_usd: 0.5, created_at: "now", updated_at: "now" };
  const runB = { id: "run_b", goal: "Beta goal", repo: "/repo", base_branch: "main", state: "running", mode: "auto", risk: "low", budget_usd: 2, spent_usd: 0.25, created_at: "now", updated_at: "now" };
  const pending = new Map();
  fetchImpl = (url) => new Promise((resolve) => pending.set(url, resolve));
  const promiseA = context.openRunDetails({ id: "run_a" });
  const promiseB = context.openRunDetails({ id: "run_b" });
  await flush();
  pending.get("/api/v1/runs/run_b")(jsonResponse(runB));
  await flush();
  pending.get("/api/v1/runs/run_b/tasks")(jsonResponse([{ id: "tsk_b", title: "Beta task", role: "architect", state: "merged" }]));
  await flush();
  pending.get("/api/v1/runs/run_a")(jsonResponse(runA));
  await flush();
  pending.get("/api/v1/runs/run_a/tasks")(jsonResponse([{ id: "tsk_a", title: "Alpha task", role: "implementer", state: "ready" }]));
  await Promise.all([promiseA, promiseB]);
  await flush();
  assert.match(allText(modalForm), /Beta goal/);
  assert.doesNotMatch(allText(modalForm), /Alpha/);
  modal.close();
});

await check("Add task is hidden once Details shows an integrator", () => {
  const base = {
    id: "run_int",
    goal: "Integration",
    repo: "/repo",
    base_branch: "main",
    state: "running",
    spent_usd: 0,
    landing: { target_branch: "main", counts: {}, blockers: [], task_count: 1, ready: false },
  };
  const closed = context.renderRunCard({ ...base, tasks: [{ id: "tsk_i", role: "integrator", state: "merged" }] });
  assert.doesNotMatch(allText(closed), /Add task/);
  assert.match(allText(closed), /Integration started/);
  const open = context.renderRunCard({ ...base, id: "run_open", tasks: [{ id: "tsk_i", role: "integrator", state: "cancelled" }] });
  assert.match(allText(open), /Add task/);
});

await check("Add task 409 integration_closed preserves input and closes the control", async () => {
  vm.runInContext("state.integrationClosed.clear()", context);
  let postCount = 0;
  fetchImpl = async (url, options = {}) => {
    if (url === "/api/v1/runs/run_late/tasks" && options.method === "POST") {
      postCount += 1;
      return jsonResponse({ error: { code: "integration_closed", message: "integrator already exists" } }, 409);
    }
    if (url === "/api/v1/ui/overview") {
      return jsonResponse({
        repos: [{ path: "/repo", name: "repo" }],
        counts: {},
        scheduler: {},
        active_agents: [],
        recent_runs: [],
        recent_tasks: [],
      });
    }
    if (url.startsWith("/api/v1/ui/runs")) {
      return jsonResponse({ runs: [], branches: {} });
    }
    return jsonResponse({ repos: [], counts: {}, scheduler: {}, active_agents: [], recent_runs: [], recent_tasks: [] });
  };
  vm.runInContext('state.repo = "/repo"', context);
  await context.openAddTask({ id: "run_late" });
  byId("task-title").value = "late task";
  byId("task-role").value = "implementer";
  byId("task-budget").value = "0.25";
  byId("task-queue").checked = true;
  await modalForm.onsubmit({ preventDefault() {}, submitter: formButtons()[1] });
  await flush();
  assert.equal(postCount, 1);
  assert.equal(modal.open, true, "modal must stay open so the input is not lost");
  assert.equal(byId("task-title").value, "late task");
  assert.match(byId("toast").textContent, /409|integration/i);
  const card = context.renderRunCard({
    id: "run_late",
    goal: "late",
    repo: "/repo",
    base_branch: "main",
    state: "running",
    spent_usd: 0,
    landing: { target_branch: "main", counts: {}, blockers: [], task_count: 1, ready: false },
    tasks: [{ id: "tsk_x", role: "implementer", state: "ready" }],
  });
  assert.doesNotMatch(allText(card), /Add task/);
  modal.close();
});

console.log("");
if (failures.length) {
  console.log(`${failures.length} FAILING CHECK(S)`);
  process.exit(1);
}
console.log("ALL UI CHECKS PASSED");
