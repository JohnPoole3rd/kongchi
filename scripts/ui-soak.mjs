#!/usr/bin/env node
// UI/API soak for the Kongchi console.
//
// Seeds a throwaway daemon with two repositories, many tasks, notes, and
// archived runs, then drives the console through repo switches, archive
// loading/error states, tab churn, and a 5s polling window. The wrapper
// (scripts/ui-soak.sh) starts the daemon and passes the URLs.

import fs from "node:fs";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_CORE);
const base = process.argv[2];
const repoA = process.argv[3];
const repoB = process.argv[4];
if (!base || !repoA || !repoB) {
  throw new Error("usage: ui-soak.mjs <daemon-url> <repo-a> <repo-b>");
}
if (!process.env.PLAYWRIGHT_CORE || !process.env.CHROMIUM_BIN) {
  throw new Error("PLAYWRIGHT_CORE and CHROMIUM_BIN must be set (run scripts/ui-soak.sh)");
}

const runtimeDir = process.env.KONGCHI_RUNTIME_DIR;
if (!runtimeDir) throw new Error("KONGCHI_RUNTIME_DIR must be set");
const controlToken = fs.readFileSync(`${runtimeDir}/control.token`, "utf8").trim();
if (!controlToken) throw new Error("daemon control token was empty");
// Sandbox environments where /dev/null is an fd-relative symlink
// (/proc/self/fd/N) break in Node children: Node closes inherited fds, so
// the symlink resolves against Node's own (non-device) fd table. Give
// spawned children an explicit writable fd 3 sink so their /dev/null
// probes succeed.
const nullSinkFd = fs.openSync(`${runtimeDir}/.ui-soak-null-sink`, "w+");
const admin = {
  name: "Soak Admin",
  password: "soak-password-123",
  color: "#e8792f",
};

const failures = [];
const consoleErrors = [];
const pageErrors = [];
const archiveRequests = [];
const networkFailures = [];
const badResponses = [];

function check(condition, message) {
  if (!condition) failures.push(message);
}

async function api(method, path, body) {
  const response = await fetch(`${base}${path}`, {
    method,
    headers: {
      authorization: `Bearer ${controlToken}`,
      // Browser-equivalent CSRF signals: the console guard requires an
      // Origin or Sec-Fetch-Site header on mutations (red-team L2).
      origin: base,
      "sec-fetch-site": "same-origin",
      ...(method === "GET" ? {} : { "content-type": "application/json" }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  let value = null;
  try { value = text ? JSON.parse(text) : null; } catch { value = { raw: text }; }
  if (!response.ok) {
    throw new Error(`${method} ${path} -> ${response.status}: ${text}`);
  }
  return value;
}

async function seedRepo(repo, label) {
  try {
    await api("POST", "/api/v1/ui/repos", { path: repo });
  } catch (error) {
    if (!String(error.message).includes("UNIQUE")) throw error;
  }
  const live = await api("POST", "/api/v1/runs", {
    goal: `${label}-LIVE ${"x".repeat(180)}`,
    repo,
    base_branch: "main",
    mode: "auto",
    risk: "low",
    budget_usd: 1.0,
  });
  execFileSync("git", ["-C", repo, "branch", "-f", `kongchi/run/${live.id}`], {
    stdio: ["pipe", "pipe", "pipe", nullSinkFd],
  });
  for (let index = 0; index < 30; index += 1) {
    const title = `${label}-TASK-${String(index).padStart(2, "0")} ${"long-title ".repeat(8)}`;
    const task = await api("POST", `/api/v1/runs/${live.id}/tasks`, {
      title: title.slice(0, 190),
      role: "implementer",
      risk: "low",
      priority: 50 - index,
      budget_usd: 0.25,
      files: [`src/${label.toLowerCase()}-${index}.txt`],
      depends_on: [],
    });
    if (index % 9 === 0) {
      await api("PATCH", `/api/v1/tasks/${task.id}`, { state: "blocked" });
    } else if (index % 13 === 0) {
      await api("PATCH", `/api/v1/tasks/${task.id}`, { state: "cancelled" });
    }
  }
  const archived = await api("POST", "/api/v1/runs", {
    goal: `${label}-ARCHIVED-ONLY-MARKER`,
    repo,
    base_branch: "main",
    mode: "auto",
    risk: "low",
    budget_usd: 1.0,
  });
  await api("DELETE", `/api/v1/runs/${archived.id}`);
  await api("PUT", "/api/v1/ui/repos/notes", {
    repo,
    path: `notes/${label.toLowerCase()}-large`,
    title: `${label} large note`,
    body: `${label} NOTE-MARKER\n${"note body ".repeat(600)}`,
    tags: ["ui-soak"],
  });

  const plan = await api("POST", "/api/v1/runs", {
    goal: `${label}-PLAN-ONLY-MARKER`,
    repo,
    base_branch: "main",
    mode: "plan_approval",
    risk: "low",
    budget_usd: 0.5,
  });
  const planBase = await api("POST", `/api/v1/runs/${plan.id}/tasks`, {
    title: `${label}-PLAN-BASE`,
    role: "implementer",
    risk: "low",
    priority: 20,
    budget_usd: 0.1,
    files: [`src/${label.toLowerCase()}-plan.txt`],
  });
  await api("POST", `/api/v1/runs/${plan.id}/tasks`, {
    title: `${label}-PLAN-DEPENDENT`,
    role: "implementer",
    risk: "low",
    priority: 10,
    budget_usd: 0.1,
    files: [`src/${label.toLowerCase()}-plan.txt`],
    depends_on: [planBase.id],
  });
  await api("PUT", "/api/v1/ui/repos/notes", {
    repo,
    path: `plans/${plan.id}`,
    title: `${label} plan`,
    body: `${label} PLAN-NOTE-MARKER`,
  });

  const bulk = await api("POST", "/api/v1/runs", {
    goal: `${label}-BULK-ONLY-MARKER`,
    repo,
    base_branch: "main",
    mode: "auto",
    risk: "low",
    budget_usd: 0.5,
  });
  for (let index = 0; index < 2; index += 1) {
    await api("POST", `/api/v1/runs/${bulk.id}/tasks`, {
      title: `${label}-BULK-TASK-${index}`,
      role: "implementer",
      risk: "low",
      priority: 10 - index,
      budget_usd: 0.1,
      files: [`src/${label.toLowerCase()}-bulk-${index}.txt`],
    });
  }
}

async function consoleCookie() {
  const meResponse = await fetch(`${base}/api/v1/auth/me`);
  const me = await meResponse.json();
  if (me.setup_required) {
    const response = await fetch(`${base}/api/v1/auth/setup`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        // Console guard: mutations need a browser-equivalent CSRF signal.
        origin: base,
        "sec-fetch-site": "same-origin",
      },
      body: JSON.stringify({ ...admin, setup_code: controlToken }),
    });
    if (!response.ok) {
      throw new Error(`auth setup -> ${response.status}: ${await response.text()}`);
    }
    const setCookie = response.headers.get("set-cookie");
    if (!setCookie) throw new Error("auth setup did not return a session cookie");
    return setCookie.split(";")[0];
  }
  const response = await fetch(`${base}/api/v1/auth/login`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: base,
      "sec-fetch-site": "same-origin",
    },
    body: JSON.stringify({ name: admin.name, password: admin.password }),
  });
  if (!response.ok) {
    throw new Error(`auth login -> ${response.status}: ${await response.text()}`);
  }
  const setCookie = response.headers.get("set-cookie");
  if (!setCookie) throw new Error("auth login did not return a session cookie");
  return setCookie.split(";")[0];
}

async function main() {
  await seedRepo(repoA, "REPO-A");
  await seedRepo(repoB, "REPO-B");
  const sessionCookie = await consoleCookie();
  const regular = {
    name: "Soak User",
    password: "soak-user-password",
    color: "#3b82f6",
  };
  const createdUser = await api("POST", "/api/v1/ui/users", regular);
  await api("PUT", `/api/v1/ui/users/${createdUser.user.id}/repos`, { repos: [repoA] });

  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_BIN,
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
  const [cookieName, cookieValue] = sessionCookie.split("=");
  await context.addCookies([{
    name: cookieName,
    value: cookieValue,
    url: base,
    httpOnly: true,
    sameSite: "Strict",
  }]);
  const page = await context.newPage();
  page.on("dialog", (dialog) => dialog.accept());
  page.on("pageerror", (error) => pageErrors.push(String(error)));
  page.on("console", (message) => {
    if (message.type() === "error") consoleErrors.push(message.text());
  });
  page.on("requestfailed", (request) => {
    const failure = request.failure()?.errorText || "unknown";
    if (!failure.includes("ERR_ABORTED")) {
      networkFailures.push(`${request.method()} ${request.url()} ${failure}`);
    }
  });
  page.on("request", (request) => {
    if (request.url().includes("/api/v1/ui/archive")) archiveRequests.push(request.url());
  });
  page.on("response", (response) => {
    if (response.status() >= 400) {
      badResponses.push(`${response.request().method()} ${response.status()} ${response.url()}`);
    }
  });

  try {
    await page.goto(`${base}/`, { waitUntil: "domcontentloaded" });
    await page.waitForSelector("#main-tabs [data-tab=\"usage\"]", { timeout: 15000 });
    check((await page.locator("header #sign-out").count()) === 0,
      "Sign out is still in the header");
    const inboxBadgeInline = await page.locator('#main-tabs [data-tab="inbox"]').evaluate((tab) => {
      const badge = tab.querySelector(".badge");
      const label = [...tab.childNodes].find((node) =>
        node.nodeType === Node.TEXT_NODE && node.textContent.trim());
      if (!badge || !label) return false;
      const range = document.createRange();
      range.selectNodeContents(label);
      const text = range.getBoundingClientRect();
      const box = badge.getBoundingClientRect();
      return box.top < text.bottom && box.bottom > text.top && box.left >= text.right - 2;
    });
    check(inboxBadgeInline, "Inbox count is not inline with the Inbox label");
    for (const width of [1701, 1700, 1600, 1500, 1440, 1421, 1420, 1300, 1200, 1150, 1100, 900, 700]) {
      await page.setViewportSize({ width, height: 1000 });
      await page.waitForTimeout(120);
      const bar = await page.evaluate(() => {
        const tabs = document.querySelector(".tabs");
        const right = document.querySelector(".top-right");
        const lastTab = document.querySelector("#main-tabs .tab:last-child");
        const tabsRect = tabs.getBoundingClientRect();
        const rightRect = right.getBoundingClientRect();
        return {
          tabsOverflow: tabs.scrollWidth > tabs.clientWidth + 1,
          tabsScrolls: ["auto", "scroll"].includes(getComputedStyle(tabs).overflowX),
          right: rightRect.right,
          rightLeft: rightRect.left,
          lastTabRight: lastTab.getBoundingClientRect().right,
          sameRow: tabsRect.top < rightRect.bottom && rightRect.top < tabsRect.bottom,
          viewport: window.innerWidth,
        };
      });
      check(!bar.tabsOverflow, `top bar tabs overflow at ${width}px`);
      check(!bar.tabsScrolls, `top bar tabs scroll horizontally at ${width}px`);
      check(bar.right <= bar.viewport + 1, `top-right status is off-screen at ${width}px`);
      check(!bar.sameRow || bar.rightLeft >= bar.lastTabRight - 1,
        `top-right overlaps the tabs at ${width}px`);
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
    check((await page.locator("#main-tabs .tab").last().getAttribute("data-tab")) === "search",
      "Search is not the last tab");
    check((await page.locator("#main-tabs .tab-icon[data-tab=\"search\"]").count()) === 1,
      "Search tab is not rendered as an icon");
    await page.locator(".repo-tab", { hasText: "repo-a" }).click();
    await page.locator(".repo-tab.active", { hasText: "repo-a" }).waitFor({ timeout: 15000 });
    await page.locator("#main-tabs [data-tab=\"usage\"]").click();
    await page.getByText("Cost by repository").waitFor({ timeout: 15000 });

    // Load the archive for repo A.
    await page.getByRole("button", { name: "Load archive" }).click();
    await page.getByText("REPO-A-ARCHIVED-ONLY-MARKER").waitFor({ timeout: 15000 });
    check(!(await page.locator("#view").innerText()).includes("REPO-B-ARCHIVED-ONLY-MARKER"),
      "repo A archive leaked repo B rows");

    // Switching repos must not leave repo A's archive visible.
    await page.locator(".repo-tab", { hasText: "repo-b" }).click();
    await page.locator(".repo-tab.active", { hasText: "repo-b" }).waitFor({ timeout: 15000 });
    await page.getByText("Cost by repository").waitFor({ timeout: 15000 });
    await page.getByText("REPO-A-ARCHIVED-ONLY-MARKER").waitFor({ state: "detached", timeout: 15000 });
    check(!(await page.locator("#view").innerText()).includes("REPO-A-ARCHIVED-ONLY-MARKER"),
      "repo A archive rows survived a repo switch");
    await page.getByRole("button", { name: "Load archive" }).click();
    await page.getByText("REPO-B-ARCHIVED-ONLY-MARKER").waitFor({ timeout: 15000 });
    check(!(await page.locator("#view").innerText()).includes("REPO-A-ARCHIVED-ONLY-MARKER"),
      "repo B archive contains repo A rows");

    // Delay an archive fetch, switch repos, and ensure the UI recovers.
    await page.route("**/api/v1/ui/archive**", async (route) => {
      await new Promise((resolve) => setTimeout(resolve, 2500));
      await route.continue();
    });
    await page.getByRole("button", { name: "Refresh archive" }).click();
    await page.locator(".repo-tab", { hasText: "repo-a" }).click();
    await page.locator(".repo-tab.active", { hasText: "repo-a" }).waitFor({ timeout: 15000 });
    await page.waitForTimeout(3200);
    await page.unroute("**/api/v1/ui/archive**");
    await page.getByText("Cost by repository").waitFor({ timeout: 15000 });
    check((await page.getByRole("button", { name: /Loading/ }).count()) === 0,
      "archive loader stayed stuck after a repo switch");
    check(!(await page.locator("#view").innerText()).includes("REPO-B-ARCHIVED-ONLY-MARKER"),
      "delayed repo B archive overwrote repo A after the switch");

    // Abort an archive request; the error state must expose a retry.
    await page.route("**/api/v1/ui/archive**", (route) => route.abort());
    await page.getByRole("button", { name: "Refresh archive" }).click();
    await page.getByText(/^Archive unavailable:/).waitFor({ timeout: 15000 });
    await page.unroute("**/api/v1/ui/archive**");
    await page.getByRole("button", { name: "Retry archive" }).click();
    await page.getByText("REPO-A-ARCHIVED-ONLY-MARKER").waitFor({ timeout: 15000 });

    // The Git tab must render the graph and a commit diff, not just a shell.
    await page.locator('#main-tabs [data-tab="git"]').click();
    await page.waitForSelector(".git-layout", { timeout: 15000 });
    await page.locator(".git-commit").first().click();
    await page.waitForSelector(".git-diff-body .playbook-diff", { timeout: 15000 });
    check((await page.locator(".git-files .btn").count()) > 0,
      "Git commit diff did not list changed files");
    await page.getByRole("button", { name: "Changes", exact: true }).click();
    await page.waitForSelector(".git-rail-body", { timeout: 15000 });

    // A long run goal must not make the diff header push the diff off-screen.
    await page.locator('#main-tabs [data-tab="runs"]').click();
    const longRunCard = page.locator(".section", { hasText: "REPO-A-LIVE" }).first();
    await longRunCard.waitFor({ timeout: 15000 });
    await longRunCard.getByRole("button", { name: "Diff", exact: true }).click();
    await page.waitForSelector(".git-diff-label", { timeout: 15000 });
    const diffLayout = await page.evaluate(() => {
      const head = document.querySelector(".git-diff-head");
      const scroll = document.querySelector(".git-diff-scroll");
      const label = document.querySelector(".git-diff-label");
      return {
        headHeight: head.getBoundingClientRect().height,
        scrollBottom: scroll ? scroll.getBoundingClientRect().bottom : null,
        viewport: window.innerHeight,
        clamp: label ? getComputedStyle(label).webkitLineClamp : "",
      };
    });
    check(diffLayout.headHeight <= 140,
      `run diff header is too tall (${Math.round(diffLayout.headHeight)}px)`);
    check(diffLayout.clamp === "2", "run diff description is not line-clamped");
    check(diffLayout.scrollBottom === null || diffLayout.scrollBottom <= diffLayout.viewport + 1,
      "run description pushed the diff below the viewport");

    // Run workspace: graph, health, task table, activity, and a report.
    await page.locator('#main-tabs [data-tab="runs"]').click();
    const planCard = page.locator(".section", { hasText: "REPO-A-PLAN-ONLY-MARKER" });
    await planCard.waitFor({ timeout: 15000 });
    await planCard.getByRole("button", { name: "Open run" }).click();
    await page.waitForSelector(".planner-graph", { timeout: 15000 });
    check((await page.locator(".planner-node").count()) === 2,
      "run workspace did not render the task graph");
    check((await page.locator(".bulk-bar").count()) === 1,
      "run workspace did not render bulk actions");
    check((await page.locator(".nix-environment").count()) === 1,
      "run workspace did not render the Nix environment panel");
    check((await page.locator(".run-health").innerText()).includes("WHY IT IS WAITING"),
      "run workspace did not render run health");
    check((await page.locator(".section", { hasText: "ACTIVITY" }).innerText()).includes("Run created"),
      "run workspace did not render activity");
    await page.getByRole("button", { name: "Details", exact: true }).first().click();
    await page.waitForSelector("#modal[open]", { timeout: 15000 });
    const titleBox = page.locator("#modal .task-title-box").first();
    await titleBox.waitFor({ timeout: 15000 });
    check((await titleBox.count()) === 1,
      "task details did not render the capped title box");
    const titleBoxStyle = await titleBox.evaluate((element) => {
      const style = getComputedStyle(element);
      return { overflowY: style.overflowY, maxHeight: style.maxHeight };
    });
    check(titleBoxStyle.overflowY === "auto" && titleBoxStyle.maxHeight !== "none",
      "task details title is not capped and scrollable");
    await page.locator("#modal button", { hasText: "Close" }).click();
    await page.getByRole("button", { name: "Health", exact: true }).click();
    await page.waitForSelector("#modal[open]", { timeout: 15000 });
    await page.waitForTimeout(400);
    check((await page.locator("#modal").innerText()).includes("RUN BUDGET"),
      "run health modal did not report the budget");
    await page.locator("#modal button", { hasText: "Close" }).click();
    await page.getByRole("button", { name: "Report", exact: true }).click();
    await page.waitForSelector("#modal[open]", { timeout: 15000 });
    await page.waitForTimeout(500);
    check((await page.locator("#modal").innerText()).includes("Markdown report"),
      "run report modal did not render the Markdown report");
    await page.locator("#modal button", { hasText: "Close" }).click();
    await page.getByRole("button", { name: "← Runs" }).click();

    // Planner: a plan_review run opens as an editable graph and approves.
    await planCard.waitFor({ timeout: 15000 });
    await planCard.getByRole("button", { name: "Open planner" }).click();
    await page.waitForSelector(".planner-layout", { timeout: 15000 });
    check((await page.locator(".planner-node").count()) === 2,
      "planner did not render both planned tasks");
    check((await page.locator(".planner-edges path").count()) === 1,
      "planner did not render the dependency edge");
    check((await page.locator(".planner-node.conflict").count()) === 2,
      "planner did not flag the overlapping scopes");
    check((await page.locator(".planner-validation").innerText()).includes("overlapping file scope"),
      "planner did not show the scope-conflict warning");
    await page.locator(".planner-node", { hasText: "REPO-A-PLAN-DEPENDENT" }).click();
    check(await page.locator(".planner-deps input").isChecked(),
      "planner dependency checkbox was not checked for the dependent task");
    await page.locator("#view .planner-note summary").click();
    check((await page.locator("#view .planner-note").innerText()).includes("REPO-A PLAN-NOTE-MARKER"),
      "planner did not show the architect plan note");

    const runsBefore = await api("GET", `/api/v1/ui/runs?repo=${encodeURIComponent(repoA)}`);
    const planRun = (runsBefore.runs || [])
      .map((entry) => entry.run || entry)
      .find((run) => run.goal === "REPO-A-PLAN-ONLY-MARKER");
    check(planRun?.state === "plan_review", "seeded plan run was not awaiting approval");
    if (planRun) {
      await page.getByRole("button", { name: "Approve plan", exact: true }).click();
      await page.waitForSelector(".planner-layout", { state: "detached", timeout: 15000 });
      const planAfter = await api("GET", `/api/v1/runs/${planRun.id}`);
      check(planAfter.state === "running", "approving the plan did not start the run");
      const planTasks = await api("GET", `/api/v1/runs/${planRun.id}/tasks`);
      check(planTasks.every((task) => task.state === "ready"),
        "approving the plan did not release every draft task");
    }

    // Global search and cross-repository navigation.
    const runSearch = async (query) => {
      await page.locator('#main-tabs [data-tab="search"]').click();
      await page.waitForSelector("#search-input", { timeout: 15000 });
      await page.locator("#search-input").fill(query);
      await page.keyboard.press("Enter");
      await page.waitForTimeout(900);
    };
    await runSearch("REPO-A-PLAN-ONLY-MARKER");
    check((await page.locator("#search-results").innerText()).includes("REPO-A-PLAN-ONLY-MARKER"),
      "search did not find the plan run");
    await page.locator(".search-result", { hasText: "REPO-A-PLAN-ONLY-MARKER" }).first().click();
    await page.waitForSelector(".planner-graph", { timeout: 15000 });
    await page.getByRole("button", { name: "← Runs" }).click();
    await runSearch("REPO-B NOTE-MARKER");
    await page.locator(".search-result", { hasText: "REPO-B large note" }).first().click();
    await page.waitForTimeout(1200);
    check((await page.locator(".repo-tab.active").innerText()) === "repo-b",
      "note search did not switch to the note repository");
    check((await page.locator(".note-tree-note.active").innerText()).includes("REPO-B large note"),
      "note search did not select the matching note");
    await page.locator(".repo-tab", { hasText: "repo-a" }).click();
    await page.locator(".repo-tab.active", { hasText: "repo-a" }).waitFor({ timeout: 15000 });

    // Bulk queue and cancel a dedicated run.
    await page.locator('#main-tabs [data-tab="runs"]').click();
    const bulkCard = page.locator(".section", { hasText: "REPO-A-BULK-ONLY-MARKER" });
    await bulkCard.waitFor({ timeout: 15000 });
    await bulkCard.getByRole("button", { name: "Open run" }).click();
    await page.waitForSelector(".bulk-bar", { timeout: 15000 });
    const runsForBulk = await api("GET", `/api/v1/ui/runs?repo=${encodeURIComponent(repoA)}`);
    const bulkRun = (runsForBulk.runs || [])
      .map((entry) => entry.run || entry)
      .find((run) => run.goal === "REPO-A-BULK-ONLY-MARKER");
    check(Boolean(bulkRun), "bulk run was not seeded");
    await page.getByRole("button", { name: "Nudge", exact: true }).first().click();
    await page.locator("#nudge-body").fill("UI soak nudge");
    await page.locator("#modal button[type=submit]").click();
    await page.waitForTimeout(600);
    check((await page.locator("#toast").innerText()).includes("Message sent"),
      "nudge did not send a task message");
    await page.getByRole("button", { name: "Queue drafts", exact: true }).click();
    await page.waitForTimeout(1200);
    if (bulkRun) {
      const queued = await api("GET", `/api/v1/runs/${bulkRun.id}/tasks`);
      check(queued.every((task) => task.state === "ready"),
        "bulk queue did not release every draft");
      const boxes = page.locator(".run-task-select");
      await boxes.nth(0).check();
      await boxes.nth(1).check();
      await page.getByRole("button", { name: "Cancel selected", exact: true }).click();
      await page.waitForTimeout(1200);
      const cancelled = await api("GET", `/api/v1/runs/${bulkRun.id}/tasks`);
      check(cancelled.every((task) => task.state === "cancelled"),
        "bulk cancel did not cancel every selected task");
    }
    await page.getByRole("button", { name: "← Runs" }).click();

    // Live pause and repository preflight.
    await page.locator('#main-tabs [data-tab="overview"]').click();
    await page.waitForTimeout(500);
    const waitForScheduler = async (paused) => {
      for (let index = 0; index < 40; index += 1) {
        if ((await api("GET", "/api/v1/scheduler")).paused === paused) return true;
        await page.waitForTimeout(100);
      }
      return false;
    };
    await page.getByRole("button", { name: "Pause automation", exact: true }).click();
    check(await waitForScheduler(true),
      "pause automation did not reach the scheduler API");
    await page.getByRole("button", { name: "Resume automation", exact: true }).click();
    check(await waitForScheduler(false),
      "resume automation did not reach the scheduler API");
    await page.locator('#main-tabs [data-tab="runs"]').click();
    await page.getByRole("button", { name: "Preflight", exact: true }).click();
    await page.waitForSelector("#modal[open]", { timeout: 15000 });
    await page.waitForTimeout(500);
    check((await page.locator("#modal").innerText()).includes("git repository"),
      "preflight did not report the repository checks");
    await page.locator("#modal button", { hasText: "Close" }).click();

    // A task deep link opens the run workspace and the task details.
    const runsForLink = await api("GET", `/api/v1/ui/runs?repo=${encodeURIComponent(repoA)}`);
    const planRunForLink = (runsForLink.runs || [])
      .map((entry) => entry.run || entry)
      .find((run) => run.goal === "REPO-A-PLAN-ONLY-MARKER");
    check(Boolean(planRunForLink), "plan run was not available for a deep link");
    if (planRunForLink) {
      const linkedTasks = await api("GET", `/api/v1/runs/${planRunForLink.id}/tasks`);
      const linkedTask = linkedTasks[0];
      await page.goto(`${base}/?repo=${encodeURIComponent(repoA)}#tasks/${linkedTask.id}`, {
        waitUntil: "networkidle",
      });
      await page.waitForSelector("#modal[open]", { timeout: 15000 });
      check((await page.locator("#modal").innerText()).includes(linkedTask.title),
        "task deep link did not open the task details");
      await page.locator("#modal button", { hasText: "Close" }).click();
      await page.waitForSelector(".planner-graph", { timeout: 15000 });
      const beforeDuplicate = (await api("GET", `/api/v1/ui/runs?repo=${encodeURIComponent(repoA)}`)).runs.length;
      await page.getByRole("button", { name: "Duplicate", exact: true }).click();
      await page.waitForSelector(".planner-layout", { timeout: 15000 });
      const afterDuplicate = (await api("GET", `/api/v1/ui/runs?repo=${encodeURIComponent(repoA)}`)).runs.length;
      check(afterDuplicate === beforeDuplicate + 1,
        "duplicate run did not create a new plan");
      await page.getByRole("button", { name: "← Runs" }).click();
    }

    // Admin user management is reachable and shows the seeded administrator.
    await page.locator('#main-tabs [data-tab="settings"]').click();
    await page.locator(".settings-tab", { hasText: "Users" }).click();
    await page.getByText("Console users").waitFor({ timeout: 15000 });
    check((await page.locator("#view").innerText()).includes("Soak Admin"),
      "user management did not show the seeded administrator");
    check((await page.getByRole("button", { name: "Add user", exact: true }).count()) === 1,
      "user management did not render the add-user action");
    check(await page.locator("#view").getByRole("button", { name: "Sign out", exact: true }).isVisible(),
      "Sign out is not available in Settings > Users");

    // Rapid tab churn: Usage must not leave another tab's DOM in place.
    for (const tab of ["git", "notes", "agents", "diagnostics", "usage", "overview", "usage"]) {
      await page.locator(`#main-tabs [data-tab="${tab}"]`).click();
      await page.waitForTimeout(250);
    }
    await page.getByText("Cost by repository").waitFor({ timeout: 15000 });
    check(!(await page.locator("#view").innerText()).includes("Loading…"),
      "Usage stayed on a loading view after rapid tab churn");

    // The archive is on-demand: it must not be fetched by the 5s usage poll.
    archiveRequests.length = 0;
    await page.waitForTimeout(6500);
    check(archiveRequests.length === 0,
      `archive endpoint was polled by the 5s cycle: ${archiveRequests.join(", ")}`);

    // The overview and usage APIs should stay healthy under the seeded load.
    const overview = await api("GET", "/api/v1/ui/overview");
    check((overview.repos || []).length >= 2, "overview did not report both repositories");
    const usage = await api("GET", "/api/v1/ui/usage?repo=" + encodeURIComponent(repoA));
    check((usage.runs || 0) >= 1, "usage did not report repo A runs");
    const archive = await api("GET", "/api/v1/ui/archive?repo=" + encodeURIComponent(repoA));
    check((archive.runs || []).some((entry) => entry.run?.goal === "REPO-A-ARCHIVED-ONLY-MARKER"),
      "archive API did not report the archived repo A run");

    // A regular user must not see administrator tabs or repositories they
    // were not granted, even though the admin account can see both.
    const regularContext = await browser.newContext({
      viewport: { width: 1440, height: 1000 },
    });
    const regularPage = await regularContext.newPage();
    await regularPage.goto(`${base}/`, { waitUntil: "domcontentloaded" });
    await regularPage.locator("#auth-screen:not(.hidden)").waitFor({ timeout: 15000 });
    await regularPage.locator("#auth-name").fill(regular.name);
    await regularPage.locator("#auth-password").fill(regular.password);
    await regularPage.locator("#auth-submit").click();
    await regularPage.locator("#user-badge", { hasText: "Soak User" }).waitFor({ timeout: 15000 });
    check(await regularPage.locator('#main-tabs [data-tab="settings"]').isVisible(),
      "regular user cannot reach Settings to sign out");
    check(!(await regularPage.locator('#main-tabs [data-tab="diagnostics"]').isVisible()),
      "regular user can see the Diagnostics tab");
    check(!(await regularPage.locator('#main-tabs [data-tab="usage"]').isVisible()),
      "regular user can see the Usage tab");
    await regularPage.locator(".repo-tab", { hasText: "repo-a" }).waitFor({ timeout: 15000 });
    check((await regularPage.locator(".repo-tab", { hasText: "repo-b" }).count()) === 0,
      "regular user can see an ungranted repository");
    await regularPage.locator('#main-tabs [data-tab="settings"]').click();
    await regularPage.locator(".settings-tab", { hasText: "Users" }).waitFor({ timeout: 15000 });
    check((await regularPage.locator(".settings-tab").count()) === 1,
      "regular user can see administrator settings tabs");
    check(await regularPage.getByRole("button", { name: "Sign out", exact: true }).isVisible(),
      "regular user cannot sign out from Settings > Users");
    await regularPage.getByRole("button", { name: "Sign out", exact: true }).click();
    await regularPage.locator("#auth-screen:not(.hidden)").waitFor({ timeout: 15000 });
    await regularContext.close();

    await page.screenshot({
      path: process.env.UI_SOAK_SCREENSHOT || "/tmp/opencode/kongchi-ui-soak.png",
      fullPage: true,
    });
  } finally {
    await context.close();
    await browser.close();
  }

  if (pageErrors.length) failures.push(`page errors: ${pageErrors.join(" | ")}`);
  const unexpectedConsole = consoleErrors.filter((text) =>
    !text.includes("Failed to load resource") && !text.includes("ERR_ABORTED"));
  if (unexpectedConsole.length) failures.push(`console errors: ${unexpectedConsole.join(" | ")}`);
  const unexpectedNetwork = networkFailures.filter((failure) =>
    !failure.includes("/api/v1/ui/archive"));
  if (unexpectedNetwork.length) failures.push(`network failures: ${unexpectedNetwork.join(" | ")}`);
  if (badResponses.length) failures.push(`HTTP responses >= 400: ${badResponses.join(" | ")}`);

  if (consoleErrors.length) {
    console.log(`console messages (including expected abort): ${consoleErrors.join(" | ")}`);
  }
  if (badResponses.length) {
    console.log(`HTTP responses >= 400: ${badResponses.join(" | ")}`);
  }
  if (failures.length) {
    console.error("UI SOAK FAIL");
    for (const failure of failures) console.error(`- ${failure}`);
    process.exitCode = 1;
    return;
  }
  console.log("UI SOAK PASS");
  console.log(`archive requests during the idle poll window: ${archiveRequests.length}`);
}

main().catch((error) => {
  console.error("UI SOAK ERROR");
  console.error(error.stack || error);
  process.exitCode = 1;
});
