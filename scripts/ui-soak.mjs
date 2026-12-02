#!/usr/bin/env node
// UI/API soak for the Kongchi console.
//
// Seeds a throwaway daemon with two repositories, many tasks, notes, and
// archived runs, then drives the console through repo switches, archive
// loading/error states, tab churn, and a 5s polling window. The wrapper
// (scripts/ui-soak.sh) starts the daemon and passes the URLs.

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
    headers: method === "GET" ? {} : { "content-type": "application/json" },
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
}

async function main() {
  await seedRepo(repoA, "REPO-A");
  await seedRepo(repoB, "REPO-B");

  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_BIN,
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
  const page = await context.newPage();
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

    // Planner: a plan_review run opens as an editable graph and approves.
    await page.locator('#main-tabs [data-tab="runs"]').click();
    const planCard = page.locator(".section", { hasText: "REPO-A-PLAN-ONLY-MARKER" });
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
    await page.locator(".planner-note summary").click();
    check((await page.locator(".planner-note").innerText()).includes("REPO-A PLAN-NOTE-MARKER"),
      "planner did not show the architect plan note");

    const runsBefore = await api("GET", `/api/v1/ui/runs?repo=${encodeURIComponent(repoA)}`);
    const planRun = (runsBefore.runs || [])
      .map((entry) => entry.run || entry)
      .find((run) => run.goal === "REPO-A-PLAN-ONLY-MARKER");
    check(planRun?.state === "plan_review", "seeded plan run was not awaiting approval");
    if (planRun) {
      page.once("dialog", (dialog) => dialog.accept());
      await page.getByRole("button", { name: "Approve plan", exact: true }).click();
      await page.waitForSelector(".planner-layout", { state: "detached", timeout: 15000 });
      const planAfter = await api("GET", `/api/v1/runs/${planRun.id}`);
      check(planAfter.state === "running", "approving the plan did not start the run");
      const planTasks = await api("GET", `/api/v1/runs/${planRun.id}/tasks`);
      check(planTasks.every((task) => task.state === "ready"),
        "approving the plan did not release every draft task");
    }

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
