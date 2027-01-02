const TABS = ["overview", "runs", "git", "notes", "inbox", "agents", "diagnostics", "usage", "operator", "settings", "search"];
const SETTINGS_TABS = [
  ["general", "General"],
  ["models", "Models"],
  ["providers", "Providers"],
  ["clients", "Broker clients"],
  ["repo", "Repository"],
  ["users", "Users"],
  ["advanced", "Advanced"],
];

const initialHash = location.hash.replace("#", "");
const [initialTab, initialSettingsRaw] = initialHash.split("/");
const normalizeSettingsTab = (id) => (id === "global" ? "general" : id === "hosts" ? "clients" : id);
const initialSettings = normalizeSettingsTab(initialSettingsRaw);
const state = {
  tab: initialTab === "tasks" ? "runs" : TABS.includes(initialTab) ? initialTab : "overview",
  user: null,
  setupRequired: false,
  authBusy: false,
  consoleStarted: false,
  users: null,
  repo: new URLSearchParams(location.search).get("repo") || "",
  repos: [],
  overview: null,
  autoMerge: true,
  settingsTab: SETTINGS_TABS.some(([id]) => id === initialSettings) ? initialSettings : "general",
  chatBusy: false,
  chatImages: [],
  operatorPending: null,
  operatorActivityBusy: false,
  actionBusy: false,
  integrationClosed: new Set(),
  pendingTasks: new Map(),
  loading: true,
  hostToken: null,
  refreshSeq: 0,
  agentsAll: false,
  agentPage: 0,
  git: null,
  gitError: "",
  gitLoading: false,
  gitView: "branches",
  gitBranch: null,
  gitSelection: null,
  gitDiff: null,
  gitDiffError: "",
  gitDiffLoading: false,
  gitDiffKey: "",
  gitDiffSeq: 0,
  plannerRunId: "",
  plannerData: null,
  plannerError: "",
  plannerSelection: null,
  plannerBusy: false,
  runWorkspaceId: initialTab === "runs" && initialSettingsRaw ? initialSettingsRaw : "",
  runWorkspaceData: null,
  runWorkspaceError: "",
  runWorkspaceLoading: false,
  runWorkspaceSeq: 0,
  runBulkSelection: new Set(),
  runBulkBusy: false,
  nixBusy: false,
  deadlineBusy: false,
  searchQuery: "",
  searchResults: null,
  searchLoading: false,
  searchSeq: 0,
  searchFocus: false,
  pendingNotePath: "",
  pendingTaskId: initialTab === "tasks" ? initialSettingsRaw : "",
  schedulerPaused: false,
  inboxCount: 0,
  lastInboxCount: 0,
  inboxSeen: false,
  notificationsEnabled: localStorage.getItem("kongchi.notifications") === "1",
  pushStatus: null,
  pushBusy: false,
  usageSince: "",
  usageSinceAt: "",
  usageReady: false,
  usageRendered: false,
  archiveData: null,
  archiveLoading: false,
  archiveError: null,
  archiveSeq: 0,
  noteSelection: "",
  noteCollapsed: new Set(),
  renderDigest: "",
  renderedTab: "",
};

const $ = (id) => document.getElementById(id);
const view = $("view");

/* ------------------------------------------------------------------ helpers */

/* Build a DOM element. Attribute contract (PWA-6):
 *  - text   → textContent; the safe default for untrusted/API strings.
 *  - class  → className; prefer allowlisted tokens for API-derived values
 *             (see safeClassToken below).
 *  - html   → innerHTML — the RAW MARKUP sink. Only use when the markup is
 *             trusted and sanitized; this is the one key that can
 *             reintroduce XSS if unsanitized content is passed.
 *  - on*    → event listeners (function values only).
 *  - checked/value → DOM properties.
 *  - anything else → setAttribute.
 * Children are appended as nodes or plain text. Default to text/children;
 * require a sanitize step before using the `html` key.
 */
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
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

/* Client-side guards for API-provided strings interpolated into style/class
 * attributes (PWA-4). The server validates colors and enum-like fields too;
 * these guards are defense in depth so a future endpoint — or a
 * response-modifying proxy — cannot inject CSS or class syntax even if the
 * server-side validation regresses. Keep server validation as the first
 * line of defense. */
const COLOR_RE = /^#[0-9a-fA-F]{6}$/;
const CLASS_TOKEN_RE = /^[a-z0-9][a-z0-9 _-]{0,47}$/;

function safeColor(value, fallback) {
  const color = String(value ?? "").trim();
  return COLOR_RE.test(color) ? color : fallback;
}

/* Lowercase class-name text: alphanumerics, space, underscore, hyphen.
 * Rejects anything that could carry CSS or markup syntax (quotes, braces,
 * semicolons, angle brackets, colons); multi-word chip labels such as
 * "0 unread" stay valid class strings. */
function safeClassToken(value, fallback) {
  const token = String(value ?? "").trim().toLowerCase();
  return CLASS_TOKEN_RE.test(token) ? token : fallback;
}

/* True for data:image/* URLs — the only shape attachment/image payloads may
 * take (server contract + PWA-7). Anything else must not be rendered as an
 * href/src without a fallback. */
function isDataImageUrl(value) {
  return /^data:image\//.test(String(value ?? ""));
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
    if (response.status === 401 && state.consoleStarted) {
      showAuth("Your session expired. Sign in again.");
    }
    const message = data?.error?.message || data?.message || response.statusText;
    const error = new Error(`${response.status}: ${message}`);
    error.status = response.status;
    error.code = data?.error?.code || null;
    error.payload = data;
    error.field = data?.error?.field || null;
    throw error;
  }
  return data;
}

let toastTimer = null;
let modalGeneration = 0;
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
const fmtUptime = (secs) => {
  const total = Math.max(0, Math.floor(Number(secs) || 0));
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  if (days) return `${days}d ${hours}h`;
  if (hours) return `${hours}h ${minutes}m`;
  if (minutes) return `${minutes}m ${total % 60}s`;
  return `${total}s`;
};
const short = (text, max = 90) => {
  const value = String(text ?? "");
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
};
const lines = (id) => ($(id)?.value || "").split("\n").map((line) => line.trim()).filter(Boolean);
const csv = (id) => ($(id)?.value || "").split(",").map((item) => item.trim()).filter(Boolean);
const val = (id) => $(id)?.value ?? "";
const num = (id) => Number($(id)?.value || 0);
const checked = (id) => Boolean($(id)?.checked);
const INTEGRATION_CLOSED_MESSAGE = "Integration started — start a new run to add work";
function runHasOpenIntegrator(tasks) {
  return Array.isArray(tasks)
    && tasks.some((task) => task.role === "integrator" && task.state !== "cancelled");
}

function chip(value) {
  return h("span", { class: `chip ${safeClassToken(value, "info")}`, text: value });
}

function card(label, value, sub, hot = false) {
  return h("div", { class: `card${hot ? " hot" : ""}` },
    h("div", { class: "label", text: label }),
    h("div", { class: "value", text: value }),
    sub ? h("div", { class: "sub", text: sub }) : null,
  );
}

function section(title, body, actions = null, extra = null) {
  return h("section", { class: "section" },
    h("div", { class: "section-head" },
      h("div", {}, h("h2", { text: title, title: String(title) }), extra ? h("div", { class: "section-sub", text: extra }) : null),
      actions || h("span"),
    ),
    h("div", { class: "section-body" }, body),
  );
}

function table(headers, rows, empty = "Nothing here yet.") {
  if (!rows.length) {
    return h("div", { class: "empty" },
      h("p", { text: empty }),
    );
  }
  const numeric = new Set(["Spend", "Runs", "Tasks", "Requests", "Errors", "Failures", "Conflicts", "Tripped"]);
  return h("div", { class: "table-wrap" },
    h("table", { class: "data" },
      h("thead", {}, h("tr", {}, ...headers.map((header) =>
        h("th", { class: numeric.has(header) ? "num" : undefined, text: header })))),
      h("tbody", {}, ...rows.map((cells) => h("tr", {},
        ...cells.map((cell) => {
          const numeric = cell instanceof Node && cell.classList?.contains("num");
          return h("td", { class: numeric ? "num" : undefined }, cell instanceof Node ? cell : String(cell ?? "—"));
        }),
      ))),
    ),
  );
}

function button(label, fn, cls = "btn small", disabled = false, title = null) {
  const text = String(label ?? "").replace(/…$/, "");
  return h("button", {
    class: cls,
    type: "button",
    onclick: fn,
    text: label,
    disabled,
    title: title || text,
  });
}

function copyText(text) {
  navigator.clipboard?.writeText(text)
    .then(() => toast("Copied"))
    .catch(() => toast(text));
}

/* --------------------------------------------------------------- navigation */

document.querySelectorAll("#main-tabs .tab").forEach((tab) => {
  tab.classList.toggle("active", tab.dataset.tab === state.tab);
  tab.setAttribute("aria-selected", String(tab.dataset.tab === state.tab));
  tab.addEventListener("click", () => {
    const next = tab.dataset.tab;
    if (next === state.tab) {
      refresh();
      return;
    }
    // Let hashchange do the single state update + refresh.
    location.hash = next;
  });
});

window.addEventListener("hashchange", () => {
  if (!state.user) return;
  const [next, sub] = location.hash.replace("#", "").split("/");
  if (!isAdmin() && ["diagnostics", "usage"].includes(next)) {
    location.hash = "overview";
    return;
  }
  if (next === "tasks" && sub) {
    state.pendingTaskId = sub;
    state.tab = "runs";
  } else if (TABS.includes(next)) {
    if (next !== state.tab) state.usageRendered = false;
    state.tab = next;
    if (next === "runs") {
      state.runWorkspaceId = sub || "";
      if (!sub) state.renderedTab = "";
      if (sub) {
        state.plannerRunId = "";
        state.runWorkspaceData = null;
      }
    } else {
      state.runWorkspaceId = "";
      state.plannerRunId = "";
    }
  } else {
    return;
  }
  const normalized = normalizeSettingsTab(sub);
  if (next === "settings" && !isAdmin()) {
    state.settingsTab = "users";
  } else if (normalized && SETTINGS_TABS.some(([id]) => id === normalized)) {
    state.settingsTab = normalized;
  }
  document.querySelectorAll("#main-tabs .tab").forEach((item) => {
    const active = item.dataset.tab === state.tab;
    item.classList.toggle("active", active);
    item.setAttribute("aria-selected", String(active));
  });
  refresh();
});

$("logo-about").addEventListener("click", toggleAboutPopover);
$("repo-switch").addEventListener("click", openRepoSwitcher);
$("status-toggle").addEventListener("click", toggleStatusPopover);
$("user-badge").addEventListener("click", toggleAccountPopover);

/* Edge fades track scroll position so only the sides that actually have
   content scrolling out of view fade. Scroll events do not bubble, but the
   capture phase catches them from every element, the document included. */
function markScrollFade(el) {
  const overflow = el.scrollHeight - el.clientHeight;
  el.classList.toggle("scroll-top-fade", el.scrollTop > 2);
  el.classList.toggle("scroll-bottom-fade", overflow > 2 && el.scrollTop < overflow - 2);
}

function updateScrollFades() {
  document
    .querySelectorAll(".rail-scroll, .git-rail-body, .git-diff-scroll, .chat-log")
    .forEach(markScrollFade);
  markScrollFade(document.documentElement);
}

document.addEventListener("scroll", (event) => {
  const el = event.target === document ? document.documentElement : event.target;
  if (el instanceof Element) {
    markScrollFade(el);
    trackLiveScroll(el);
  }
}, true);
window.addEventListener("resize", updateScrollFades);
new MutationObserver(updateScrollFades).observe($("view"), { childList: true, subtree: true });

/* Polling re-renders replace the DOM of every scrolling region, which would
   silently reset each one to the top. Snapshot the positions before the render
   and restore them after. A region is matched by its id when it has one, else
   by its structural path from <body>, so a rebuilt region lines up with the one
   the operator was reading. A region read at the very bottom counts as
   "following" and re-pins to the bottom of the new content, so live logs and
   the chat keep flowing instead of freezing at a stale offset. */
const SCROLL_BOTTOM_SLACK = 32;

function scrollRegionKey(el) {
  if (el.id) return `#${el.id}`;
  const parts = [];
  for (let node = el; node && node !== document.body; node = node.parentElement) {
    const parent = node.parentElement;
    const index = parent ? Array.prototype.indexOf.call(parent.children, node) : 0;
    parts.unshift(`${node.tagName.toLowerCase()}[${index}]`);
  }
  return parts.join(">");
}

function isScrollRegion(el) {
  return el.scrollHeight - el.clientHeight > 1 || el.scrollWidth - el.clientWidth > 1;
}

function captureScrollRegions() {
  const positions = new Map();
  const now = performance.now();
  // Drop live-tracked entries for regions that stopped scrolling a while ago.
  for (const [key, entry] of liveScroll) {
    if (now - entry.t > 5000) liveScroll.delete(key);
  }
  for (const el of document.querySelectorAll("*")) {
    if (!isScrollRegion(el)) continue;
    const overflow = el.scrollHeight - el.clientHeight;
    positions.set(scrollRegionKey(el), {
      top: el.scrollTop,
      left: el.scrollLeft,
      atBottom: overflow > 1 && el.scrollTop >= overflow - SCROLL_BOTTOM_SLACK,
      t: now,
    });
  }
  return positions;
}

function restoreScrollRegions(positions) {
  for (const el of document.querySelectorAll("*")) {
    if (!isScrollRegion(el)) continue;
    const key = scrollRegionKey(el);
    const saved = positions.get(key);
    if (!saved) continue;
    // If the region kept moving while the new DOM was being built (scroll or
    // momentum events fired after the snapshot), land on the latest live
    // position instead of the stale snapshot, and keep coasting if it still
    // has velocity so a flick flows through the re-render instead of snapping.
    const live = liveScroll.get(key);
    const src = live && live.t > saved.t ? live : saved;
    el.scrollTop = src.atBottom
      ? el.scrollHeight
      : Math.min(src.top, el.scrollHeight - el.clientHeight);
    el.scrollLeft = Math.min(src.left, el.scrollWidth - el.clientWidth);
    if (live && live.t > saved.t &&
        (Math.abs(live.vTop) > 0.05 || Math.abs(live.vLeft) > 0.05)) {
      coastScrollRegion(el, live.vTop, live.vLeft);
    }
  }
}

/* Live scroll tracking: the polling render window spans an async fetch, so a
   snapshot taken before it can go stale mid-flight. The scroll listener keeps
   the latest position and velocity of every scrolling region in liveScroll;
   restore prefers those when they are newer than the snapshot. */
const liveScroll = new Map();

function trackLiveScroll(el) {
  const key = scrollRegionKey(el);
  const now = performance.now();
  const overflow = el.scrollHeight - el.clientHeight;
  const entry = {
    top: el.scrollTop,
    left: el.scrollLeft,
    atBottom: overflow > 1 && el.scrollTop >= overflow - SCROLL_BOTTOM_SLACK,
    t: now,
    vTop: 0,
    vLeft: 0,
  };
  const prev = liveScroll.get(key);
  if (prev) {
    const dt = now - prev.t;
    // Only treat continuous movement as velocity; large jumps are programmatic
    // (restore/coast) and a long gap means the gesture already ended.
    if (dt > 0 && dt < 150) {
      const dTop = entry.top - prev.top;
      const dLeft = entry.left - prev.left;
      if (Math.abs(dTop) <= 300) entry.vTop = dTop / dt;
      if (Math.abs(dLeft) <= 300) entry.vLeft = dLeft / dt;
      if (prev.vTop) entry.vTop = 0.6 * entry.vTop + 0.4 * prev.vTop;
      if (prev.vLeft) entry.vLeft = 0.6 * entry.vLeft + 0.4 * prev.vLeft;
    }
  }
  liveScroll.set(key, entry);
}

/* Momentum carry-over: replacing the DOM kills the in-flight flick with it.
   Continue the region's motion on the new element with a decaying velocity so
   the gesture feels uninterrupted. Cancelled as soon as the user touches it. */
const coasts = new Map();

function coastScrollRegion(el, vTop, vLeft) {
  const key = scrollRegionKey(el);
  const existing = coasts.get(key);
  if (existing) cancelAnimationFrame(existing.raf);
  const state = { el, raf: 0 };
  coasts.set(key, state);
  const start = performance.now();
  let last = start;
  const velocity = { top: vTop, left: vLeft };
  function step(now) {
    const dt = Math.min(now - last, 50);
    last = now;
    const decay = Math.pow(0.92, dt / 16.7);
    velocity.top *= decay;
    velocity.left *= decay;
    let active = false;
    // End below an imperceptible speed (~8 px/s) and give long flicks room to
    // decay, so the coast glides to a rest instead of halting on a threshold.
    if (Math.abs(velocity.top) > 0.008) { el.scrollTop += velocity.top * dt; active = true; }
    if (Math.abs(velocity.left) > 0.008) { el.scrollLeft += velocity.left * dt; active = true; }
    if (active && now - start < 1500) {
      state.raf = requestAnimationFrame(step);
    } else {
      coasts.delete(key);
    }
  }
  state.raf = requestAnimationFrame(step);
}

// A coast yields the moment the operator takes over the region.
for (const evt of ["wheel", "touchstart", "pointerdown"]) {
  document.addEventListener(evt, (event) => {
    if (!(event.target instanceof Element)) return;
    for (const [key, coast] of coasts) {
      if (coast.el === event.target || coast.el.contains(event.target)) {
        cancelAnimationFrame(coast.raf);
        coasts.delete(key);
      }
    }
  }, true);
}

/* Rail popover cards: compact cards anchored beside the rail, next to the
   button that opened them. The brand, service status, and account triggers
   share one card style: header (icon + title + subtitle), label/value rows,
   and an optional action footer. Only one card is open at a time. */
let railPopover = null;
let railPopoverTrigger = null;

function closeRailPopover() {
  if (!railPopover) return;
  railPopover.remove();
  railPopover = null;
  railPopoverTrigger = null;
  document.removeEventListener("click", closeRailPopoverOutside, true);
  document.removeEventListener("keydown", closeRailPopoverOnKey, true);
}

function closeRailPopoverOutside(event) {
  if (!railPopover) return;
  if (!railPopover.contains(event.target) && !railPopoverTrigger?.contains?.(event.target)) {
    closeRailPopover();
  }
}

function closeRailPopoverOnKey(event) {
  if (event.key === "Escape") closeRailPopover();
}

function openRailPopover(trigger, ariaLabel) {
  closeRailPopover();
  railPopover = h("div", { class: "rail-popover", role: "dialog", "aria-label": ariaLabel });
  railPopoverTrigger = trigger;
  document.body.append(railPopover);
  document.addEventListener("click", closeRailPopoverOutside, true);
  document.addEventListener("keydown", closeRailPopoverOnKey, true);
  return railPopover;
}

/* Centre the card beside its trigger, clamped so it stays inside the viewport. */
function placeRailPopover() {
  if (!railPopover || !railPopoverTrigger) return;
  const rect = railPopoverTrigger.getBoundingClientRect();
  const { height } = railPopover.getBoundingClientRect();
  const centred = rect.top + rect.height / 2 - height / 2;
  railPopover.style.top = `${Math.max(8, Math.min(centred, window.innerHeight - height - 8))}px`;
}

window.addEventListener("resize", placeRailPopover);

function railPopoverHead(icon, title, subtitle) {
  return h("div", { class: "rail-popover-head" }, icon,
    h("div", {},
      h("strong", { text: title }),
      subtitle ? h("div", { class: "dim", text: subtitle }) : null,
    ),
  );
}

function railPopoverRow(label, value) {
  return h("div", { class: "rail-popover-row" },
    h("span", { class: "dim", text: label }),
    value,
  );
}

/* The brand mark answers "what is running?": build identity, complementary to
   the status glow which shows live health. */
async function toggleAboutPopover() {
  if (railPopoverTrigger?.id === "logo-about") {
    closeRailPopover();
    return;
  }
  const popover = openRailPopover($("logo-about"), "About this console");
  const head = railPopoverHead(
    h("img", { class: "logo", src: "/assets/logo.svg", alt: "" }),
    "KONGCHI", "orchestration console",
  );
  const row = (label, value) => railPopoverRow(label, h("span", { text: value }));
  popover.replaceChildren(head, row("Build", "loading…"));
  placeRailPopover();
  try {
    const info = await api(`/api/v1/diagnostics/info${repoQuery()}`);
    if (railPopoverTrigger?.id !== "logo-about") return;
    popover.replaceChildren(
      head,
      row("Version", `v${info.version} · ${info.build?.profile || "?"}`),
      row("Uptime", fmtUptime(info.uptime_secs)),
      row("Daemon", `pid ${info.pid} · ${short(info.bind || "—", 40)}`),
      row("Repository", `${short(info.repo || "—", 30)}${info.base_branch ? ` · ${info.base_branch}` : ""}`),
    );
    placeRailPopover();
  } catch (error) {
    if (railPopoverTrigger?.id === "logo-about") {
      popover.replaceChildren(head, row("Build", short(error.message, 60)));
      placeRailPopover();
    }
  }
}

/* ------------------------------------------------------------------- data */

function unchanged(tab, data) {
  const digest = JSON.stringify(data);
  if (state.renderedTab === tab && state.renderDigest === digest) return true;
  state.renderedTab = tab;
  state.renderDigest = digest;
  return false;
}

async function refresh({ silent = false } = {}) {
  if (!state.user) return;
  if (!isAdmin() && ["diagnostics", "usage"].includes(state.tab)) {
    state.tab = "overview";
    if (location.hash !== "#overview") location.hash = "overview";
    return;
  }
  if (state.actionBusy) return;
  if (!silent && $("modal").open) return;
  const seq = ++state.refreshSeq;
  const tab = state.tab;
  // Leaving Usage must invalidate its render cache; notes/agents/diagnostics
  // do not participate in unchanged(), so a stale usage digest could otherwise
  // suppress the next Usage render and leave the previous tab's DOM visible.
  if (tab !== "usage") state.usageRendered = false;
  document.body.classList.toggle("operator-mode", tab === "operator");
  document.body.classList.toggle("git-tab", tab === "git");
  const scroll = window.scrollY;
  const scrollRegions = captureScrollRegions();
  const focused = document.activeElement?.dataset?.focus;
  try {
    const overview = await api(`/api/v1/ui/overview${repoQuery()}`);
    if (seq !== state.refreshSeq) return;
    state.overview = overview;
    state.autoMerge = Boolean(state.overview.scheduler?.auto_merge);
    state.schedulerPaused = Boolean(state.overview.scheduler?.paused);
    updateInboxAttention(Number(state.overview.counts?.inbox ?? 0));
    state.repos = state.overview.repos || [];
    const selectedStillExists = state.repos.some((repo) => repo.path === state.repo);
    if (!selectedStillExists) {
      state.repo = state.repos[0]?.path || "";
      state.usageReady = false;
      state.usageRendered = false;
      state.archiveData = null;
      state.archiveError = null;
      state.archiveLoading = false;
      state.archiveSeq += 1;
      resetPlanner();
      resetRunWorkspace();
      if (location.hash.startsWith("#runs/") || location.hash.startsWith("#tasks/")) {
        history.replaceState(null, "", "#runs");
      }
      setRepoInUrl(state.repo);
      if (state.repo) return refresh({ silent: true });
    }
    renderHeader();
    if (state.tab !== tab) return;
    if (state.pendingTaskId) {
      const pending = state.pendingTaskId;
      state.pendingTaskId = "";
      await openTaskLink(pending);
      return;
    }
    if (tab === "overview") renderOverview();
    else if (tab === "runs") await renderRuns(seq);
    else if (tab === "search") await renderSearch(seq);
    else if (tab === "git") await renderGit(seq);
    else if (tab === "notes") await renderNotes(seq);
    else if (tab === "inbox") await renderInbox(seq);
    else if (tab === "agents") await renderAgents(seq);
    else if (tab === "diagnostics") await renderDiagnostics(seq);
    else if (tab === "usage") await renderUsage(seq);
    else if (tab === "operator") await renderOperator(seq);
    else if (tab === "settings" && !$("modal").open) await renderSettings(seq);
    if (seq !== state.refreshSeq) return;
    state.loading = false;
    requestAnimationFrame(() => {
      window.scrollTo(0, scroll);
      restoreScrollRegions(scrollRegions);
      if (focused) document.querySelector(`[data-focus="${focused}"]`)?.focus({ preventScroll: true });
    });
  } catch (error) {
    if (seq !== state.refreshSeq) return;
    if (!state.overview) {
      view.replaceChildren(section("Connection error", h("div", { class: "empty" },
        h("p", { text: error.message }),
        button("Retry", () => refresh(), "btn orange"),
      )));
    } else {
      toast(error.message, true);
    }
  }
}

function loadingView(label) {
  return section(label, h("div", { class: "empty", text: "Loading…" }));
}

function errorView(title, error, retry) {
  return section(title, h("div", { class: "empty" },
    h("p", { text: error?.message || String(error) }),
    button("Retry", retry, "btn orange"),
  ));
}

function updateInboxAttention(count) {
  const previous = state.lastInboxCount;
  const shouldNotify = state.inboxSeen && count > previous;
  state.inboxCount = count;
  state.lastInboxCount = count;
  state.inboxSeen = true;
  document.title = count > 0 ? `(${count}) Kongchi console` : "Kongchi console";
  if (!shouldNotify || !state.notificationsEnabled || !document.hidden) return;
  if (!("Notification" in window) || Notification.permission !== "granted") return;
  try {
    new Notification("Kongchi", {
      body: `${count} item${count === 1 ? "" : "s"} need attention`,
      tag: "kongchi-inbox",
    });
  } catch (_error) {
    /* notification failures must not break the poll */
  }
}

function renderHeader() {
  const overview = state.overview;
  if (!overview) return;
  $("inbox-badge").textContent = String(overview.counts?.inbox ?? 0);
  const opencode = overview.opencode || {};
  const hostOk = !opencode.stale && Boolean(overview.host);
  const brokerOk = Boolean(overview.broker?.running);
  const mcpOk = Boolean(overview.mcp?.enabled);
  const glow = $("status-glow");
  if (glow) glow.className = `status-glow ${hostOk && brokerOk && mcpOk ? "ok" : "warn"}`;
  const switcher = $("repo-switch");
  if (switcher) {
    const repo = state.repos.find((entry) => entry.path === state.repo);
    switcher.title = repo ? `Switch repository — current: ${repo.name}` : "Switch repository";
  }
}

/* ------------------------------------------------- rail modal windows */

function openRepoSwitcher() {
  const list = h("div", { class: "repo-list" });
  if (!state.repos.length) {
    list.append(h("p", { class: "sidebar-empty", text: "No repositories yet." }));
  }
  for (const repo of state.repos) {
    list.append(h("div", { class: "repo-row" },
      h("button", {
        class: `repo-tab${state.repo === repo.path ? " active" : ""}`,
        type: "button",
        text: repo.name,
        title: repo.path,
        onclick: () => {
          $("modal").close();
          selectRepo(repo.path);
        },
      }),
      isAdmin()
        ? h("button", {
          class: "repo-remove",
          type: "button",
          text: "×",
          title: `Remove ${repo.name}`,
          "aria-label": `Remove ${repo.name}`,
          onclick: async (event) => {
            event.stopPropagation();
            await removeRepoFromSidebar(repo);
            openRepoSwitcher();
          },
        })
        : null,
    ));
  }
  openInfoModal("Switch repository", [list], isAdmin()
    ? [button("+ Add repository", () => {
      $("modal").close();
      openAddRepo();
    }, "btn small ghost")]
    : null);
}

/* The green glow answers "is everything healthy?": the same three services
   as the rail glow, in the shared popover card, with detail on hover. */
function toggleStatusPopover() {
  if (railPopoverTrigger?.id === "status-toggle") {
    closeRailPopover();
    return;
  }
  const overview = state.overview;
  const opencode = overview?.opencode || {};
  const broker = overview?.broker || {};
  const mcp = overview?.mcp || {};
  const hostOk = !opencode.stale && Boolean(overview?.host);
  const brokerOk = Boolean(broker.running);
  const mcpOk = Boolean(mcp.enabled);
  const hostState = !overview
    ? "unknown"
    : opencode.stale
      ? "restart needed"
      : hostOk
        ? (opencode.managed ? "ready" : short(overview.host, 26))
        : "not ready";
  const row = (name, value, ok, detail) => h("div", { class: "rail-popover-row", title: detail },
    h("span", { class: "dim", text: name }),
    h("span", { class: `pill ${ok ? "ok" : "warn"}`, text: value }),
  );
  const popover = openRailPopover($("status-toggle"), "Service status");
  popover.replaceChildren(
    /* No glow in the header: the rail button right beside the card already
       carries it, and two at once read as a duplicate. */
    railPopoverHead(null, "Service status", "live health of the runtime"),
    ...(overview
      ? [
        row("OpenCode", hostState, hostOk, opencode.last_error || "Kongchi starts and supervises the OpenCode process"),
        row("Broker", brokerOk ? "ready" : "off", brokerOk, brokerOk ? "The broker is accepting provider requests." : "The broker is not running."),
        row("MCP", mcpOk ? "ready" : "off", mcpOk, mcpOk ? "The MCP tool server is enabled." : "The MCP tool server is disabled."),
      ]
      : [railPopoverRow("Status", h("span", { class: "dim", text: "overview data has not loaded yet" }))]),
  );
  placeRailPopover();
}

/* The account card carries the signed-in identity and the way out of it. */
function toggleAccountPopover() {
  if (railPopoverTrigger?.id === "user-badge") {
    closeRailPopover();
    return;
  }
  const account = state.user || {};
  const popover = openRailPopover($("user-badge"), "Account");
  popover.replaceChildren(
    railPopoverHead(
      h("span", { class: "user-dot", style: `background:${safeColor(account.color, "#e8792f")}` }),
      account.name || "Signed in", "console account",
    ),
    railPopoverRow("Role", h("span", { text: account.is_admin ? "Administrator" : "User" })),
    h("div", { class: "rail-popover-actions" },
      button("Sign out", signOut, "btn small danger"),
    ),
  );
  placeRailPopover();
}

async function removeRepoFromSidebar(repo) {
  if (!confirm(`Remove ${repo.name}?\n\nThe repository and its runs stay on disk. Add the path again to show it.`)) return;
  if (state.actionBusy) {
    toast("Another action is still running");
    return;
  }
  state.actionBusy = true;
  try {
    await api(`/api/v1/ui/repos?path=${encodeURIComponent(repo.path)}`, { method: "DELETE" });
    toast(`${repo.name} removed`);
    if (state.repo === repo.path) state.repo = "";
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.actionBusy = false;
  }
  await refresh({ silent: true });
}

function setRepoInUrl(path) {
  const url = new URL(location.href);
  if (path) url.searchParams.set("repo", path);
  else url.searchParams.delete("repo");
  history.replaceState(null, "", url);
}

function selectRepo(path) {
  state.repo = path;
  state.agentPage = 0;
  state.usageReady = false;
  state.usageRendered = false;
  state.archiveData = null;
  state.archiveError = null;
  state.archiveLoading = false;
  state.archiveSeq += 1;
  state.noteSelection = "";
  state.noteCollapsed = new Set();
  state.git = null;
  state.gitError = "";
  state.gitBranch = null;
  state.gitSelection = null;
  state.gitDiff = null;
  state.gitDiffError = "";
  state.gitDiffKey = "";
  state.gitDiffSeq += 1;
  state.gitView = "branches";
  resetPlanner();
  resetRunWorkspace();
  if (location.hash.startsWith("#runs/") || location.hash.startsWith("#tasks/")) {
    history.replaceState(null, "", "#runs");
  }
  setRepoInUrl(path);
  refresh();
}

function repoQuery() {
  return state.repo ? `?repo=${encodeURIComponent(state.repo)}` : "";
}

/* --------------------------------------------------------------- overview */

function statusLabel(item, canLand = false, landingMode = "land") {
  if (item.state === "done") return "landed";
  if (item.state === "plan_review") return "plan review";
  if (item.state === "cancelled") return "cancelled";
  const readyText = landingMode === "pr" ? "ready for PR" : "ready to land";
  if (canLand) return readyText;
  const summary = item.summary || {};
  if ((summary.tasks || 0) > 0 && (summary.open || 0) === 0) return readyText;
  return "in progress";
}

function renderOverview() {
  const overview = state.overview;
  if (!overview) return;
  if (unchanged("overview", overview)) return;
  const scheduler = overview.scheduler || {};
  const counts = overview.counts || {};
  const taskCounts = overview.task_counts || {};
  const recentRuns = new Map((overview.recent_runs || []).map((run) => [run.id, run]));
  const digests = overview.run_summaries || [];
  const children = [
    h("div", { class: "view-toolbar" },
      h("span", { class: "dim", text: state.schedulerPaused
        ? "Automation is paused"
        : scheduler.enabled === false
          ? "Scheduler is disabled — runs advance only through manual actions"
          : "Automation is running" }),
      isAdmin()
        ? button(state.schedulerPaused ? "Resume automation" : "Pause automation", toggleSchedulerPause, "btn small", state.actionBusy)
        : null,
      button("Refresh", () => refresh(), "btn small"),
    ),
    h("div", { class: "grid cols-4" },
      card("Active agents", counts.active_agents ?? 0,
        `OpenCode sessions · ${counts.active_verifiers ?? 0} verifier${(counts.active_verifiers ?? 0) === 1 ? "" : "s"} · limit ${scheduler.max_concurrent ?? "—"}`, true),
      card("Inbox", counts.inbox ?? 0, "review pipeline + decisions"),
      card("Open tasks", taskCounts.open ?? 0, `${counts.tasks ?? 0} tasks · ${counts.runs ?? 0} runs`),
      card("Spend", fmtUSD(overview.spend_usd), `${overview.broker?.requests ?? 0} broker requests`),
    ),
  ];
  const byState = taskCounts.by_state || {};
  if (Object.keys(byState).length) {
    children.push(section("Task states",
      h("div", { class: "chip-row" },
        ...Object.entries(byState).map(([name, count]) =>
          h("span", { class: "count-chip" }, chip(name), h("strong", { text: String(count) }))),
      ),
      null,
      "Counts from the single batched task query",
    ));
  }
  children.push(section("Run digest", table(
    ["Goal", "Status", "Open", "Merged", "Tasks", "Spend", "Action"],
    digests.slice(0, 8).map((item) => {
      const full = recentRuns.get(item.id) || {};
      const summary = item.summary || {};
      return [
        h("div", { class: "cell-stack" },
          h("span", { class: "truncate", title: item.goal, text: short(item.goal, 52) }),
          h("span", { class: "mono dim", title: item.name || item.id, text: short(item.name || item.id, 18) }),
        ),
        chip(statusLabel(item, Boolean(full.can_land), full.landing_mode || item.landing_mode || "land")),
        h("span", { class: "num", text: summary.open ?? 0 }),
        h("span", { class: "num", text: summary.merged ?? 0 }),
        h("span", { class: "num", text: summary.tasks ?? 0 }),
        h("span", { class: "num", text: fmtUSD(item.spent_usd) }),
        h("div", { class: "actions" },
          button("Open run", () => openRunWorkspace(item.id), "btn small"),
          button("Health", () => openRunHealth(item), "btn small ghost"),
          item.state === "plan_review"
            ? button("Open planner", () => openPlanner(item.id), "btn small", state.actionBusy)
            : null,
          item.state === "plan_review" ? button("Approve plan", () => runAction(item.id, "approve-plan"), "btn small", state.actionBusy) : null,
          item.state === "done"
            ? h("span", { class: "dim", text: "landed" })
            : full.can_land
              ? button(
                  (full.landing_mode || "land") === "pr" ? "Open PR" : "Land run",
                  () => runAction(item.id, "land"),
                  "btn orange",
                  state.actionBusy,
                )
              : button("View blockers", () => { location.hash = "runs"; }, "btn small ghost"),
          item.state !== "done" && item.state !== "cancelled" && !full.can_land
            ? button("Cancel run", () => runAction(item.id, "cancel"), "btn small ghost", state.actionBusy)
            : null,
        ),
      ];
    }),
    "No runs in this repository yet.",
  )));
  const active = overview.active_agents || [];
  if (active.length) {
    children.push(section("Active agents", table(
      ["Role", "State", "Task", "Endpoint"],
      active.map((item) => [
        item.session.role,
        chip(item.session.state),
        h("span", { title: item.task?.title || item.session.task_id, text: short(item.task?.title || item.session.task_id, 60) }),
        h("span", { class: "dim", text: short(item.session.host || "—", 30) }),
      ]),
      "No active agents.",
    )));
  }
  view.replaceChildren(...children);
}

async function runAction(runId, action) {
  if (state.actionBusy) {
    toast("Another action is still running");
    return;
  }
  state.actionBusy = true;
  let ok = false;
  let cleanup = null;
  let landedInto = null;
  let landedPr = null;
  try {
    if (action === "land") {
      const result = await api(`/api/v1/runs/${runId}/land`, { method: "POST" });
      landedInto = result?.target_branch;
      landedPr = result?.pr;
    }
    if (action === "cleanup") cleanup = await api(`/api/v1/runs/${runId}/cleanup`, { method: "POST" });
    if (action === "approve-plan") await api(`/api/v1/runs/${runId}/plan/approve`, { method: "POST" });
    if (action === "cancel") {
      if (!confirm(`Cancel run ${runId} and all unfinished tasks? Merged work stays on the run branch until cleanup.`)) return;
      await api(`/api/v1/runs/${runId}/cancel`, { method: "POST" });
    }
    if (action === "wrap-up") {
      if (!confirm(`Wrap up run ${runId}? Not-started tasks will be cancelled; in-flight work finishes and the run waits for you to approve landing.`)) return;
      await api(`/api/v1/runs/${runId}/wrap-up`, { method: "POST" });
    }
    if (action === "cleanup") {
      const branches = cleanup?.branches_deleted ?? 0;
      const worktrees = cleanup?.worktrees_removed ?? 0;
      toast(branches === 0 && worktrees === 0
        ? "Nothing to clean up"
        : `Removed ${branches} branch${branches === 1 ? "" : "es"} and ${worktrees} worktree${worktrees === 1 ? "" : "s"}`);
    } else if (action === "wrap-up") {
      toast("Run is wrapping up");
    } else if (action === "land") {
      toast(landedPr
        ? `PR #${landedPr.number} opened — ${landedPr.url}`
        : landedInto ? `Run landed into ${landedInto}` : "Run updated");
    } else {
      toast("Run updated");
    }
    ok = true;
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.actionBusy = false;
  }
  if (ok) await refresh({ silent: true });
}

/* Push a run's branches to the repository's origin remote with the SSH key
 * registered in settings. Works mid-run and after landing. */
async function pushRun(run) {
  if (state.actionBusy) {
    toast("Another action is still running");
    return;
  }
  // Pushing a run can take a while (many branches over SSH), so show a
  // loading modal instead of leaving the button looking inert — otherwise
  // operators assume the click did nothing and click it repeatedly.
  const generation = openLoadingModal(
    `Pushing ${run.name || short(run.id, 18)} to origin…`,
  );
  state.actionBusy = true;
  try {
    const data = await api(`/api/v1/runs/${encodeURIComponent(run.id)}/push${repoQuery()}`, {
      method: "POST",
    });
    if (generation === modalGeneration && $("modal").open) {
      $("modal").close();
      const count = (data.pushed || []).length;
      toast(
        data.synced
          ? data.message || "Already in sync with origin"
          : `Pushed ${count} branch${count === 1 ? "" : "es"} to origin`,
      );
    }
  } catch (error) {
    if (generation === modalGeneration && $("modal").open) {
      $("modal").close();
      toast(error.message, true);
    }
  } finally {
    state.actionBusy = false;
  }
  await refresh({ silent: true });
}

/* Predict whether landing this run will conflict with its target branch
 * (a throwaway trial merge, nothing persists), and offer to dispatch a
 * conflict resolver when files would conflict. */
async function checkLanding(run) {
  const generation = openLoadingModal(`Landing check ${short(run.id, 18)}`);
  try {
    const data = await api(`/api/v1/runs/${encodeURIComponent(run.id)}/landing-check${repoQuery()}`);
    if (generation !== modalGeneration || !$("modal").open) return;
    $("modal").close();
    const conflictFiles = data.conflicted_files || [];
    openInfoModal(`Landing check ${short(run.id, 18)}`, [
      diagRows([
        ["Target", `${data.target_branch} @ ${short(data.target_head, 12)}`],
        ["Run branch", `${short(data.run_branch, 44)} @ ${short(data.run_head, 12)}`],
        ["Drift", data.up_to_date ? "none — target contained in run branch" : "target has moved past the run branch"],
        ["Result", data.clean ? "clean — landing will not conflict" : `${conflictFiles.length} file${conflictFiles.length === 1 ? "" : "s"} will conflict`],
      ]),
      data.clean
        ? null
        : h("div", {},
            h("div", { class: "label", text: "Predicted conflict files" }),
            table(["File"], conflictFiles.map((file) => [h("span", { class: "mono", text: file })])),
          ),
    ], data.clean ? null : [
      button("Dispatch resolver", () => {
        $("modal").close();
        dispatchLandingResolver(run);
      }, "btn orange"),
    ]);
  } catch (error) {
    if (generation === modalGeneration) {
      $("modal").close();
      toast(error.message, true);
    }
  }
}

/* Dispatch a conflict-resolution task for a landing conflict: a resolver
 * worktree pre-loaded with the target←run merge markers. */
async function dispatchLandingResolver(run) {
  if (state.actionBusy) {
    toast("Another action is still running");
    return;
  }
  state.actionBusy = true;
  try {
    const data = await api(`/api/v1/runs/${encodeURIComponent(run.id)}/landing-resolve${repoQuery()}`, {
      method: "POST",
    });
    toast(`Conflict resolver dispatched: ${short(data.resolution_task_id, 18)}`);
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.actionBusy = false;
  }
  await refresh({ silent: true });
}

/* Re-sync a drifted run: merge the target into the run branch and re-run the
 * integration checks against the synced tree. On conflict or failing checks
 * the trial merge is rolled back and the run branch is left untouched. */
async function rebaseReverify(run) {
  if (state.actionBusy) {
    toast("Another action is still running");
    return;
  }
  state.actionBusy = true;
  let data = null;
  try {
    data = await api(`/api/v1/runs/${encodeURIComponent(run.id)}/rebase-reverify${repoQuery()}`, {
      method: "POST",
    });
  } catch (error) {
    toast(error.message, true);
    state.actionBusy = false;
    await refresh({ silent: true });
    return;
  }
  state.actionBusy = false;
  if (data.up_to_date) {
    toast("Target already contained in the run branch — nothing to rebase");
  } else if ((data.conflicted_files || []).length) {
    const conflicts = data.conflicted_files || [];
    openInfoModal(`Rebase & re-verify ${short(run.id, 18)}`, [
      diagRows([
        ["Target", data.target_branch],
        ["Result", `conflict in ${conflicts.length} file${conflicts.length === 1 ? "" : "s"}`],
        ["State", "trial merge rolled back — run branch untouched"],
      ]),
      h("div", {},
        h("div", { class: "label", text: "Conflicting files" }),
        table(["File"], conflicts.map((file) => [h("span", { class: "mono", text: file })])),
      ),
    ], [
      button("Dispatch resolver", () => {
        $("modal").close();
        dispatchLandingResolver(run);
      }, "btn orange"),
    ]);
  } else if (data.checks_passed === false) {
    const failed = data.failed_checks || [];
    openInfoModal(`Rebase & re-verify ${short(run.id, 18)}`, [
      diagRows([
        ["Target", data.target_branch],
        ["Result", failed.length ? `${failed.length} check${failed.length === 1 ? "" : "s"} failed` : "checks could not run"],
        ["State", "sync merge rolled back — run branch untouched"],
      ]),
      failed.length
        ? h("div", {},
            h("div", { class: "label", text: "Failed checks" }),
            table(["Check"], failed.map((check) => [h("span", { class: "mono", text: check })])),
          )
        : h("div", { class: "dim", text: data.detail || "" }),
    ]);
  } else if (data.synced) {
    toast(`Run branch synced with ${data.target_branch}; checks passed`);
  } else {
    toast(data.detail || "Rebase & re-verify finished");
  }
  await refresh({ silent: true });
}

async function deleteRun(run) {
  if (state.actionBusy) {
    toast("Another action is still running");
    return;
  }
  if (!confirm(`Delete run ${run.id}?\n\nIts tasks, branches, and worktrees will be removed. This cannot be undone.`)) return;
  state.actionBusy = true;
  let deleted = false;
  try {
    await api(`/api/v1/runs/${run.id}`, { method: "DELETE" });
    toast("Run deleted");
    deleted = true;
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.actionBusy = false;
  }
  if (deleted) {
    state.renderedTab = "";
    await refresh({ silent: true });
  }
}

/* -------------------------------------------------------------------- runs */

function renderRunCard(item) {
  const run = item.run || item;
  const landing = item.landing || {};
  const blockers = landing.blockers || [];
  const counts = landing.counts || {};
  const landingMode = landing.landing_mode || "land";
  const isPr = landingMode === "pr";
  const landed = Boolean(landing.landed) || run.state === "done";
  const ready = Boolean(landing.ready);
  const status = landed
    ? { key: "done", label: isPr ? "PR opened" : `landed to ${landing.target_branch || run.base_branch || "main"}` }
    : run.state === "plan_review"
      ? { key: "reviewing", label: "plan review" }
      : ready
        ? { key: "ready", label: isPr ? "ready for PR" : "ready to land" }
        : { key: "blocked", label: blockers.length ? `${blockers.length} open task${blockers.length === 1 ? "" : "s"}` : "in progress" };
  const endsAt = run.ends_at || null;
  const showDeadline = Boolean(endsAt) && !landed;
  const wrappingUp = showDeadline && new Date(endsAt).getTime() <= Date.now();
  const deadlineLabel = run.mode === "persistent"
    ? `persistent · ${wrappingUp ? "wrapping up" : `until ${fmtTime(endsAt)}`}`
    : `${wrappingUp ? "wrapping up" : `until ${fmtTime(endsAt)}`}`;
  const deleteButton = h("button", {
    class: "btn small danger run-delete",
    type: "button",
    title: `Delete run ${run.id}`,
    "aria-label": "Delete run",
    onclick: () => deleteRun(run),
  }, "×");
  let actions;
  if (landed) {
    const remaining = Number(landing.branches_remaining ?? 0);
    actions = h("div", { class: "actions" },
      h("span", {
        class: "chip done",
        text: isPr
          ? `PR to ${landing.target_branch || run.base_branch || "main"}`
          : `on ${landing.target_branch || run.base_branch || "main"}`,
      }),
      remaining > 0
        ? button(`Clean up branches (${remaining})`, () => runAction(run.id, "cleanup"), "btn small")
        : h("span", { class: "dim nowrap", text: "no branches left" }),
    );
  } else if (run.state === "plan_review") {
    actions = h("div", { class: "actions" },
      button("Open planner", () => openPlanner(run.id), "btn small"),
      button("Approve plan", () => runAction(run.id, "approve-plan"), "btn small"),
    );
  } else {
    actions = h("div", { class: "actions" },
      button(isPr ? "Open PR" : "Land", () => runAction(run.id, "land"), "btn orange", !ready || state.actionBusy),
      button("Wrap up", () => runAction(run.id, "wrap-up"), "btn small", state.actionBusy),
      h("span", {
        class: "dim",
        text: ready
          ? isPr
            ? `opens a PR from ${short(landing.run_branch || "the run branch", 34)} to ${landing.target_branch || run.base_branch || "main"}`
            : `merges ${short(landing.run_branch || "the run branch", 34)} into ${landing.target_branch || run.base_branch || "main"}`
          : blockers.length
            ? "resolve the blockers below first"
            : "no tasks yet",
      }),
      !ready && blockers.length ? button("Open inbox", () => { location.hash = "inbox"; }, "btn small ghost") : null,
    );
  }
  const stat = (label, value) => h("div", { class: "run-stat" },
    h("span", { class: "label", text: label }),
    h("span", { text: value }),
  );
  const integrationClosed = Boolean(item.integration_closed)
    || runHasOpenIntegrator(item.tasks)
    || state.integrationClosed.has(run.id);
  // Push button reflects whether the run's work has reached origin yet.
  const push = item.push || {};
  const pushCls = push.state === "synced"
    ? "btn small ghost push-synced"
    : push.state === "unsynced"
      ? "btn small ghost push-unsynced"
      : "btn small ghost";
  const pushTitle = push.state === "synced"
    ? "All run branches are on origin"
    : push.state === "unsynced"
      ? `${push.stale} of ${push.branches} branch${push.branches === 1 ? "" : "es"} not on origin yet`
      : push.state === "no_remote"
        ? "No origin remote configured for this repo"
        : "Push run branches to origin";
  const addTaskButton = landed
    ? null
    : integrationClosed
      ? h("span", { class: "dim nowrap", text: INTEGRATION_CLOSED_MESSAGE })
      : button("Add task", () => openAddTask(run), "btn small ghost", state.actionBusy);
  const children = [
    h("div", { class: "run-meta" },
      h("span", { class: `chip ${status.key}`, text: status.label }),
      !landed && landing.up_to_date === false
        ? h("span", { class: "chip running", title: "Target branch has moved past the run branch — use Rebase & re-verify in the run workspace", text: "target moved" })
        : null,
      showDeadline ? h("span", { class: "chip deadline", text: deadlineLabel }) : null,
      item.pending_devshell
        ? h("span", { class: "chip env", title: "This run's repository has a devshell revision awaiting approval — see the inbox.", text: "env approval" })
        : null,
      h("span", { class: "mono dim", title: run.id, text: run.name || run.id }),
      button("Open run", () => openRunWorkspace(run.id), "btn small"),
      button("Health", () => openRunHealth(run), "btn small ghost"),
      button("Report", () => openRunReport(run.id), "btn small ghost"),
      button("Push", () => pushRun(run), pushCls, state.actionBusy, pushTitle),
      button("Details", () => openRunDetails(run), "btn small ghost", state.actionBusy),
      !landed ? button("Diff", () => openGitDiff("run", run.id, null, run.goal), "btn small ghost") : null,
      addTaskButton,
      deleteButton,
    ),
    h("div", { class: "run-stats" },
      stat("Target", landing.target_branch || run.base_branch || "main"),
      stat("Tasks", String(landing.task_count ?? 0)),
      stat("Merged", String(counts.merged ?? 0)),
      stat("Cancelled", String(counts.cancelled ?? 0)),
      stat("Spend", fmtUSD(run.spent_usd)),
    ),
  ];
  if (blockers.length) {
    children.push(h("div", { class: "run-blockers" },
      h("div", { class: "label", text: "Blocking tasks" }),
      ...blockers.map((task) => h("div", { class: "run-blocker" },
        h("span", { class: `chip ${safeClassToken(task.state, "info")}`, text: task.state }),
        h("span", { class: "run-blocker-role", text: task.role }),
        h("span", { class: "run-blocker-title", title: task.title, text: task.title }),
        task.scope_wait_on
          ? h("span", { class: "dim nowrap", text: `waiting on ${short(task.scope_wait_on.title, 32)}` })
          : null,
      )),
    ));
  }
  return section(run.goal, children, actions, short(run.name || run.id, 20));
}

function preflightView(data) {
  if (!data) return h("div", { class: "dim", text: "Preflight unavailable." });
  return h("div", { class: "preflight" },
    h("div", { class: "preflight-head" },
      h("strong", { text: data.ok ? "Repository is ready" : "Repository has blocking issues" }),
      data.config?.base_branch ? h("span", { class: "dim", text: `base ${data.config.base_branch}` }) : null,
    ),
    ...(data.checks || []).map((check) => h("div", { class: `preflight-row ${safeClassToken(check.status, "info")}` },
      h("span", { class: "preflight-status", text: check.status }),
      h("span", { class: "preflight-name", text: check.name }),
      h("span", { class: "dim preflight-detail", text: check.detail }),
    )),
  );
}

/* The git-style slug the store derives from a goal, kept in sync with
 * normalize_run_name: lower-case, any Unicode letter/digit kept, every
 * other character becomes a `-` word separator, separator runs collapsed,
 * trailing separators stripped. Used to live-preview the run name as the
 * goal is typed. */
function slugifyGoal(goal) {
  // Mirror the server-side slug (store.rs normalize_run_name): keep Unicode
  // letters/digits from any script, turn every other character into a `-`
  // word separator, collapse separator runs, and strip trailing separators.
  let slug = "";
  let lastWasSeparator = true;
  for (const ch of goal.toLowerCase()) {
    const kept = /[\p{L}\p{N}]/u.test(ch) || ".-_".includes(ch);
    if (ch === "-") {
      // A literal hyphen acts as a word separator: collapse runs of them.
      if (slug && !lastWasSeparator) {
        slug += "-";
        lastWasSeparator = true;
      }
      continue;
    }
    if (!kept) {
      if (slug && !lastWasSeparator) {
        slug += "-";
        lastWasSeparator = true;
      }
      continue;
    }
    lastWasSeparator = false;
    slug += ch;
  }
  while (slug.endsWith("-") || slug.endsWith(".") || slug.endsWith("_"))
    slug = slug.slice(0, -1);
  return slug.slice(0, 64);
}

async function openNewRun() {
  if (!state.repo) {
    toast("Select a repository first", true);
    return;
  }
  let settings = { base_branch: "main" };
  let preflight = null;
  try {
    const [settingsData, preflightData] = await Promise.all([
      api(`/api/v1/ui/repos/settings?path=${encodeURIComponent(state.repo)}`),
      api(`/api/v1/ui/repos/preflight?repo=${encodeURIComponent(state.repo)}`).catch(() => null),
    ]);
    settings = settingsData.settings || settings;
    preflight = preflightData;
  } catch (_error) {
    /* use defaults */
  }
  openModal("New run", [
    h("div", { class: "field" },
      h("label", { text: "Repository" }),
      h("div", { class: "mono dim", text: state.repo }),
    ),
    preflightView(preflight),
    fieldText("run-goal", "Goal (one short sentence)", "", "text", undefined, 600, undefined, () => {
      // Live-suggest a git-style name from the goal until the operator
      // types their own.
      const name = $("run-name");
      if (name && !name.dataset.touched) name.value = slugifyGoal(val("run-goal"));
    }),
    h("div", { class: "field" },
      h("label", { for: "run-name", text: "Name (git-style; names the run's branches)" }),
      h("input", {
        id: "run-name",
        type: "text",
        maxlength: 64,
        placeholder: "e.g. fix-login-bug",
        oninput: (event) => { event.target.dataset.touched = "1"; },
      }),
    ),
    fieldText("run-base", "Base branch", settings.base_branch || "main"),
    h("div", { class: "field" },
      h("label", { for: "run-mode", text: "Mode" }),
      h("select", {
        id: "run-mode",
        onchange: (event) => {
          const wrap = $("run-ends-wrap");
          if (wrap) wrap.style.display = event.target.value === "persistent" ? "" : "none";
        },
      },
        h("option", { value: "auto", selected: true, text: "automatic" }),
        h("option", { value: "plan_approval", text: "plan approval" }),
        h("option", { value: "persistent", text: "persistent (until end time)" }),
      ),
    ),
    h("div", { class: "field", id: "run-ends-wrap", style: "display:none" },
      h("label", { for: "run-ends", text: "Ends at" }),
      h("input", { id: "run-ends", type: "datetime-local" }),
    ),
    fieldText("run-budget", "Budget (USD)", "2", "number", "any"),
  ], async () => {
    const mode = val("run-mode");
    const endsAt = val("run-ends");
    if (mode === "persistent" && !endsAt) {
      throw new Error("Persistent runs need an end time");
    }
    const body = {
      repo: state.repo,
      goal: val("run-goal").trim(),
      base_branch: val("run-base").trim() || "main",
      mode,
      budget_usd: Number(val("run-budget")) || 0,
    };
    const name = val("run-name").trim();
    if (name) body.name = name;
    if (endsAt) body.ends_at = new Date(endsAt).toISOString();
    const run = await api(`/api/v1/runs?repo=${encodeURIComponent(state.repo)}`, {
      method: "POST",
      body: JSON.stringify(body),
    });
    toast(`Run created: ${run.name || short(run.id, 18)}`);
    state.renderedTab = "";
    await refresh({ silent: true });
  });
}

function openAddTask(run) {
  if (state.integrationClosed.has(run.id)) {
    toast(INTEGRATION_CLOSED_MESSAGE, true);
    return;
  }
  let createdTask = state.pendingTasks.get(run.id) || null;
  openModal(`Add task to ${short(run.id, 18)}`, [
    fieldText("task-title", "Title (short directive, file scope, acceptance)", "", "text", undefined, 200),
    fieldText("task-name", "Name (short git-style identifier, any style)", "", "text", undefined, 40, "e.g. library-models"),
    fieldText("task-files", "Files / scope (one per line)", "", "textarea"),
    fieldSelect("task-role", "Role", "implementer", [["implementer", "implementer"], ["architect", "architect"], ["integrator", "integrator"], ["redteam", "redteam"]]),
    fieldText("task-priority", "Priority (higher first)", "50", "number"),
    fieldText("task-budget", "Budget (USD)", "0.25", "number", "any"),
    fieldText("task-queue", "Queue immediately", true, "checkbox"),
  ], async () => {
    try {
      if (!createdTask) {
        createdTask = await api(`/api/v1/runs/${run.id}/tasks`, {
          method: "POST",
          body: JSON.stringify({
            title: val("task-title").trim(),
            name: val("task-name").trim(),
            role: val("task-role"),
            priority: Number(val("task-priority")) || 50,
            budget_usd: Number(val("task-budget")) || 0,
            files: lines("task-files"),
          }),
        });
        state.pendingTasks.set(run.id, createdTask);
      }
      const queued = Boolean($("task-queue")?.checked);
      if (queued) {
        await api(`/api/v1/tasks/${createdTask.id}`, {
          method: "PATCH",
          body: JSON.stringify({ state: "ready" }),
        });
      }
      state.pendingTasks.delete(run.id);
      toast(queued ? "Task queued" : "Task created as draft");
      await refresh({ silent: true });
    } catch (error) {
      if (error.status === 409 && (error.code === "integration_closed" || /integration/i.test(error.message))) {
        state.integrationClosed.add(run.id);
        state.renderedTab = "";
      }
      await refresh({ silent: true });
      throw error;
    }
  });
}

async function openRunDetails(run) {
  const requested = run.id;
  const generation = openLoadingModal(`Run ${short(requested, 18)}`);
  try {
    const detail = await api(`/api/v1/runs/${encodeURIComponent(requested)}${repoQuery()}`);
    const info = detail.run || detail;
    if (!info || info.id !== requested) {
      throw new Error(`Run details returned ${info?.id || "no id"} for ${requested}`);
    }
    const tasks = Array.isArray(detail.tasks)
      ? detail.tasks
      : await api(`/api/v1/runs/${encodeURIComponent(requested)}/tasks${repoQuery()}`);
    if (runHasOpenIntegrator(tasks)) state.integrationClosed.add(requested);
    else state.integrationClosed.delete(requested);
    const row = (label, value) => h("div", { class: "detail-row" },
      h("span", { class: "label", text: label }),
      h("span", { text: value ?? "—" }),
    );
    const nodes = [
      h("div", { class: "detail-block" },
        row("Run", info.id),
        row("Goal", info.goal),
        row("Repository", info.repo),
        row("Base branch", info.base_branch),
        row("State", info.state),
        row("Mode", info.mode),
        ...(info.ends_at ? [row("Ends at", fmtTime(info.ends_at))] : []),
        row("Spend", `${fmtUSD(info.spent_usd)} / ${fmtUSD(info.budget_usd)}`),
        row("Created", fmtTime(info.created_at)),
        row("Updated", fmtTime(info.updated_at)),
      ),
      h("div", { class: "detail-section" },
        h("strong", { text: `Tasks (${tasks.length})` }),
        tasks.length
          ? h("div", { class: "detail-block" }, ...tasks.map((task) => h("div", { class: "detail-row" },
            h("span", { class: "label", text: task.state }),
            h("span", { class: "truncate", title: `${task.role} · ${task.title}`, text: short(`${task.role} · ${task.title}`, 160) }),
          )))
          : h("div", { class: "dim", text: "No tasks yet." }),
      ),
    ];
    if (generation !== modalGeneration || !$("modal").open) return;
    openInfoModal(`Run ${short(requested, 18)}`, nodes);
  } catch (error) {
    if (generation === modalGeneration) {
      $("modal").close();
      toast(error.message, true);
    }
  }
}

async function openTaskDetails(taskId) {
  const generation = openLoadingModal(`Task ${short(taskId, 18)}`);
  try {
    const packet = await api(`/api/v1/tasks/${taskId}/packet${repoQuery()}`);
    const task = packet.task || {};
    const changeset = packet.changeset || null;
    const evidence = packet.evidence || [];
    const reviews = packet.reviews || [];
    const row = (label, value) => h("div", { class: "detail-row" },
      h("span", { class: "label", text: label }),
      h("span", { text: value ?? "—" }),
    );
    const nodes = [
      h("div", { class: "detail-block" },
        row("Task", task.id),
        row("Branch", packet.branch),
        h("div", { class: "detail-row" },
          h("span", { class: "label", text: "Title" }),
          h("div", { class: "task-title-box", title: task.title, text: task.title }),
        ),
        row("Role", task.role),
        row("State", task.state),
        row("Spend", `${fmtUSD(task.spent_usd)} / ${fmtUSD(task.budget_usd)}`),
        row("Files", (packet.files || []).join(", ")),
      ),
    ];
    if (changeset) {
      nodes.push(h("div", { class: "detail-section" },
        h("strong", { text: "Change set" }),
        row("Head", changeset.head_sha),
        row("Summary", changeset.summary),
        row("Files", (changeset.files || []).join(", ")),
        h("div", { class: "actions" },
          button("Open diff in Git", () => {
            $("modal").close();
            openGitDiff("task", task.id, null, task.title);
          }, "btn small"),
          !["merged", "cancelled"].includes(task.state)
            ? button("Re-run checks", () => verifyTaskNow(task), "btn small ghost")
            : null,
        ),
      ));
    }
    if (!["merged", "cancelled"].includes(task.state)) {
      nodes.push(h("div", { class: "actions" },
        button("Nudge agent", () => {
          $("modal").close();
          openNudge(task);
        }, "btn small"),
        button("Edit task", () => {
          $("modal").close();
          openTaskEditor(task.id);
        }, "btn small ghost"),
      ));
    }
    if (evidence.length) {
      nodes.push(h("div", { class: "detail-section" },
        h("strong", { text: `Evidence (${evidence.length})` }),
        ...evidence.map((item) => h("details", { class: "review" },
          h("summary", { text: `${item.name} — exit ${item.exit_code ?? "—"}` }),
          h("pre", { class: "detail-pre", text: item.output_tail || "(no output)" }),
        )),
      ));
    }
    if (reviews.length) {
      nodes.push(h("div", { class: "detail-section" },
        h("strong", { text: `Reviews (${reviews.length})` }),
        ...reviews.map((review) => h("details", { class: "review" },
          h("summary", { text: `${review.verdict} · ${fmtTime(review.created_at)}` }),
          h("div", { class: "review-note markdown" }, renderMarkdown(review.notes || "(no notes)")),
          (review.findings || []).length
            ? h("div", { class: "review-findings" },
              ...review.findings.map((finding) => h("div", { class: "review-finding" },
                h("div", { class: "review-finding-head" },
                  chip(finding.severity || "finding"),
                  h("strong", { text: finding.title || "Finding" }),
                ),
                h("div", { class: "dim", text: `${finding.file || "?"}:${finding.line ?? "?"}` }),
                finding.detail ? h("p", { text: finding.detail }) : null,
                finding.suggestion ? h("p", { class: "dim", text: `Suggestion: ${finding.suggestion}` }) : null,
                h("div", { class: "actions" },
                  finding.file
                    ? button("Open diff", () => {
                      $("modal").close();
                      openGitDiff("task", task.id, finding.file, task.title);
                    }, "btn small ghost")
                    : null,
                  button("Create follow-up task", () => {
                    $("modal").close();
                    openFindingFollowUp(task, finding);
                  }, "btn small"),
                ),
              )),
            )
            : null,
        )),
      ));
    }
    if ((packet.messages || []).length) {
      nodes.push(h("div", { class: "detail-section" },
        h("strong", { text: `Messages (${packet.messages.length})` }),
        ...packet.messages.map((message) => h("div", { class: "detail-row" },
          h("span", { class: "label", text: message.kind }),
          h("span", { text: message.body }),
        )),
      ));
    }
    if (generation !== modalGeneration || !$("modal").open) return;
    openInfoModal(`Task ${short(taskId, 18)}`, nodes);
  } catch (error) {
    if (generation === modalGeneration) {
      $("modal").close();
      toast(error.message, true);
    }
  }
}

async function renderRuns(seq) {
  if (state.plannerRunId) {
    await renderPlanner(seq);
    return;
  }
  if (state.runWorkspaceId) {
    await renderRunWorkspace(seq);
    return;
  }
  const data = await api(`/api/v1/ui/runs${repoQuery()}`);
  if (seq !== state.refreshSeq || state.tab !== "runs") return;
  const items = data.runs || [];
  const branches = data.branches || {};
  items.forEach((item) => {
    const run = item.run || item;
    const closed = Boolean(item.landing?.integration?.closed);
    if (closed) state.integrationClosed.add(run.id);
    else state.integrationClosed.delete(run.id);
    item.integration_closed = closed;
  });
  if (seq !== state.refreshSeq || state.tab !== "runs") return;
  if (unchanged("runs", data)) return;
  const orphans = branches.orphans || [];
  const children = items.length
    ? items.map(renderRunCard)
    : [section("Runs",
      h("div", { class: "empty" }, h("p", { text: "No runs for this repository yet." })),
    )];
  if (orphans.length) {
    children.push(section("Orphan branches",
      h("div", {},
        h("p", {
          class: "dim",
          text: `${orphans.length} of ${branches.total ?? orphans.length} kongchi branches belong to runs that are no longer in Kongchi's database. They are leftovers from an older run or a reset database.`,
        }),
        isAdmin()
          ? h("div", { class: "actions" },
            button("Clean up orphan branches", cleanupOrphans, "btn small danger"),
          )
          : null,
      ),
      null,
      short(orphans.join(", "), 80),
    ));
  }
  view.replaceChildren(
    h("div", { class: "view-toolbar" },
      button("New run", openNewRun, "btn orange", state.actionBusy || !state.repo),
    ),
    ...children,
  );
}

async function cleanupOrphans() {
  if (state.actionBusy) {
    toast("Another action is still running");
    return;
  }
  state.actionBusy = true;
  try {
    const report = await api(`/api/v1/ui/repos/branches/cleanup${repoQuery()}`, { method: "POST" });
    const branches = report.branches_deleted ?? 0;
    const worktrees = report.worktrees_removed ?? 0;
    toast(`Removed ${branches} orphan branch${branches === 1 ? "" : "es"} and ${worktrees} worktree${worktrees === 1 ? "" : "s"}`);
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.actionBusy = false;
  }
  await refresh({ silent: true });
}

/* ------------------------------------------------------------------ search */

let searchTimer = null;

function scheduleSearch() {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => loadSearch(), 250);
}

function searchResultRow(title, meta, snippet, onclick) {
  return h("button", { class: "search-result", type: "button", onclick },
    h("span", { class: "search-result-title", text: title }),
    h("span", { class: "search-result-meta", text: meta }),
    snippet ? h("span", { class: "search-result-snippet", text: snippet }) : null,
  );
}

function renderSearchResults() {
  const host = $("search-results");
  if (!host) return;
  if (state.searchLoading) {
    host.replaceChildren(h("div", { class: "empty", text: "Searching…" }));
    return;
  }
  const data = state.searchResults;
  if (!state.searchQuery.trim()) {
    host.replaceChildren(h("div", { class: "empty" },
      h("p", { text: "Search across runs, tasks, notes, reviews, messages, and changed files." }),
      h("p", { class: "dim", text: "Scoped to the repository selected in the rail." }),
    ));
    return;
  }
  if (!data) {
    host.replaceChildren(h("div", { class: "empty", text: "Type to search." }));
    return;
  }
  const groups = [];
  const add = (title, rows) => {
    if (!rows.length) return;
    groups.push(section(title, h("div", { class: "search-list" }, ...rows)));
  };
  add("Runs", (data.runs || []).map((run) =>
    searchResultRow(short(run.goal, 140), `${repoName(run.repo)} · ${run.state} · ${fmtTime(run.updated_at)}`, short(run.id, 28),
      () => openSearchRun(run))));
  add("Tasks", (data.tasks || []).map((task) =>
    searchResultRow(short(task.title, 140), `${repoName(task.repo)} · ${task.state} · ${task.role}`, short(task.run_goal, 120),
      () => openTaskLink(task.id))));
  add("Notes", (data.notes || []).map((note) =>
    searchResultRow(short(note.title || note.path, 140), `${repoName(note.repo)} · ${note.path}`, note.body,
      () => openSearchNote(note))));
  add("Reviews", (data.reviews || []).map((review) =>
    searchResultRow(`${review.verdict}: ${short(review.task_title, 140)}`, `${repoName(review.repo)} · ${fmtTime(review.created_at)}`, review.notes,
      () => openTaskLink(review.task_id))));
  add("Messages", (data.messages || []).map((message) =>
    searchResultRow(`${message.from_operator ? "operator" : message.from_task_id} → ${message.to_task_id}`, `${message.kind} · ${fmtTime(message.created_at)}`, message.body,
      () => openTaskLink(message.to_task_id))));
  add("Files", (data.files || []).map((file) =>
    searchResultRow(file.path, `${repoName(file.repo)} · ${short(file.task_title, 80)} · ${file.task_state}`, short(file.run_goal, 120),
      () => openFileHistory(file.repo, file.path))));
  host.replaceChildren(groups.length
    ? h("div", { class: "search-groups" }, ...groups)
    : h("div", { class: "empty", text: "No matches." }));
}

async function loadSearch() {
  const query = state.searchQuery.trim();
  if (!query) {
    state.searchResults = null;
    state.searchLoading = false;
    renderSearchResults();
    return;
  }
  const generation = ++state.searchSeq;
  state.searchLoading = true;
  renderSearchResults();
  try {
    const params = new URLSearchParams({ q: query, limit: "8" });
    /* Search is always scoped to the repository selected in the rail. */
    if (state.repo) params.set("repo", state.repo);
    const data = await api(`/api/v1/ui/search?${params.toString()}`);
    if (generation !== state.searchSeq) return;
    state.searchResults = data;
  } catch (error) {
    if (generation !== state.searchSeq) return;
    state.searchResults = null;
    toast(error.message, true);
  } finally {
    if (generation === state.searchSeq) {
      state.searchLoading = false;
      renderSearchResults();
    }
  }
}

function renderSearch(seq) {
  if (seq !== undefined && (seq !== state.refreshSeq || state.tab !== "search")) return;
  const existing = document.querySelector(".search-page");
  if (existing) {
    renderSearchResults();
    return;
  }
  const input = h("input", {
    id: "search-input",
    type: "search",
    class: "search-input",
    placeholder: "Search goals, tasks, notes, reviews, messages, files…",
    value: state.searchQuery,
    autocomplete: "off",
    oninput: (event) => {
      state.searchQuery = event.target.value;
      state.searchResults = null;
      scheduleSearch();
    },
    onkeydown: (event) => {
      if (event.key === "Enter") {
        clearTimeout(searchTimer);
        loadSearch();
      }
    },
  });
  view.replaceChildren(
    h("div", { class: "search-page" },
      h("div", { class: "search-bar" },
        input,
        button("Search", () => { clearTimeout(searchTimer); loadSearch(); }, "btn orange"),
      ),
      h("div", { id: "search-results" },
        state.searchResults ? null : h("div", { class: "empty", text: "Type to search." })),
    ),
  );
  if (state.searchQuery.trim() && !state.searchResults) loadSearch();
  else renderSearchResults();
  requestAnimationFrame(() => input.focus());
}

function openSearchRun(run) {
  if (!state.repos.some((repo) => repo.path === run.repo)) {
    toast("That repository is not registered yet", true);
    return;
  }
  if (run.repo !== state.repo) {
    state.repo = run.repo;
    setRepoInUrl(run.repo);
  }
  openRunWorkspace(run.id);
}

function openSearchNote(note) {
  state.pendingNotePath = note.path;
  state.noteSelection = note.path;
  if (note.repo !== state.repo) selectRepo(note.repo);
  location.hash = "notes";
  refresh();
}

async function openFileHistory(repo, path) {
  const generation = openLoadingModal(`History ${short(path, 48)}`);
  try {
    const params = new URLSearchParams({ repo, path, limit: "50" });
    const data = await api(`/api/v1/ui/files?${params.toString()}`);
    if (generation !== modalGeneration || !$("modal").open) return;
    $("modal").close();
    const hits = data.hits || [];
    openInfoModal(`History ${short(path, 48)}`, [
      diagRows([
        ["Repository", repo],
        ["Path", path],
        ["Change sets", hits.length],
      ]),
      hits.length
        ? h("div", { class: "search-list" }, ...hits.map((hit) =>
          searchResultRow(
            hit.task_title,
            `${hit.task_state} · ${fmtTime(hit.created_at)} · ${short(hit.head_sha, 10)}`,
            short(hit.run_goal, 140),
            () => {
              $("modal").close();
              openTaskLink(hit.task_id);
            },
          )))
        : h("div", { class: "empty", text: "No recorded change set touched this path." }),
    ]);
  } catch (error) {
    if (generation === modalGeneration) {
      $("modal").close();
      toast(error.message, true);
    }
  }
}

/* ---------------------------------------------------------------- planner */

function openPlanner(runId) {
  state.plannerRunId = runId;
  state.plannerData = null;
  state.plannerError = "";
  state.plannerSelection = null;
  state.renderedTab = "";
  if (state.tab === "runs") refresh();
  else location.hash = "runs";
}

function resetPlanner() {
  state.plannerRunId = "";
  state.plannerData = null;
  state.plannerError = "";
  state.plannerSelection = null;
  state.plannerBusy = false;
}

function closePlanner() {
  resetPlanner();
  state.renderedTab = "";
  refresh();
}

function plannerDepths(tasks) {
  const byId = new Map(tasks.map((item) => [item.task.id, item]));
  const memo = new Map();
  const visit = (id, stack = new Set()) => {
    if (memo.has(id)) return memo.get(id);
    if (stack.has(id)) return 0;
    const item = byId.get(id);
    if (!item) return 0;
    stack.add(id);
    let depth = 0;
    for (const dependency of item.depends_on || []) {
      if (!byId.has(dependency)) continue;
      depth = Math.max(depth, visit(dependency, stack) + 1);
    }
    stack.delete(id);
    memo.set(id, depth);
    return depth;
  };
  for (const item of tasks) visit(item.task.id);
  return memo;
}

function taskGraph(items, conflicts, selectedId, onSelect, emptyDetail = "") {
  if (!items.length) {
    return h("div", { class: "empty" },
      h("p", { text: "No tasks yet." }),
      h("p", { class: "dim", text: emptyDetail }),
    );
  }
  const depths = plannerDepths(items);
  const columns = new Map();
  const ordered = [...items].sort((left, right) =>
    right.task.priority - left.task.priority || left.task.created_at.localeCompare(right.task.created_at));
  for (const item of ordered) {
    const depth = depths.get(item.task.id) || 0;
    if (!columns.has(depth)) columns.set(depth, []);
    columns.get(depth).push(item);
  }
  const nodeWidth = 232;
  const nodeHeight = 94;
  const gapX = 74;
  const gapY = 16;
  const positions = new Map();
  for (const [depth, itemsAtDepth] of columns) {
    itemsAtDepth.forEach((item, index) => {
      positions.set(item.task.id, {
        x: 20 + depth * (nodeWidth + gapX),
        y: 20 + index * (nodeHeight + gapY),
      });
    });
  }
  const width = 20 + (Math.max(0, ...columns.keys()) + 1) * (nodeWidth + gapX);
  const height = 20 + Math.max(1, ...[...columns.values()].map((itemsAtDepth) => itemsAtDepth.length)) * (nodeHeight + gapY);
  const conflictIds = new Set();
  for (const conflict of conflicts || []) {
    conflictIds.add(conflict.left_task_id);
    conflictIds.add(conflict.right_task_id);
  }
  const svg = svgEl("svg", {
    class: "planner-edges",
    width,
    height,
    viewBox: `0 0 ${width} ${height}`,
    "aria-hidden": "true",
  });
  for (const item of items) {
    const to = positions.get(item.task.id);
    if (!to) continue;
    for (const dependency of item.depends_on || []) {
      const from = positions.get(dependency);
      if (!from) continue;
      const x1 = from.x + nodeWidth;
      const y1 = from.y + nodeHeight / 2;
      const x2 = to.x;
      const y2 = to.y + nodeHeight / 2;
      const mid = (x1 + x2) / 2;
      svg.append(svgEl("path", {
        d: `M ${x1} ${y1} C ${mid} ${y1}, ${mid} ${y2}, ${x2} ${y2}`,
        fill: "none",
        stroke: "var(--orange-dim)",
        "stroke-width": 1.5,
      }));
    }
  }
  const nodes = items.map((item) => {
    const position = positions.get(item.task.id);
    const selected = selectedId === item.task.id;
    const conflict = conflictIds.has(item.task.id);
    return h("button", {
      class: `planner-node${selected ? " selected" : ""}${conflict ? " conflict" : ""}`,
      type: "button",
      title: item.task.title,
      style: `left:${position.x}px;top:${position.y}px;width:${nodeWidth}px;height:${nodeHeight}px`,
      onclick: () => onSelect(item.task.id),
    },
      h("span", { class: "planner-node-title", text: short(item.task.title, 58) }),
      h("span", { class: "planner-node-meta" },
        chip(item.task.state),
        h("span", { text: item.task.role }),
        h("span", { text: fmtUSD(item.task.budget_usd) }),
      ),
      h("span", { class: "planner-node-scope", text: (item.files || []).join(", ") || "no file scope" }),
      (item.depends_on || []).length
        ? h("span", { class: "planner-node-deps", text: `${item.depends_on.length} dependenc${item.depends_on.length === 1 ? "y" : "ies"}` })
        : null,
    );
  });
  return h("div", { class: "planner-graph-scroll" },
    h("div", { class: "planner-graph", style: `width:${width}px;height:${height}px` }, svg, ...nodes),
  );
}

function plannerGraph(planner) {
  return taskGraph(
    planner.tasks || [],
    planner.conflicts || [],
    state.plannerSelection,
    (id) => { state.plannerSelection = id; renderPlannerView(); },
    "Add the first task, then connect dependencies and scopes.",
  );
}

function plannerEditor(planner) {
  const items = planner.tasks || [];
  const isNew = state.plannerSelection === "__new__";
  const item = items.find((entry) => entry.task.id === state.plannerSelection);
  if (!isNew && !item) {
    return h("aside", { class: "planner-editor" },
      h("h3", { text: "Task editor" }),
      h("div", { class: "empty" },
        h("p", { text: "Select a task in the graph." }),
        button("Add task", () => { state.plannerSelection = "__new__"; renderPlannerView(); }, "btn orange"),
      ),
    );
  }
  const task = isNew ? {} : item.task;
  const files = isNew ? [] : item.files || [];
  const dependsOn = isNew ? [] : item.depends_on || [];
  const roleOptions = ["implementer", "architect", "reviewer", "redteam", "integrator"]
    .map((role) => [role, role]);
  if (task.role && !roleOptions.some(([role]) => role === task.role)) roleOptions.unshift([task.role, task.role]);
  const dependencyFields = items
    .filter((entry) => entry.task.id !== task.id)
    .map((entry) => h("label", { class: "check" },
      h("input", {
        type: "checkbox",
        id: `planner-dep-${entry.task.id}`,
        checked: dependsOn.includes(entry.task.id),
      }),
      h("span", { text: short(entry.task.title, 58) }),
    ));
  const save = async () => {
    if (state.plannerBusy) return;
    const dependencyIds = items
      .filter((entry) => $(`planner-dep-${entry.task.id}`)?.checked)
      .map((entry) => entry.task.id);
    const priorityText = val("planner-priority").trim();
    const budgetText = val("planner-budget").trim();
    const priority = priorityText === "" ? 50 : Number(priorityText);
    const budget = budgetText === "" ? 0 : Number(budgetText);
    const payload = {
      title: val("planner-title").trim(),
      priority: Number.isFinite(priority) ? priority : 50,
      budget_usd: Number.isFinite(budget) ? budget : 0,
      files: lines("planner-files"),
      depends_on: dependencyIds,
    };
    if (isNew) {
      payload.role = val("planner-role");
      payload.name = val("planner-name").trim();
    }
    state.plannerBusy = true;
    renderPlannerView();
    try {
      const saved = isNew
        ? await api(`/api/v1/runs/${encodeURIComponent(planner.run.id)}/tasks`, {
          method: "POST",
          body: JSON.stringify(payload),
        })
        : await api(`/api/v1/tasks/${encodeURIComponent(task.id)}`, {
          method: "PATCH",
          body: JSON.stringify(payload),
        });
      state.plannerSelection = saved.id;
      state.plannerData = null;
      await loadPlanner();
      toast(isNew ? "Task added to plan" : "Task saved");
    } catch (error) {
      toast(error.message, true);
    } finally {
      state.plannerBusy = false;
      renderPlannerView();
    }
  };
  const cancelTask = async () => {
    if (!task.id || state.plannerBusy) return;
    if (!confirm(`Cancel ${task.title}?`)) return;
    state.plannerBusy = true;
    try {
      await api(`/api/v1/tasks/${encodeURIComponent(task.id)}`, {
        method: "PATCH",
        body: JSON.stringify({ state: "cancelled" }),
      });
      state.plannerSelection = null;
      state.plannerData = null;
      await loadPlanner();
      toast("Task cancelled");
    } catch (error) {
      toast(error.message, true);
    } finally {
      state.plannerBusy = false;
      renderPlannerView();
    }
  };
  return h("aside", { class: "planner-editor" },
    h("div", { class: "planner-editor-head" },
      h("h3", { text: isNew ? "New task" : short(task.title, 42) }),
      button(isNew ? "Cancel new" : "Add task", () => {
        state.plannerSelection = isNew ? null : "__new__";
        renderPlannerView();
      }, "btn small ghost", state.plannerBusy),
    ),
    h("div", { class: "form-grid one" },
      fieldText("planner-title", "Title", task.title || "", "text", undefined, 200),
      isNew
        ? fieldText("planner-name", "Name (short git-style identifier, any style)", "", "text", undefined, 40, "e.g. library-models")
        : h("div", { class: "planner-readonly" },
          h("span", { class: "label", text: "Name" }),
          h("span", { text: task.name || "(derived from title)" }),
          h("span", { class: "dim", text: "Name is fixed after creation." }),
        ),
      isNew
        ? fieldSelect("planner-role", "Role", task.role || "implementer", roleOptions)
        : h("div", { class: "planner-readonly" },
          h("span", { class: "label", text: "Role" }),
          h("span", { text: task.role }),
          h("span", { class: "dim", text: "Role is fixed after creation." }),
        ),
      fieldText("planner-priority", "Priority (higher first)", task.priority ?? 50, "number"),
      fieldText("planner-budget", "Budget (USD)", task.budget_usd ?? 0.25, "number", "any"),
      fieldText("planner-files", "Owned files / scope (one per line)", toLines(files), "textarea"),
      h("div", { class: "field" },
        h("label", { text: "Depends on" }),
        h("div", { class: "planner-deps" },
          dependencyFields.length ? dependencyFields : h("span", { class: "dim", text: "No other tasks." }),
        ),
      ),
    ),
    h("div", { class: "planner-editor-actions" },
      button(isNew ? "Add task" : "Save task", save, "btn orange",
        state.plannerBusy || (!isNew && ["merged", "cancelled"].includes(task.state))),
      task.id && !["merged", "cancelled"].includes(task.state)
        ? button("Cancel task", cancelTask, "btn small danger", state.plannerBusy)
        : null,
    ),
  );
}

function parallelismSummary(parallelism) {
  if (!parallelism) return null;
  const ratio = Math.round((parallelism.serial_ratio || 0) * 100);
  const implicit = (parallelism.implicit_serial_pairs || []).length;
  return h("div", {
    class: "dim",
    text: `Parallelism: width ${parallelism.max_width ?? 0} · ${ratio}% serial pairs` +
      (implicit ? ` · ${implicit} scope pair(s) lack a dependency` : ""),
  });
}

function plannerValidation(planner) {
  const validation = planner.validation || {};
  const errors = Array.isArray(validation.errors) ? validation.errors : [];
  const warnings = Array.isArray(validation.warnings) ? validation.warnings : [];
  return h("div", { class: "planner-validation" },
    errors.length
      ? h("div", { class: "task-status bad" },
        h("strong", { text: "Plan has blocking issues" }),
        ...errors.map((error) => h("span", { text: error })),
      )
      : null,
    warnings.length
      ? h("div", { class: "task-status warn" },
        h("strong", { text: "Plan warnings" }),
        ...warnings.map((warning) => h("span", { text: warning })),
      )
      : null,
    !errors.length && !warnings.length
      ? h("div", { class: "task-status good" }, h("strong", { text: "Plan is ready" }))
      : null,
    (planner.checks || []).length
      ? h("div", { class: "planner-checks" },
        h("span", { class: "label", text: "Repository checks" }),
        ...(planner.checks || []).map((check) => h("code", { text: check })),
      )
      : h("div", { class: "dim", text: "No repository checks configured." }),
  );
}

function plannerPlanNote(planner) {
  if (!planner.plan_note?.body) {
    return h("div", { class: "dim", text: "No architect plan note is present for this run." });
  }
  return h("details", { class: "planner-note" },
    h("summary", { text: `Architect plan · revision ${planner.plan_note.revision}` }),
    h("pre", { class: "context-pre", text: planner.plan_note.body }),
  );
}

function renderPlannerView() {
  if (state.tab !== "runs" || !state.plannerRunId) return;
  if (state.plannerError) {
    view.replaceChildren(
      h("div", { class: "view-toolbar" },
        button("← Runs", closePlanner, "btn small ghost"),
      ),
      errorView("Planner", state.plannerError, () => {
        state.plannerData = null;
        refresh();
      }),
    );
    return;
  }
  if (!state.plannerData) {
    view.replaceChildren(loadingView("Planner"));
    return;
  }
  const planner = state.plannerData;
  const validation = planner.validation || {};
  const run = planner.run || {};
  // Keep the dependency graph's scroll position across re-renders (e.g. when
  // selecting a node) so it does not teleport back to the top-left.
  const prevGraph = view.querySelector(".planner-graph-scroll");
  const graphScroll = prevGraph
    ? { left: prevGraph.scrollLeft, top: prevGraph.scrollTop }
    : null;
  view.replaceChildren(
    h("div", { class: "view-toolbar" },
      button("← Runs", closePlanner, "btn small ghost"),
      h("span", { class: "dim", text: run.goal || "Plan" }),
      button("Refresh", () => {
        state.plannerData = null;
        refresh();
      }, "btn small ghost", state.plannerBusy),
      button("Approve plan", async () => {
        if (!validation.can_approve || state.plannerBusy) {
          toast(validation.errors?.[0] || "Plan is not ready", true);
          return;
        }
        if (!confirm("Approve this plan and release its draft tasks?")) return;
        state.plannerBusy = true;
        try {
          await api(`/api/v1/runs/${encodeURIComponent(run.id)}/plan/approve`, { method: "POST" });
          toast("Plan approved");
          state.plannerRunId = "";
          state.plannerData = null;
          state.plannerSelection = null;
          await refresh();
        } catch (error) {
          toast(error.message, true);
        } finally {
          state.plannerBusy = false;
        }
      }, "btn orange", !validation.can_approve || state.plannerBusy),
    ),
    h("div", { class: "planner-layout" },
      h("div", { class: "planner-board" },
        h("div", { class: "planner-board-head" },
          h("div", {},
            h("strong", { text: run.goal || "Task graph" }),
            h("div", { class: "dim", text: `${run.id} · ${run.state} · ${(planner.tasks || []).length} task(s)` }),
            parallelismSummary(planner.parallelism),
          ),
          button("Add task", () => {
            state.plannerSelection = "__new__";
            renderPlannerView();
          }, "btn small", state.plannerBusy),
        ),
        plannerGraph(planner),
        plannerValidation(planner),
        plannerPlanNote(planner),
      ),
      plannerEditor(planner),
    ),
  );
  if (graphScroll) {
    const nextGraph = view.querySelector(".planner-graph-scroll");
    if (nextGraph) {
      nextGraph.scrollLeft = graphScroll.left;
      nextGraph.scrollTop = graphScroll.top;
    }
  }
}

async function loadPlanner(seq) {
  if (!state.plannerRunId) return;
  try {
    const data = await api(`/api/v1/runs/${encodeURIComponent(state.plannerRunId)}/plan${repoQuery()}`);
    if (seq !== undefined && (seq !== state.refreshSeq || state.tab !== "runs")) return;
    state.plannerData = data;
    const ids = (data.tasks || []).map((item) => item.task.id);
    if (state.plannerSelection !== "__new__" && !ids.includes(state.plannerSelection)) {
      state.plannerSelection = ids[0] || null;
    }
    state.plannerError = "";
    renderPlannerView();
  } catch (error) {
    if (seq !== undefined && (seq !== state.refreshSeq || state.tab !== "runs")) return;
    state.plannerError = error.message;
    renderPlannerView();
  }
}

async function renderPlanner(seq) {
  if (state.plannerData && document.querySelector(".planner-layout")) return;
  await loadPlanner(seq);
}

/* ------------------------------------------------------------ run workspace */

function resetRunWorkspace() {
  state.runWorkspaceId = "";
  state.runWorkspaceData = null;
  state.runWorkspaceError = "";
  state.runWorkspaceLoading = false;
  state.runWorkspaceSeq += 1;
  state.runBulkSelection = new Set();
  state.runBulkBusy = false;
  state.nixBusy = false;
}

function openRunWorkspace(runId) {
  if (state.runWorkspaceId !== runId) {
    state.runWorkspaceData = null;
    state.runWorkspaceError = "";
    state.runBulkSelection = new Set();
    state.runWorkspaceSeq += 1;
  }
  state.runWorkspaceId = runId;
  state.plannerRunId = "";
  state.plannerData = null;
  state.renderedTab = "";
  if (state.tab !== "runs") {
    location.hash = `runs/${runId}`;
    return;
  }
  if (location.hash !== `#runs/${runId}`) {
    location.hash = `runs/${runId}`;
    return;
  }
  refresh();
}

function closeRunWorkspace() {
  resetRunWorkspace();
  state.renderedTab = "";
  location.hash = "runs";
}

async function openTaskLink(taskId) {
  try {
    const task = await api(`/api/v1/tasks/${encodeURIComponent(taskId)}`);
    const run = await api(`/api/v1/runs/${encodeURIComponent(task.run_id)}`);
    if (!state.repos.some((repo) => repo.path === run.repo)) {
      toast("That repository is not registered yet", true);
      location.hash = "runs";
      return;
    }
    if (run.repo !== state.repo) {
      state.repo = run.repo;
      setRepoInUrl(run.repo);
    }
    state.tab = "runs";
    state.runWorkspaceId = task.run_id;
    state.runWorkspaceData = null;
    state.runWorkspaceError = "";
    state.plannerRunId = "";
    history.replaceState(null, "", `#runs/${task.run_id}`);
    document.querySelectorAll("#main-tabs .tab").forEach((item) => {
      const active = item.dataset.tab === "runs";
      item.classList.toggle("active", active);
      item.setAttribute("aria-selected", String(active));
    });
    await refresh();
    openTaskDetails(taskId);
  } catch (error) {
    toast(error.message, true);
    location.hash = "runs";
  }
}

function runTaskAttention(task) {
  const reason = String(task.reason || "");
  return Boolean(reason)
    && !/^(an agent is running|assigned;|submitted;|a reviewer is running|ready; the scheduler will dispatch)/.test(reason);
}

function runHealthView(health) {
  const reasons = Array.isArray(health?.reasons) ? health.reasons : [];
  const tasks = (health?.tasks || []).filter((entry) => runTaskAttention(entry));
  const nodes = [];
  if (reasons.length) {
    nodes.push(h("div", { class: "task-status bad" },
      h("strong", { text: "Automation blockers" }),
      ...reasons.map((reason) => h("span", { text: reason })),
    ));
  } else {
    nodes.push(h("div", { class: "task-status good" },
      h("strong", { text: "Automatic dispatch is available" }),
      h("span", { text: `${health?.scheduler?.active_agents ?? 0} / ${health?.scheduler?.max_concurrent ?? "—"} agent slots in use` }),
    ));
  }
  if (health?.nix) {
    nodes.push(h("div", { class: "task-status info" },
      h("strong", { text: `Environment: ${health.nix.source || "baseline"}` }),
      ...(health.nix.warnings || []).map((warning) => h("span", { text: warning })),
    ));
  }
  if (tasks.length) {
    nodes.push(table(
      ["Task", "State", "Why it is waiting"],
      tasks.slice(0, 80).map((entry) => [
        h("button", { class: "link-button", type: "button", title: entry.task.title, onclick: () => openTaskDetails(entry.task.id) },
          short(entry.task.title, 70)),
        chip(entry.task.state),
        h("span", { class: "dim", text: entry.reason }),
      ]),
      "No task-level blockers.",
    ));
  }
  return h("div", { class: "run-health" }, ...nodes);
}

async function openRunHealth(run) {
  const generation = openLoadingModal(`Health ${short(run.id, 18)}`);
  try {
    const data = await api(`/api/v1/runs/${encodeURIComponent(run.id)}/health${repoQuery()}`);
    if (generation !== modalGeneration || !$("modal").open) return;
    $("modal").close();
    openInfoModal(`Health ${short(run.id, 18)}`, [
      diagRows([
        ["Run", data.run?.id || run.id],
        ["State", data.run?.state || run.state],
        ["Scheduler", data.scheduler?.enabled ? (data.scheduler?.paused ? "paused" : "enabled") : "disabled"],
        ["Agent slots", `${data.scheduler?.active_agents ?? 0} / ${data.scheduler?.max_concurrent ?? "—"}`],
        ["Run budget", `${fmtUSD(data.budget?.run_spent_usd)} / ${fmtUSD(data.budget?.run_budget_usd)}`],
        ["Reviewer budget", `${fmtUSD(data.budget?.reviewer_spent_usd)} / ${fmtUSD(data.budget?.reviewer_budget_usd)}`],
      ]),
      runHealthView(data),
    ]);
  } catch (error) {
    if (generation === modalGeneration) {
      $("modal").close();
      toast(error.message, true);
    }
  }
}

async function saveNixPackages(run) {
  if (state.nixBusy) return;
  const packages = lines("nix-packages");
  state.nixBusy = true;
  renderRunWorkspaceView();
  try {
    await api(`/api/v1/runs/${encodeURIComponent(run.id)}/nix${repoQuery()}`, {
      method: "PUT",
      body: JSON.stringify({ packages }),
    });
    toast(packages.length ? "Nix environment built" : "Nix packages cleared");
    state.runWorkspaceData = null;
    await loadRunWorkspace();
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.nixBusy = false;
    renderRunWorkspaceView();
  }
}

async function decideDevshell(run, devshell, approve) {
  if (state.nixBusy) return;
  if (approve && !confirm(
    `Approve repository devshell revision ${short(devshell.source_hash, 16)}?\n\n`
    + `Kongchi will evaluate the repository flake from base commit ${short(devshell.source_sha, 16)} on the host and capture its environment. This can run repository-provided shell hooks.`,
  )) return;
  state.nixBusy = true;
  renderRunWorkspaceView();
  try {
    await api("/api/v1/devshells", {
      method: "POST",
      body: JSON.stringify({
        repo: run.repo,
        source_hash: devshell.source_hash,
        approve,
      }),
    });
    toast(approve ? "Devshell approved and captured" : "Devshell revision rejected");
    state.runWorkspaceData = null;
    await loadRunWorkspace();
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.nixBusy = false;
    renderRunWorkspaceView();
  }
}

/* Format a Date as the local "YYYY-MM-DDTHH:MM" string a datetime-local input
 * expects (no timezone suffix, no seconds). */
function toLocalDatetimeValue(date) {
  const pad = (n) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`
    + `T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

/* Editable deadline for a run: shows the current deadline and a native
 * datetime-local picker whose calendar blocks times before its `min`. The
 * polling re-render keeps the user's in-progress pick (see
 * renderRunWorkspaceView), so it is not clobbered while they choose. */
function runDeadlineView(run) {
  const nowMin = toLocalDatetimeValue(new Date());
  const existing = run.ends_at ? toLocalDatetimeValue(new Date(run.ends_at)) : "";
  const prefill = existing && existing >= nowMin ? existing : "";
  return h("div", { class: "deadline-editor" },
    run.ends_at
      ? h("div", { class: "dim", text: `Current deadline: ${fmtTime(run.ends_at)}` })
      : h("div", { class: "dim", text: "No deadline set — the run will not wrap up on its own." }),
    h("div", { class: "field" },
      h("label", { for: "run-deadline", text: "New deadline" }),
      h("input", {
        id: "run-deadline",
        type: "datetime-local",
        min: nowMin,
        value: state.deadlineDraft && state.deadlineDraft.runId === run.id
          ? state.deadlineDraft.value
          : prefill,
        oninput: (event) => {
          state.deadlineDraft = { runId: run.id, value: event.target.value };
        },
      }),
      h("div", { class: "hint", text: "The picker blocks times before now. Saving changes when the run wraps up; work already in flight is not cancelled." }),
    ),
    h("div", { class: "actions" },
      button(state.deadlineBusy ? "Saving…" : "Save deadline",
        () => saveRunDeadline(run), "btn orange", state.deadlineBusy),
    ),
  );
}

async function saveRunDeadline(run) {
  if (state.deadlineBusy) return;
  const value = val("run-deadline").trim();
  if (!value) {
    toast("Pick a deadline first", true);
    return;
  }
  const when = new Date(value);
  if (Number.isNaN(when.getTime())) {
    toast("That is not a valid date and time", true);
    return;
  }
  if (when.getTime() <= Date.now()) {
    toast("Deadline must be in the future", true);
    return;
  }
  state.deadlineBusy = true;
  renderRunWorkspaceView();
  try {
    await api(`/api/v1/runs/${encodeURIComponent(run.id)}/deadline${repoQuery()}`, {
      method: "PUT",
      body: JSON.stringify({ ends_at: when.toISOString() }),
    });
    toast("Deadline updated");
    state.deadlineDraft = null;
    state.runWorkspaceData = null;
    await loadRunWorkspace();
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.deadlineBusy = false;
    renderRunWorkspaceView();
  }
}

function runNixView(nix, run) {
  if (!nix) {
    return h("div", { class: "dim", text: "No Nix environment information is available." });
  }
  const source = {
    devshell: "approved repository devshell",
    packages: "operator-selected Nix packages",
    baseline: "baseline sandbox environment",
  }[nix.source] || nix.source || "baseline";
  const packageEnv = nix.package_env;
  const devshell = nix.devshell;
  const nodes = [
    h("div", { class: "nix-source" },
      h("span", { class: "label", text: "Active source" }),
      h("strong", { text: source }),
      nix.runtime_error ? h("span", { class: "task-status bad", text: nix.runtime_error }) : null,
    ),
    h("div", { class: "field" },
      h("label", { for: "nix-packages", text: "Run Nix packages (one attribute per line)" }),
      h("textarea", {
        id: "nix-packages",
        rows: "4",
        text: (nix.run_packages || []).join("\n"),
        placeholder: "Optional: one nixpkgs attribute per line",
      }),
      h("div", { class: "hint", text: (nix.effective_packages || []).length
        ? `Effective packages: ${(nix.effective_packages || []).join(", ")}`
        : "No package overrides; global defaults may still apply." }),
    ),
    h("div", { class: "actions" },
      button("Save and build environment", () => saveNixPackages(run), "btn orange", state.nixBusy),
    ),
    packageEnv
      ? h("div", { class: `task-status ${packageEnv.state === "failed" ? "bad" : packageEnv.state === "ready" ? "good" : "warn"}` },
        h("strong", { text: `Package environment: ${packageEnv.state}` }),
        packageEnv.store_path ? h("span", { class: "mono", text: packageEnv.store_path }) : null,
        packageEnv.error ? h("span", { text: packageEnv.error }) : null,
      )
      : null,
    devshell
      ? h("div", { class: "devshell-card" },
        h("div", { class: "devshell-head" },
          h("strong", { text: `Repository devshell: ${devshell.status}` }),
          h("span", { class: "mono dim", title: devshell.source_hash, text: short(devshell.source_hash, 16) }),
        ),
        h("div", { class: "dim", text: `Base commit ${short(devshell.source_sha, 20)}` }),
        devshell.error ? h("div", { class: "task-status bad", text: devshell.error }) : null,
        devshell.approved_by
          ? h("div", { class: "dim", text: `Approved by ${devshell.approved_by} · ${fmtTime(devshell.approved_at)}` })
          : null,
        devshell.rejected_by
          ? h("div", { class: "dim", text: `Rejected by ${devshell.rejected_by} · ${fmtTime(devshell.rejected_at)}` })
          : null,
        isAdmin()
          ? (["pending", "building", "failed", "rejected"].includes(devshell.status)
            || (devshell.status === "approved" && !devshell.env_hash))
            ? h("div", { class: "actions" },
              button(devshell.status === "failed" || devshell.status === "building" ? "Retry approval" : "Approve revision",
                () => decideDevshell(run, devshell, true), "btn small orange", state.nixBusy),
              devshell.status !== "rejected"
                ? button("Reject", () => decideDevshell(run, devshell, false), "btn small danger", state.nixBusy)
                : null,
            )
            : h("div", { class: "dim", text: "This approved revision is used automatically for new tasks. Any change to the repository Nix files creates a new pending revision." })
          : h("div", { class: "dim", text: "Repository devshell approval requires an administrator." }),
      )
      : h("div", { class: "dim", text: "No repository devshell was detected at the run's base commit." }),
    (nix.warnings || []).length
      ? h("div", { class: "task-status warn" },
        h("strong", { text: "Environment warnings" }),
        ...(nix.warnings || []).map((warning) => h("span", { text: warning })),
      )
      : null,
  ];
  return h("div", { class: "nix-environment" }, ...nodes);
}

function bulkEligible(tasks, action) {
  if (action === "queue") return tasks.filter((entry) => entry.task.state === "draft");
  if (action === "retry") {
    return tasks.filter((entry) =>
      ["changes_requested", "blocked", "needs_rework"].includes(entry.task.state)
    );
  }
  if (action === "retry_review") {
    return tasks.filter((entry) => ["changes_requested", "blocked", "review_error"].includes(entry.task.state));
  }
  if (action === "cancel") {
    return tasks.filter((entry) => !["merged", "cancelled"].includes(entry.task.state));
  }
  if (action === "merge") {
    return tasks.filter((entry) => ["approved", "awaiting_human_merge"].includes(entry.task.state));
  }
  return [];
}

async function bulkTaskAction(action) {
  if (state.runBulkBusy) return;
  const data = state.runWorkspaceData;
  if (!data) return;
  const eligible = bulkEligible(data.tasks || [], action);
  const selected = state.runBulkSelection.size
    ? (data.tasks || []).filter((entry) => state.runBulkSelection.has(entry.task.id))
    : eligible;
  const ids = selected
    .filter((entry) => eligible.some((candidate) => candidate.task.id === entry.task.id))
    .map((entry) => entry.task.id);
  if (!ids.length) {
    toast(`No eligible tasks for ${action.replace("_", " ")}`, true);
    return;
  }
  const label = {
    queue: "Queue drafts",
    retry: "Retry failed tasks",
    retry_review: "Retry reviews",
    cancel: "Cancel tasks",
    merge: "Merge tasks",
  }[action] || action;
  if (!confirm(`${label}: ${ids.length} task${ids.length === 1 ? "" : "s"}?`)) return;
  state.runBulkBusy = true;
  try {
    const result = await api(`/api/v1/runs/${encodeURIComponent(data.run.id)}/tasks/bulk`, {
      method: "POST",
      body: JSON.stringify({ action, task_ids: ids }),
    });
    toast(`${label}: ${result.applied} applied, ${result.skipped} skipped`);
    state.runBulkSelection = new Set();
    state.runWorkspaceData = null;
    await loadRunWorkspace();
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.runBulkBusy = false;
    renderRunWorkspaceView();
  }
}

function runTaskTable(data) {
  const tasks = data.tasks || [];
  const selection = state.runBulkSelection;
  const rows = tasks.map((entry) => {
    const task = entry.task;
    const terminal = ["merged", "cancelled"].includes(task.state);
    return [
      terminal
        ? h("span", { class: "dim", text: "—" })
        : h("input", {
          type: "checkbox",
          class: "run-task-select",
          checked: selection.has(task.id),
          onchange: (event) => {
            if (event.target.checked) selection.add(task.id);
            else selection.delete(task.id);
            const count = $("run-bulk-count");
            if (count) count.textContent = String(selection.size);
          },
        }),
      h("button", { class: "link-button", type: "button", title: task.title, onclick: () => openTaskDetails(task.id) },
        short(task.title, 76)),
      chip(task.state),
      h("span", { class: "dim", text: task.role }),
      h("span", { class: "num", text: fmtUSD(task.spent_usd) }),
      h("span", { class: "dim", text: (entry.depends_on || []).length ? `${entry.depends_on.length} dep` : "—" }),
      h("div", { class: "actions" },
        button("Details", () => openTaskDetails(task.id), "btn small ghost"),
        terminal ? null : button("Nudge", () => openNudge(task), "btn small ghost"),
        terminal ? null : button("Edit", () => openTaskEditor(task.id), "btn small ghost"),
      ),
    ];
  });
  return h("div", {},
    h("div", { class: "bulk-bar" },
      h("span", { class: "dim", text: "Selected " }, h("strong", { id: "run-bulk-count", text: String(selection.size) })),
      button("Queue drafts", () => bulkTaskAction("queue"), "btn small", state.runBulkBusy),
      button("Retry failed", () => bulkTaskAction("retry"), "btn small", state.runBulkBusy),
      button("Retry reviews", () => bulkTaskAction("retry_review"), "btn small", state.runBulkBusy),
      button("Merge selected", () => bulkTaskAction("merge"), "btn small", state.runBulkBusy),
      button("Cancel selected", () => bulkTaskAction("cancel"), "btn small danger", state.runBulkBusy),
      button("Clear", () => {
        state.runBulkSelection = new Set();
        document.querySelectorAll(".run-task-select").forEach((node) => { node.checked = false; });
        const count = $("run-bulk-count");
        if (count) count.textContent = "0";
      }, "btn small ghost"),
    ),
    table(
      ["", "Task", "State", "Role", "Spend", "Deps", ""],
      rows,
      "No tasks yet.",
    ),
  );
}

function runActivityView(activity) {
  const items = activity || [];
  if (!items.length) return h("div", { class: "empty", text: "No activity recorded yet." });
  return h("div", { class: "activity-list" },
    ...items.slice(0, 80).map((entry) => h("div", { class: "activity-row" },
      h("span", { class: "activity-time dim", text: fmtTime(entry.at) }),
      chip(entry.kind),
      entry.task_id
        ? h("button", { class: "link-button activity-task", type: "button", title: entry.task_title || entry.task_id, onclick: () => openTaskDetails(entry.task_id) },
          short(entry.task_title || entry.task_id, 44))
        : h("span", { class: "dim", text: "—" }),
      h("div", { class: "activity-event" },
        h("span", { text: entry.summary }),
        entry.detail ? h("span", { class: "activity-detail", title: entry.detail, text: entry.detail }) : null,
      ),
    )),
  );
}

function renderRunWorkspaceView() {
  if (state.tab !== "runs" || !state.runWorkspaceId) return;
  if (state.runWorkspaceError) {
    view.replaceChildren(
      h("div", { class: "view-toolbar" },
        button("← Runs", closeRunWorkspace, "btn small ghost"),
      ),
      errorView("Run", state.runWorkspaceError, () => {
        state.runWorkspaceData = null;
        refresh();
      }),
    );
    return;
  }
  if (!state.runWorkspaceData) {
    view.replaceChildren(loadingView("Run"));
    return;
  }
  const data = state.runWorkspaceData;
  const run = data.run || {};
  const health = data.health || {};
  const landing = data.landing || {};
  const isPr = landing.landing_mode === "pr";
  const counts = health.counts || {};
  const open = (data.tasks || []).filter((entry) => !["merged", "cancelled"].includes(entry.task.state)).length;
  const toolbar = h("div", { class: "view-toolbar" },
    button("← Runs", closeRunWorkspace, "btn small ghost"),
    h("span", {
      class: "dim run-workspace-goal",
      title: run.name ? `${run.name} · ${run.goal || "Run"}` : run.goal || "Run",
      text: run.name ? `${run.goal || "Run"} · ${run.name}` : run.goal || "Run",
    }),
    button("Refresh", () => {
      state.runWorkspaceData = null;
      loadRunWorkspace();
    }, "btn small ghost"),
    button("Health", () => openRunHealth(run), "btn small ghost"),
    button("Report", () => openRunReport(run.id), "btn small ghost"),
    button("Duplicate", () => duplicateRun(run), "btn small ghost"),
    run.state === "plan_review" ? button("Open planner", () => openPlanner(run.id), "btn small") : null,
    run.state === "plan_review" ? button("Approve plan", () => runAction(run.id, "approve-plan"), "btn small") : null,
    landing.ready ? button(isPr ? "Open PR" : "Land", () => runAction(run.id, "land"), "btn orange") : null,
    !["done", "cancelled", "deleting"].includes(run.state)
      ? button("Check landing", () => checkLanding(run), "btn small ghost")
      : null,
    !["done", "cancelled", "deleting"].includes(run.state)
      ? button("Rebase & re-verify", () => rebaseReverify(run), "btn small ghost")
      : null,
    isAdmin()
      ? button(state.schedulerPaused ? "Resume automation" : "Pause automation", toggleSchedulerPause, "btn small ghost")
      : null,
    !["done", "cancelled", "deleting"].includes(run.state)
      ? button("Cancel run", () => runAction(run.id, "cancel"), "btn small danger")
      : null,
  );
  // Keep the dependency graph's scroll position across the polling re-render
  // so it does not teleport back to the top-left on every update.
  const prevGraph = view.querySelector(".planner-graph-scroll");
  const graphScroll = prevGraph
    ? { left: prevGraph.scrollLeft, top: prevGraph.scrollTop }
    : null;
  view.replaceChildren(
    toolbar,
    h("div", { class: "grid cols-4" },
      card("Tasks", String((data.tasks || []).length), `${open} open · ${counts.merged ?? 0} merged`, true),
      card("Spend", fmtUSD(run.spent_usd), `of ${fmtUSD(run.budget_usd)}`),
      card("Agents", String(health.scheduler?.active_agents ?? 0), `limit ${health.scheduler?.max_concurrent ?? "—"}`),
      card("Checks", (data.checks || []).length ? String((data.checks || []).length) : "none",
        (data.checks || []).length ? "configured" : "changes stay unverified", (data.checks || []).length === 0),
    ),
    // Deadline is a persistent-run concept (the creation form only offers it
    // there); auto/plan_approval runs only surface it once a deadline exists.
    ...(run.mode === "persistent" || run.ends_at
      ? [section("Deadline", runDeadlineView(run))]
      : []),
    section("Run health", runHealthView(health)),
    section("Environment", runNixView(data.nix, run)),
    section("Dependency graph", taskGraph(
      data.tasks || [],
      data.conflicts || [],
      null,
      (id) => openTaskDetails(id),
      "Plan tasks to see the dependency graph.",
    )),
    section("Tasks", runTaskTable(data)),
    section("Activity", runActivityView(data.activity)),
    data.plan_note?.body
      ? section("Plan note", h("details", { class: "planner-note", open: true },
        h("summary", { text: `Architect plan · revision ${data.plan_note.revision}` }),
        h("pre", { class: "context-pre", text: data.plan_note.body }),
      ))
      : section("Plan note", h("div", { class: "dim", text: "No architect plan note is present for this run." })),
  );
  if (graphScroll) {
    const nextGraph = view.querySelector(".planner-graph-scroll");
    if (nextGraph) {
      nextGraph.scrollLeft = graphScroll.left;
      nextGraph.scrollTop = graphScroll.top;
    }
  }
}

async function loadRunWorkspace(seq) {
  if (!state.runWorkspaceId) return;
  const requested = state.runWorkspaceId;
  const generation = ++state.runWorkspaceSeq;
  try {
    const data = await api(`/api/v1/runs/${encodeURIComponent(requested)}/workspace${repoQuery()}`);
    if (generation !== state.runWorkspaceSeq || state.runWorkspaceId !== requested) return;
    if (seq !== undefined && (seq !== state.refreshSeq || state.tab !== "runs")) return;
    state.runWorkspaceData = data;
    state.runWorkspaceError = "";
    renderRunWorkspaceView();
  } catch (error) {
    if (generation !== state.runWorkspaceSeq || state.runWorkspaceId !== requested) return;
    if (seq !== undefined && (seq !== state.refreshSeq || state.tab !== "runs")) return;
    state.runWorkspaceError = error.message;
    state.runWorkspaceData = null;
    renderRunWorkspaceView();
  }
}

async function renderRunWorkspace(seq) {
  await loadRunWorkspace(seq);
}

async function openRunReport(runId) {
  const generation = openLoadingModal(`Report ${short(runId, 18)}`);
  try {
    const data = await api(`/api/v1/runs/${encodeURIComponent(runId)}/report${repoQuery()}`);
    if (generation !== modalGeneration || !$("modal").open) return;
    $("modal").close();
    const landing = data.landing || {};
    const tasks = data.tasks || [];
    const nodes = [
      diagRows([
        ["Run", data.run?.name || data.run?.id || runId],
        ["Goal", data.run?.goal],
        ["State", data.run?.state],
        ["Target", landing.target_branch],
        ["Run branch", landing.run_branch],
        ["Task counts", Object.entries(landing.counts || {}).map(([key, value]) => `${key} ${value}`).join(" · ")],
        ["Spend", `${fmtUSD(data.run?.spent_usd)} / ${fmtUSD(data.run?.budget_usd)}`],
      ]),
      h("div", { class: "actions" },
        button("Copy Markdown", () => copyText(data.markdown || ""), "btn small"),
        button("Download .md", () => downloadText(`kongchi-${data.run?.id || runId}.md`, data.markdown || ""), "btn small ghost"),
        landing.ready ? button(landing.landing_mode === "pr" ? "Open PR" : "Land", () => {
          $("modal").close();
          runAction(data.run.id, "land");
        }, "btn orange") : null,
      ),
      table(
        ["Task", "State", "Review", "Checks"],
        tasks.map((entry) => [
          short(entry.task?.title || entry.task?.id, 64),
          chip(entry.task?.state || "unknown"),
          entry.latest_review?.verdict || "—",
          `${entry.verification?.passed ?? 0}P / ${entry.verification?.failed ?? 0}F / ${entry.verification?.unverified ?? 0}U`,
        ]),
        "No tasks.",
      ),
      h("details", { class: "planner-note", open: true },
        h("summary", { text: "Markdown report" }),
        h("pre", { class: "context-pre", text: data.markdown || "" }),
      ),
    ];
    openInfoModal(`Report ${short(runId, 18)}`, nodes);
  } catch (error) {
    if (generation === modalGeneration) {
      $("modal").close();
      toast(error.message, true);
    }
  }
}

function downloadText(filename, text) {
  const blob = new Blob([text], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = h("a", { href: url, download: filename });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function duplicateRun(run) {
  if (state.actionBusy) return;
  if (!confirm(`Duplicate ${run.goal} into a new plan-approval run?`)) return;
  state.actionBusy = true;
  let createdId = "";
  try {
    const data = await api(`/api/v1/runs/${encodeURIComponent(run.id)}/duplicate`, {
      method: "POST",
      body: JSON.stringify({}),
    });
    toast(`Created ${short(data.run.id, 18)} with ${data.copied_tasks} task${data.copied_tasks === 1 ? "" : "s"}`);
    createdId = data.run.id;
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.actionBusy = false;
  }
  if (createdId) openPlanner(createdId);
}

async function toggleSchedulerPause() {
  if (state.actionBusy) return;
  const paused = !state.schedulerPaused;
  state.actionBusy = true;
  let changed = false;
  try {
    const data = await api("/api/v1/scheduler", {
      method: "POST",
      body: JSON.stringify({ paused }),
    });
    state.schedulerPaused = Boolean(data.paused);
    toast(state.schedulerPaused ? "Automation paused" : "Automation resumed");
    changed = true;
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.actionBusy = false;
  }
  if (changed) {
    state.runWorkspaceData = null;
    state.renderedTab = "";
    await refresh({ silent: true });
  }
}

async function toggleNotifications() {
  if (state.notificationsEnabled) {
    state.notificationsEnabled = false;
    localStorage.setItem("kongchi.notifications", "0");
    toast("Desktop notifications disabled");
    state.renderedTab = "";
    await refresh({ silent: true });
    return;
  }
  if (!("Notification" in window)) {
    toast("This browser does not support desktop notifications", true);
    return;
  }
  const permission = await Notification.requestPermission();
  if (permission !== "granted") {
    toast("Notification permission was not granted", true);
    return;
  }
  state.notificationsEnabled = true;
  localStorage.setItem("kongchi.notifications", "1");
  toast("Desktop notifications enabled");
  state.renderedTab = "";
  await refresh({ silent: true });
}

/* ------------------------------------------------- web push (PWA) support */

/* Web push API contract, fixed in the run plan so lanes run in parallel. */
const PUSH_API = {
  status: "/api/push/status",
  subscribe: "/api/push/subscribe",
  test: "/api/push/test",
};

function pushSupported() {
  return "serviceWorker" in navigator
    && "PushManager" in window
    && "Notification" in window;
}

/* Convert a base64url VAPID public key into the Uint8Array that
   PushManager.subscribe expects for applicationServerKey. */
function vapidKeyToUint8Array(base64Url) {
  const padding = "=".repeat((4 - (base64Url.length % 4)) % 4);
  const base64 = (base64Url + padding).replace(/-/g, "+").replace(/_/g, "/");
  const raw = window.atob(base64);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i += 1) bytes[i] = raw.charCodeAt(i);
  return bytes;
}

/* Register the root-scope service worker and wait until it is active, with a
   timeout so a stuck install cannot hang the enable flow. */
async function registerPushServiceWorker() {
  /* updateViaCache: "no-cache" makes the browser re-fetch /sw.js on every
     update check, so a deployed service-worker fix is not held back by the
     HTTP cache (PWA-1; the daemon also sends Cache-Control: no-store). */
  const registration = await navigator.serviceWorker.register("/sw.js", {
    scope: "/",
    updateViaCache: "no-cache",
  });
  await Promise.race([
    navigator.serviceWorker.ready,
    new Promise((resolve) => setTimeout(resolve, 8000)),
  ]);
  return registration;
}

async function fetchPushStatus() {
  if (!pushSupported()) return null;
  try {
    return await api(PUSH_API.status);
  } catch (_error) {
    /* status is best-effort; the enable flow re-fetches when needed */
    return null;
  }
}

async function refreshPushStatus() {
  state.pushStatus = await fetchPushStatus();
}

async function enablePushNotifications() {
  if (state.pushBusy) {
    toast("Another notification action is already running");
    return;
  }
  if (!pushSupported()) {
    toast("This browser does not support push notifications", true);
    return;
  }
  state.pushBusy = true;
  try {
    let permission = Notification.permission;
    if (permission === "denied") {
      toast("Notifications are blocked for this site. Allow them in your browser settings, then try again.", true);
      return;
    }
    if (permission !== "granted") {
      permission = await Notification.requestPermission();
    }
    if (permission !== "granted") {
      toast("Notification permission was not granted", true);
      return;
    }
    const registration = await registerPushServiceWorker();
    const status = await fetchPushStatus();
    if (!status || !status.vapidPublicKey) {
      toast("The server has no VAPID public key configured for push", true);
      return;
    }
    let subscription = await registration.pushManager.getSubscription();
    if (!subscription) {
      subscription = await registration.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: vapidKeyToUint8Array(status.vapidPublicKey),
      });
    }
    const payload = subscription.toJSON();
    await api(PUSH_API.subscribe, {
      method: "POST",
      body: JSON.stringify({
        endpoint: payload.endpoint,
        keys: { p256dh: payload.keys?.p256dh, auth: payload.keys?.auth },
      }),
    });
    state.pushStatus = { ...status, subscribed: true };
    toast("Push notifications enabled on this device");
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.pushBusy = false;
    state.renderedTab = "";
    await refresh({ silent: true });
  }
}

async function disablePushNotifications() {
  if (state.pushBusy) {
    toast("Another notification action is already running");
    return;
  }
  state.pushBusy = true;
  try {
    try {
      await api(PUSH_API.subscribe, { method: "DELETE" });
    } catch (error) {
      if (error.status !== 404) throw error;
    }
    if ("serviceWorker" in navigator) {
      const registration = await navigator.serviceWorker.getRegistration("/");
      const subscription = registration ? await registration.pushManager.getSubscription() : null;
      if (subscription) await subscription.unsubscribe();
    }
    if (state.pushStatus) state.pushStatus = { ...state.pushStatus, subscribed: false };
    toast("Push notifications disabled on this device");
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.pushBusy = false;
    state.renderedTab = "";
    await refresh({ silent: true });
  }
}

async function sendTestPush() {
  if (state.pushBusy) {
    toast("Another notification action is already running");
    return;
  }
  state.pushBusy = true;
  try {
    const data = await api(PUSH_API.test, { method: "POST" });
    toast(data?.title ? `${data.title}${data.body ? ` — ${data.body}` : ""}` : "Test notification sent");
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.pushBusy = false;
    state.renderedTab = "";
    await refresh({ silent: true });
  }
}

async function verifyTaskNow(task) {
  try {
    if ($("modal").open) $("modal").close();
    await api(`/api/v1/tasks/${encodeURIComponent(task.id)}/verify${repoQuery()}`, { method: "POST" });
    toast("Checks queued");
    state.runWorkspaceData = null;
    await refresh({ silent: true });
  } catch (error) {
    toast(error.message, true);
  }
}

function openFindingFollowUp(task, finding) {
  const fallbackTitle = finding.title || "review finding";
  const title = `Address review: ${fallbackTitle}`.slice(0, 200);
  const body = [
    `Review finding from task ${task.id} (${task.title}).`,
    "",
    `Severity: ${finding.severity || "unknown"}`,
    `File: ${finding.file || "unknown"}`,
    `Line: ${finding.line ?? "unknown"}`,
    "",
    `Finding: ${fallbackTitle}`,
    finding.detail ? `\nDetail: ${finding.detail}` : "",
    finding.suggestion ? `\nSuggestion: ${finding.suggestion}` : "",
  ].join("\n");
  openModal("Create follow-up task", [
    fieldText("followup-title", "Title", title, "text", undefined, 200),
    fieldText("followup-name", "Name (short git-style identifier, any style)", "", "text", undefined, 40, "e.g. followup-fix"),
    fieldText("followup-files", "Owned files / scope (one per line)", finding.file || "", "textarea"),
    fieldText("followup-budget", "Budget (USD)", "0.25", "number", "any"),
    fieldText("followup-priority", "Priority (higher first)", "50", "number"),
    fieldText("followup-queue", "Queue immediately", false, "checkbox"),
    h("div", { class: "hint" },
      h("p", { text: `The new task depends on ${task.id}.` }),
      h("pre", { class: "detail-pre", text: body }),
    ),
  ], async () => {
    const created = await api(`/api/v1/runs/${encodeURIComponent(task.run_id)}/tasks`, {
      method: "POST",
      body: JSON.stringify({
        title: val("followup-title").trim(),
        name: val("followup-name").trim(),
        role: "implementer",
        priority: Number(val("followup-priority")) || 50,
        budget_usd: Number(val("followup-budget")) || 0,
        files: lines("followup-files"),
        depends_on: [task.id],
      }),
    });
    let warning = "";
    try {
      await api(`/api/v1/ui/repos/notes?repo=${encodeURIComponent(state.repo)}`, {
        method: "PUT",
        body: JSON.stringify({
          repo: state.repo,
          path: `tasks/${created.id}/spec`,
          title: fallbackTitle,
          body,
          expected_revision: null,
        }),
      });
    } catch (error) {
      warning = error.message;
    }
    if (checked("followup-queue")) {
      await api(`/api/v1/tasks/${encodeURIComponent(created.id)}`, {
        method: "PATCH",
        body: JSON.stringify({ state: "ready" }),
      });
    }
    toast(warning
      ? `Follow-up created; spec note failed: ${warning}`
      : checked("followup-queue") ? "Follow-up created and queued" : "Follow-up created", Boolean(warning));
    state.renderedTab = "";
    state.runWorkspaceData = null;
    await refresh({ silent: true });
  }, (form) => {
    const submit = form.querySelector('button[type="submit"]');
    if (submit) submit.textContent = "Create task";
  });
}

async function openNudge(task) {
  const retryable = ["changes_requested", "blocked"].includes(task.state);
  openModal(`Message ${short(task.title, 36)}`, [
    h("p", { class: "hint", text: `Task ${task.id} · ${task.state}. Messages are durable and appear in the task's next prompt.` }),
    h("div", { class: "field" },
      h("label", { for: "nudge-body", text: "Message" }),
      h("textarea", { id: "nudge-body", rows: "5", placeholder: "What should the agent know or fix?" }),
    ),
    retryable ? fieldText("nudge-retry", "Queue for retry after sending", true, "checkbox") : null,
  ], async () => {
    const body = val("nudge-body").trim();
    if (!body) throw new Error("Message must not be empty");
    await api(`/api/v1/tasks/${encodeURIComponent(task.id)}/messages${repoQuery()}`, {
      method: "POST",
      body: JSON.stringify({ body, retry: retryable && checked("nudge-retry") }),
    });
    toast(retryable && checked("nudge-retry") ? "Message sent; task queued" : "Message sent");
    state.renderedTab = "";
    state.runWorkspaceData = null;
    await refresh({ silent: true });
  }, (form) => {
    const submit = form.querySelector('button[type="submit"]');
    if (submit) submit.textContent = retryable ? "Send and queue" : "Send message";
  });
}

/* --------------------------------------------------------------------- git */

const GIT_LANE_COLORS = ["#ff8a3d", "#59d18c", "#6ea8fe", "#c99bff", "#f2c94c", "#ff7b9c"];
const GIT_COMMIT_ROW_HEIGHT = 44;

function openGitDiff(kind, id, path = null, label = "", branch = null) {
  state.gitSelection = { kind, id, path: path || null, label };
  state.gitBranch = branch;
  state.gitView = kind === "commit" ? "branches" : "changes";
  state.gitDiff = null;
  state.gitDiffError = "";
  state.gitDiffKey = "";
  state.gitDiffSeq += 1;
  if (state.tab === "git") refresh();
  else location.hash = "git";
}

function gitLaneColor(lane) {
  return GIT_LANE_COLORS[lane % GIT_LANE_COLORS.length];
}

function layoutGitCommits(commits) {
  const lanes = [];
  const rows = [];
  for (const commit of commits) {
    let lane = lanes.indexOf(commit.sha);
    if (lane < 0) {
      lane = lanes.indexOf(null);
      if (lane < 0) {
        lane = lanes.length;
        lanes.push(null);
      }
    }
    const before = lanes.slice();
    const parents = Array.isArray(commit.parents) ? commit.parents : [];
    lanes[lane] = parents[0] || null;
    for (let index = 1; index < parents.length; index += 1) {
      if (!lanes.includes(parents[index])) {
        const empty = lanes.indexOf(null);
        if (empty >= 0) lanes[empty] = parents[index];
        else lanes.push(parents[index]);
      }
    }
    while (lanes.length && lanes[lanes.length - 1] === null) lanes.pop();
    rows.push({ commit, lane, before, after: lanes.slice() });
  }
  return rows;
}

function gitCommitGraph(commits) {
  if (!commits.length) {
    return h("div", { class: "empty", text: "No commits in this repository yet." });
  }
  const rows = layoutGitCommits(commits);
  const rowBySha = new Map(rows.map((row, index) => [row.commit.sha, index]));
  const maxLane = rows.reduce((max, row) => Math.max(max, row.before.length, row.after.length, row.lane + 1), 1);
  const width = Math.min(150, 18 + maxLane * 13);
  const height = rows.length * GIT_COMMIT_ROW_HEIGHT;
  const laneX = (lane) => 10 + lane * 13;
  const rowY = (index) => index * GIT_COMMIT_ROW_HEIGHT + GIT_COMMIT_ROW_HEIGHT / 2;
  const svg = svgEl("svg", {
    class: "git-graph-overlay",
    width,
    height,
    viewBox: `0 0 ${width} ${height}`,
    "aria-hidden": "true",
  });
  rows.forEach((row, index) => {
    for (const parent of row.commit.parents || []) {
      const parentIndex = rowBySha.get(parent);
      if (parentIndex === undefined || parentIndex <= index) continue;
      const x1 = laneX(row.lane);
      const y1 = rowY(index);
      const x2 = laneX(rows[parentIndex].lane);
      const y2 = rowY(parentIndex);
      const mid = (y1 + y2) / 2;
      svg.append(svgEl("path", {
        d: `M ${x1} ${y1} C ${x1} ${mid}, ${x2} ${mid}, ${x2} ${y2}`,
        fill: "none",
        stroke: gitLaneColor(row.lane),
        "stroke-width": 1.5,
        opacity: 0.7,
      }));
    }
  });
  rows.forEach((row, index) => {
    svg.append(svgEl("circle", {
      cx: laneX(row.lane),
      cy: rowY(index),
      r: 4.2,
      fill: gitLaneColor(row.lane),
      stroke: "#0b0c0d",
      "stroke-width": 1.5,
    }));
  });
  return h("div", { class: "git-commits", style: `--git-graph-width:${width}px` },
    ...rows.map((row) => {
      const commit = row.commit;
      return h("button", {
        class: `git-commit${state.gitSelection?.kind === "commit" && state.gitSelection.id === commit.sha ? " selected" : ""}`,
        type: "button",
        title: `${commit.sha}\n${commit.author}\n${commit.subject}`,
        onclick: () => openGitDiff("commit", commit.sha, null, commit.subject),
      },
        h("span", { class: "git-commit-copy" },
          h("span", { class: "git-subject", text: commit.subject || "(no subject)" }),
          h("span", { class: "git-commit-meta" },
            h("span", { class: "mono", text: commit.short }),
            ...(commit.refs || []).map((ref) => h("span", { class: "git-ref", text: ref })),
          ),
        ),
      );
    }),
    svg,
  );
}

function gitBranchesView() {
  const git = state.git;
  return h("div", { class: "git-rail-body" },
    h("div", { class: "git-section-label", text: "Branches" }),
    ...(git.branches || []).map((branch) => h("button", {
      class: `git-branch${state.gitBranch === branch.name ? " selected" : ""}`,
      type: "button",
      title: branch.sha,
      onclick: () => openGitDiff("commit", branch.sha, null, branch.name, branch.name),
    },
      h("span", { class: "git-branch-dot", style: `background:${branch.current ? "var(--orange)" : "var(--muted)"}` }),
      h("span", { class: "git-branch-name", text: branch.name }),
      h("span", { class: "git-branch-meta" },
        h("span", { class: "mono dim", text: short(branch.sha, 8) }),
      ),
    )),
    h("div", { class: "git-section-label", text: "Commit history" }),
    gitCommitGraph(git.commits || []),
  );
}

function gitChangesView() {
  const git = state.git;
  return h("div", { class: "git-rail-body" },
    h("div", { class: "git-section-label", text: "Runs" }),
    ...(git.runs || []).map((run) => h("button", {
      class: `git-change${state.gitSelection?.kind === "run" && state.gitSelection.id === run.id ? " selected" : ""}`,
      type: "button",
      disabled: !run.head,
      title: run.head ? `${run.branch} at ${run.head}` : "run branch is no longer available",
      onclick: () => openGitDiff("run", run.id, null, run.goal),
    },
      h("span", { class: "git-change-title", text: short(run.goal, 54) }),
      h("span", { class: "git-change-meta" },
        h("span", { class: "mono dim", text: short(run.branch, 30) }),
        h("span", { class: "dim", text: run.head ? "diff" : "cleaned" }),
      ),
    )),
    h("div", { class: "git-section-label", text: "Task changes" }),
    ...(git.tasks || []).map((task) => h("button", {
      class: `git-change${state.gitSelection?.kind === "task" && state.gitSelection.id === task.id ? " selected" : ""}`,
      type: "button",
      title: `${task.run_goal || ""}\n${(task.files || []).join("\n")}`,
      onclick: () => openGitDiff("task", task.id, null, task.title),
    },
      h("span", { class: "git-change-title", text: short(task.title, 54) }),
      h("span", { class: "git-change-meta" },
        h("span", { class: `chip ${safeClassToken(task.state, "info")}`, text: task.state }),
        h("span", { class: "dim", text: `${(task.files || []).length} file${(task.files || []).length === 1 ? "" : "s"}` }),
      ),
    )),
    (!(git.runs || []).length && !(git.tasks || []).length)
      ? h("div", { class: "empty", text: "No run or task changes in this repository yet." })
      : null,
  );
}

function diffRowNode(row) {
  if (row.kind === "hunk") return h("div", { class: "diff-hunk", text: row.text });
  const sign = row.kind === "add" ? "+" : row.kind === "del" ? "-" : " ";
  return h("div", { class: `diff-row diff-${safeClassToken(row.kind, "same")}` },
    h("span", { class: "diff-no", text: row.oldNo ?? "" }),
    h("span", { class: "diff-no", text: row.newNo ?? "" }),
    h("span", { class: "diff-sign", text: sign }),
    h("span", { class: "diff-text", text: row.text === "" ? " " : row.text }),
  );
}

function gitUnifiedDiff(text) {
  const source = String(text || "").replace(/\r\n/g, "\n");
  if (!source.trim()) {
    return h("div", { class: "playbook-diff" }, h("div", { class: "diff-hunk", text: "No changes" }));
  }
  const rows = [];
  let oldNo = 0;
  let newNo = 0;
  for (const line of source.split("\n")) {
    if (line.startsWith("@@")) {
      const match = line.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)/);
      if (match) {
        oldNo = Number(match[1]);
        newNo = Number(match[2]);
      }
      rows.push({ kind: "hunk", text: line });
    } else if (line.startsWith("diff --git ")) {
      const path = line.match(/^diff --git a\/.+ b\/(.+)$/)?.[1] || line;
      rows.push({ kind: "hunk", text: path });
    } else if (line.startsWith("index ") || line.startsWith("--- ") || line.startsWith("+++ ")) {
      continue;
    } else if (line.startsWith("+")) {
      rows.push({ kind: "add", text: line.slice(1), newNo });
      newNo += 1;
    } else if (line.startsWith("-")) {
      rows.push({ kind: "del", text: line.slice(1), oldNo });
      oldNo += 1;
    } else if (line.startsWith(" ")) {
      rows.push({ kind: "same", text: line.slice(1), oldNo, newNo });
      oldNo += 1;
      newNo += 1;
    } else if (line.length) {
      rows.push({ kind: "hunk", text: line });
    }
  }
  return h("div", { class: "playbook-diff" }, ...rows.map(diffRowNode));
}

function gitDiffPanel() {
  const selection = state.gitSelection;
  if (!selection) {
    return h("div", { class: "git-diff empty" },
      h("p", { text: "Select a commit, branch, run, or task to inspect its diff." }),
      h("p", { class: "dim", text: "Changed files in the inbox and runs open here with the file filter applied." }),
    );
  }
  const data = state.gitDiff;
  const clear = button("Clear", () => {
    state.gitSelection = null;
    state.gitBranch = null;
    state.gitDiff = null;
    state.gitDiffError = "";
    state.gitDiffKey = "";
    state.gitDiffSeq += 1;
    renderGitView();
  }, "btn small ghost");
  const header = h("div", { class: "git-diff-head" },
    h("div", { class: "git-diff-title" },
      h("strong", {
        class: "git-diff-label",
        title: selection.label || `${selection.kind} ${short(selection.id, 14)}`,
        text: selection.label || `${selection.kind} ${short(selection.id, 14)}`,
      }),
      h("span", { class: "git-diff-meta" },
        h("span", { class: "mono", text: `${selection.kind} ${short(selection.id, 14)}` }),
        selection.path ? h("span", { class: "chip", text: selection.path }) : null,
      ),
    ),
    clear,
  );
  let body;
  if (state.gitDiffLoading) {
    body = h("div", { class: "empty", text: "Loading diff…" });
  } else if (state.gitDiffError) {
    body = h("div", { class: "task-status bad", text: state.gitDiffError });
  } else if (!data) {
    body = h("div", { class: "empty", text: "No diff loaded." });
  } else {
    const files = Array.isArray(data.files) ? data.files : [];
    const fileButtons = files.map((file) => {
      const active = selection.path === file.path;
      const label = `${file.status || "M"} ${short(file.path, 42)}`;
      return button(label, () => {
        state.gitSelection = { ...selection, path: file.path };
        state.gitDiffKey = "";
        loadGitDiff();
      }, `btn small${active ? " orange" : " ghost"}`, false, file.path);
    });
    body = h("div", { class: "git-diff-body" },
      h("div", { class: "git-diff-toolbar" },
        h("span", { class: "dim", text: `${data.from ? short(data.from, 10) : "root"} → ${short(data.to, 10)}` }),
        files.length
          ? button("All files", () => {
            state.gitSelection = { ...selection, path: null };
            state.gitDiffKey = "";
            loadGitDiff();
          }, "btn small ghost", selection.path === null)
          : null,
      ),
      files.length ? h("div", { class: "git-files" }, ...fileButtons) : null,
      h("div", { class: "git-diff-scroll" }, gitUnifiedDiff(data.diff)),
      data.truncated ? h("p", { class: "hint", text: "Diff truncated to 512 KiB; use the changed-file list to narrow it." }) : null,
    );
  }
  return h("div", { class: "git-diff" }, header, body);
}

function renderGitView() {
  if (state.tab !== "git") return;
  if (!state.repo) {
    view.replaceChildren(section("Git", h("div", { class: "empty", text: "Select a repository to browse its branches and history." })));
    return;
  }
  if (state.gitError) {
    view.replaceChildren(errorView("Git", state.gitError, () => refresh()));
    return;
  }
  if (!state.git) {
    view.replaceChildren(loadingView("Git"));
    return;
  }
  const git = state.git;
  const branchCount = (git.branches || []).length;
  const viewing = state.gitBranch && state.gitBranch !== git.head ? ` · viewing ${state.gitBranch}` : "";
  const previousRail = view.querySelector(".git-rail-body");
  const previousDiff = view.querySelector(".git-diff-scroll");
  const railScroll = previousRail?.scrollTop || 0;
  const diffScroll = previousDiff?.scrollTop || 0;
  view.replaceChildren(
    h("div", { class: "view-toolbar" },
      h("span", { class: "dim", text: `${branchCount} branches · checked out ${git.head || "detached"}${viewing} · ${(git.commits || []).length} commits` }),
      button(state.gitLoading ? "Refreshing…" : "Refresh", () => refresh(), "btn small", state.gitLoading),
    ),
    h("div", { class: "git-layout" },
      h("aside", { class: "git-rail" },
        h("div", { class: "git-rail-head" },
          h("strong", { text: repoName(git.repo) }),
          h("span", { class: "dim", text: git.repo }),
        ),
        h("div", { class: "git-switch" },
          button("Branches", () => { state.gitView = "branches"; renderGitView(); }, `btn small${state.gitView === "branches" ? " orange" : " ghost"}`),
          button("Changes", () => { state.gitView = "changes"; renderGitView(); }, `btn small${state.gitView === "changes" ? " orange" : " ghost"}`),
        ),
        state.gitView === "branches" ? gitBranchesView() : gitChangesView(),
      ),
      gitDiffPanel(),
    ),
  );
  requestAnimationFrame(() => {
    const nextRail = view.querySelector(".git-rail-body");
    if (nextRail) nextRail.scrollTop = railScroll;
    const nextDiff = view.querySelector(".git-diff-scroll");
    if (nextDiff) nextDiff.scrollTop = diffScroll;
  });
}

async function loadGitDiff() {
  const selection = state.gitSelection;
  if (!selection) {
    state.gitDiff = null;
    state.gitDiffLoading = false;
    renderGitView();
    return;
  }
  const key = `${selection.kind}:${selection.id}:${selection.path || ""}`;
  const token = ++state.gitDiffSeq;
  state.gitDiffKey = key;
  state.gitDiffLoading = true;
  state.gitDiffError = "";
  state.gitDiff = null;
  renderGitView();
  try {
    const params = new URLSearchParams({ repo: state.repo, kind: selection.kind, id: selection.id });
    if (selection.path) params.set("path", selection.path);
    const data = await api(`/api/v1/ui/git/diff?${params.toString()}`);
    if (token !== state.gitDiffSeq) return;
    state.gitDiff = data;
  } catch (error) {
    if (token !== state.gitDiffSeq) return;
    state.gitDiffError = error.message;
  } finally {
    if (token === state.gitDiffSeq) {
      state.gitDiffLoading = false;
      renderGitView();
    }
  }
}

async function renderGit(seq) {
  if (!state.repo) {
    state.git = null;
    renderGitView();
    return;
  }
  state.gitLoading = true;
  state.gitError = "";
  try {
    const data = await api(`/api/v1/ui/git${repoQuery()}`);
    if (seq !== undefined && (seq !== state.refreshSeq || state.tab !== "git")) return;
    state.git = data;
  } catch (error) {
    if (seq !== undefined && (seq !== state.refreshSeq || state.tab !== "git")) return;
    state.gitError = error.message;
  } finally {
    if (seq === undefined || (seq === state.refreshSeq && state.tab === "git")) {
      state.gitLoading = false;
      renderGitView();
    }
  }
  const key = state.gitSelection
    ? `${state.gitSelection.kind}:${state.gitSelection.id}:${state.gitSelection.path || ""}`
    : "";
  if (key && (key !== state.gitDiffKey
    || (!state.gitDiff && !state.gitDiffLoading && !state.gitDiffError))) {
    await loadGitDiff();
  }
}

/* -------------------------------------------------------------------- notes */

function noteTreeData(notes) {
  const root = { name: "", path: "", folders: new Map(), notes: [] };
  for (const note of notes) {
    const segments = note.path.split("/");
    let node = root;
    for (let index = 0; index < segments.length - 1; index += 1) {
      const name = segments[index];
      const path = segments.slice(0, index + 1).join("/");
      if (!node.folders.has(name)) {
        node.folders.set(name, { name, path, folders: new Map(), notes: [] });
      }
      node = node.folders.get(name);
    }
    node.notes.push(note);
  }
  return root;
}

function noteTreeCount(node) {
  let count = node.notes.length;
  for (const folder of node.folders.values()) count += noteTreeCount(folder);
  return count;
}

function noteTreeButton(note) {
  return h("button", {
    class: `note-tree-note${state.noteSelection === note.path ? " active" : ""}`,
    type: "button",
    title: note.path,
    onclick: () => {
      state.noteSelection = note.path;
      renderNotesView();
    },
  },
    note.pinned ? h("span", { class: "pin", text: "•" }) : null,
    h("span", { class: "truncate", text: note.title }),
  );
}

function renderNoteTreeNodes(node, depth = 0) {
  const parts = [];
  const folders = [...node.folders.values()].sort((a, b) => a.name.localeCompare(b.name));
  const notes = [...node.notes].sort((a, b) =>
    (Number(b.pinned) - Number(a.pinned)) || a.title.localeCompare(b.title));
  for (const folder of folders) {
    parts.push(h("details", {
      class: "note-folder",
      open: !state.noteCollapsed.has(folder.path),
      ontoggle: (event) => {
        if (event.currentTarget.open) state.noteCollapsed.delete(folder.path);
        else state.noteCollapsed.add(folder.path);
      },
    },
      h("summary", {},
        h("span", { text: folder.name }),
        h("span", { class: "dim", text: ` ${noteTreeCount(folder)}` }),
      ),
      h("div", { class: "note-folder-body" }, ...renderNoteTreeNodes(folder, depth + 1)),
    ));
  }
  for (const note of notes) parts.push(noteTreeButton(note));
  return parts;
}

function renderNoteDetail(note) {
  if (!note) {
    return h("div", { class: "note-detail empty" },
      h("p", { text: "Select a note or create one." }),
      h("p", { class: "dim", text: "Folders are implicit in the note path. Notes live in Kongchi, not in the repository." }),
    );
  }
  return h("div", { class: "note-detail" },
    h("div", { class: "note-detail-head" },
      h("h3", { text: note.title }),
      h("span", { class: "mono dim", text: note.path }),
    ),
    h("div", { class: "note-meta" },
      h("span", { class: `chip ${safeClassToken(note.author_kind, "info")}`, text: note.author_kind }),
      note.pinned ? h("span", { class: "chip ready", text: "pinned" }) : null,
      h("span", { class: "dim", text: `r${note.revision}` }),
      h("span", { class: "dim", text: fmtTime(note.updated_at) }),
      ...(note.tags || []).map((tag) => h("span", { class: "chip", text: tag })),
    ),
    h("div", { class: "markdown note-body" }, renderMarkdown(note.body)),
    h("div", { class: "actions" },
      button("Edit", () => openNoteEditor(note, false), "btn small"),
      button("Move", () => openMoveNote(note), "btn small ghost"),
      button(note.pinned ? "Unpin" : "Pin", () => notePin(note), "btn small ghost"),
      button("Promote to playbook", () => promoteNote(note), "btn small ghost"),
      button("Delete", () => deleteNote(note), "btn small danger"),
    ),
  );
}

function renderNotesView() {
  // The view is rebuilt on every note click; keep the note tree scrolled
  // where the reader left it instead of snapping back to the top.
  const treeScroll = view.querySelector(".note-tree")?.scrollTop ?? 0;
  const notesData = state.notesData || { notes: [] };
  const playbookData = state.playbookData || {};
  const notes = notesData.notes || [];
  const playbook = playbookData.playbook || { body: "", revision: 0 };
  const proposals = (playbookData.proposals || []).filter((item) => item.status === "pending");
  const versions = playbookData.versions || [];
  const selected = notes.find((note) => note.path === state.noteSelection) || null;
  const pinned = notes.filter((note) => note.pinned);

  const proposalNodes = proposals.map((proposal) => h("div", { class: "proposal" },
    h("div", { class: "proposal-head" },
      h("strong", { text: `Operator proposal · base r${proposal.base_revision}` }),
      h("span", { class: "dim", text: fmtTime(proposal.created_at) }),
    ),
    playbookDiff(proposal.current_body, proposal.body),
    isAdmin()
      ? h("div", { class: "actions" },
        button("Approve", () => playbookDecision(proposal.id, true), "btn small orange"),
        button("Reject", () => playbookDecision(proposal.id, false), "btn small danger"),
      )
      : h("div", { class: "dim", text: "Administrator approval required." }),
  ));

  const versionNodes = versions.slice(0, 8).map((version) => h("div", { class: "proposal-row" },
    h("span", { text: `r${version.revision}` }),
    h("span", { class: "dim", text: `${version.author_kind} · ${fmtTime(version.created_at)}` }),
    isAdmin() ? button("Revert", () => revertPlaybook(version.revision), "btn small ghost") : null,
  ));

  const playbookSection = section("Playbook",
    h("div", {},
      h("div", { class: "run-meta" },
        h("span", { class: "chip done", text: "human approved" }),
        h("span", { class: "dim", text: `revision ${playbook.revision ?? 0}` }),
        h("span", { class: "dim", text: `updated by ${playbook.updated_by_kind || "—"}` }),
      ),
      h("div", { class: "markdown note-body" },
        renderMarkdown(playbook.body?.trim() ? playbook.body : "No playbook yet."),
      ),
      h("div", { class: "note-divider" }),
      h("div", { class: "label", text: "Pending operator proposals" }),
      proposalNodes.length
        ? h("div", {}, ...proposalNodes)
        : h("p", { class: "dim", text: "No pending proposals." }),
      versions.length
        ? h("details", { class: "proposal" },
          h("summary", { text: `Version history (${versions.length})` }),
          ...versionNodes,
        )
        : null,
    ),
    h("div", { class: "actions" },
      button("Edit playbook", openPlaybookEditor, "btn small"),
    ),
    `Every playbook change requires human approval · last updated ${fmtTime(playbook.updated_at)}`,
  );

  const treeParts = [];
  if (pinned.length) {
    treeParts.push(h("div", { class: "note-pinned" },
      h("div", { class: "label", text: "Pinned" }),
      ...pinned.map(noteTreeButton),
    ));
  }
  treeParts.push(...renderNoteTreeNodes(noteTreeData(notes)));

  const notesSection = section("Shared notes",
    h("div", { class: "notes-layout" },
      h("div", { class: "note-tree" },
        treeParts.length ? treeParts : h("p", { class: "dim", text: "No notes yet." }),
      ),
      renderNoteDetail(selected),
    ),
    h("div", { class: "actions" },
      button("New note", () => openNoteEditor(null, true), "btn small orange"),
      h("span", { class: "dim", text: `${notes.length} note${notes.length === 1 ? "" : "s"} · folders follow the path` }),
    ),
    "Agent-written notes are reference data. They are not injected into prompts.",
  );

  view.replaceChildren(playbookSection, notesSection);
  /* Fit the tree before restoring its scroll: an uncapped tree sizes to its
     content, so a scrollTop set before the cap would have no scroll range
     and would stick at the top. */
  fitNoteTree();
  const tree = view.querySelector(".note-tree");
  if (tree) tree.scrollTop = treeScroll;
}

/* The note tree tracks the open note's height: a short note shrinks the box
   (the list scrolls inside it) and a long note caps it at the natural height
   of the full list, so the box never outgrows the list it holds. The tree
   sizes to its content (align-self: start), so lifting the cap gives the
   natural list height to measure against the note pane. */
function fitNoteTree() {
  const tree = view.querySelector(".note-tree");
  const detail = view.querySelector(".note-detail");
  if (!tree || !detail) return;
  tree.style.maxHeight = "none";
  const listHeight = tree.offsetHeight;
  tree.style.maxHeight = `${Math.min(detail.offsetHeight, listHeight)}px`;
}

window.addEventListener("resize", fitNoteTree);

async function renderNotes(seq) {
  if (!state.repo) {
    view.replaceChildren(section("Notes",
      h("div", { class: "empty" }, h("p", { text: "Select a repository to see its notes." })),
    ));
    return;
  }
  const [notesData, playbookData] = await Promise.all([
    api(`/api/v1/ui/repos/notes${repoQuery()}`),
    api(`/api/v1/ui/repos/playbook${repoQuery()}`),
  ]);
  if (seq !== undefined && (seq !== state.refreshSeq || state.tab !== "notes")) return;
  state.notesData = notesData;
  state.playbookData = playbookData;
  const notes = notesData.notes || [];
  if (state.pendingNotePath) {
    const pending = state.pendingNotePath;
    state.pendingNotePath = "";
    if (notes.some((note) => note.path === pending)) state.noteSelection = pending;
  }
  if (!notes.some((note) => note.path === state.noteSelection)) {
    state.noteSelection = notes.find((note) => note.pinned)?.path || notes[0]?.path || "";
  }
  renderNotesView();
}

function openNoteEditor(note, isNew) {
  const fields = [];
  if (isNew) {
    fields.push(fieldText("note-path", "Path (folders use /)", ""));
  } else {
    fields.push(h("div", { class: "field" },
      h("label", { text: "Path" }),
      h("div", { class: "mono", text: note.path }),
    ));
  }
  fields.push(fieldText("note-title", "Title", note?.title || ""));
  fields.push(fieldText("note-tags", "Tags (comma separated)", (note?.tags || []).join(", ")));
  fields.push(h("div", { class: "field" },
    h("label", { for: "note-body", text: "Body (Markdown)" }),
    h("textarea", { id: "note-body", rows: "14", text: note?.body || "" }),
  ));
  openModal(isNew ? "New note" : `Edit ${note.path}`, fields, async () => {
    const data = await api(`/api/v1/ui/repos/notes?repo=${encodeURIComponent(state.repo)}`, {
      method: "PUT",
      body: JSON.stringify({
        repo: state.repo,
        path: isNew ? val("note-path").trim() : note.path,
        title: val("note-title").trim(),
        tags: csv("note-tags"),
        body: val("note-body"),
        expected_revision: isNew ? null : note.revision,
      }),
    });
    state.noteSelection = data.note.path;
    toast("Note saved");
    await refresh({ silent: true });
  });
}

function openMoveNote(note) {
  openModal(`Move ${note.path}`, [
    fieldText("note-new-path", "New path", note.path),
  ], async () => {
    const data = await api(`/api/v1/ui/repos/notes/move?repo=${encodeURIComponent(state.repo)}`, {
      method: "POST",
      body: JSON.stringify({
        repo: state.repo,
        from: note.path,
        to: val("note-new-path").trim(),
        expected_revision: note.revision,
      }),
    });
    state.noteSelection = data.note.path;
    toast("Note moved");
    await refresh({ silent: true });
  });
}

async function notePin(note) {
  try {
    await api(`/api/v1/ui/repos/notes/pin?repo=${encodeURIComponent(state.repo)}`, {
      method: "POST",
      body: JSON.stringify({
        repo: state.repo,
        path: note.path,
        pinned: !note.pinned,
        expected_revision: note.revision,
      }),
    });
    toast(note.pinned ? "Note unpinned" : "Note pinned");
    await refresh({ silent: true });
  } catch (error) {
    toast(error.message, true);
  }
}

async function deleteNote(note) {
  if (!confirm(`Delete note ${note.path}?`)) return;
  try {
    await api(`/api/v1/ui/repos/notes?repo=${encodeURIComponent(state.repo)}&path=${encodeURIComponent(note.path)}&revision=${note.revision}`, { method: "DELETE" });
    state.noteSelection = "";
    toast("Note deleted");
    await refresh({ silent: true });
  } catch (error) {
    toast(error.message, true);
  }
}

function openPlaybookEditor() {
  const playbook = state.playbookData?.playbook || { body: "", revision: 0 };
  openModal("Edit playbook", [
    h("div", { class: "field" },
      h("label", { for: "playbook-body", text: "Playbook (Markdown)" }),
      h("textarea", { id: "playbook-body", rows: "18", text: playbook.body || "" }),
    ),
  ], async () => {
    await api(`/api/v1/ui/repos/playbook?repo=${encodeURIComponent(state.repo)}`, {
      method: "PUT",
      body: JSON.stringify({
        repo: state.repo,
        body: val("playbook-body"),
        expected_revision: playbook.revision || 0,
      }),
    });
    toast("Playbook saved");
    await refresh({ silent: true });
  });
}

function promoteNote(note) {
  const playbook = state.playbookData?.playbook || { body: "", revision: 0 };
  const body = `${playbook.body?.trim() ? `${playbook.body.trim()}\n\n` : ""}${note.body}`;
  openModal(`Promote ${note.path} into the playbook`, [
    h("div", { class: "field" },
      h("label", { for: "playbook-body", text: "Review the merged playbook before saving" }),
      h("textarea", { id: "playbook-body", rows: "18", text: body }),
    ),
  ], async () => {
    await api(`/api/v1/ui/repos/playbook?repo=${encodeURIComponent(state.repo)}`, {
      method: "PUT",
      body: JSON.stringify({
        repo: state.repo,
        body: val("playbook-body"),
        expected_revision: playbook.revision || 0,
      }),
    });
    toast("Note promoted into the playbook");
    await refresh({ silent: true });
  });
}

async function playbookDecision(id, approve) {
  if (state.actionBusy) {
    toast("Another action is still running");
    return;
  }
  if (!approve && !confirm("Reject this playbook proposal?")) return;
  state.actionBusy = true;
  let ok = false;
  try {
    await api("/api/v1/ui/repos/playbook/decide", {
      method: "POST",
      body: JSON.stringify({ id, approve }),
    });
    toast(approve ? "Playbook proposal approved" : "Playbook proposal rejected");
    ok = true;
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.actionBusy = false;
  }
  if (ok) await refresh({ silent: true });
}

async function revertPlaybook(revision) {
  if (!confirm(`Revert the playbook to revision ${revision}?`)) return;
  try {
    await api("/api/v1/ui/repos/playbook/revert", {
      method: "POST",
      body: JSON.stringify({ repo: state.repo, revision }),
    });
    toast(`Playbook reverted to r${revision}`);
    await refresh({ silent: true });
  } catch (error) {
    toast(error.message, true);
  }
}

/* ------------------------------------------------------------------ inbox */

function diffPlaybook(before, after, context = 2) {
  const a = String(before ?? "").replace(/\r\n/g, "\n").split("\n");
  const b = String(after ?? "").replace(/\r\n/g, "\n").split("\n");
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Uint32Array(n + 1));
  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      dp[i][j] = a[i] === b[j]
        ? dp[i + 1][j + 1] + 1
        : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }
  const ops = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      ops.push({ kind: "same", text: a[i] });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      ops.push({ kind: "del", text: a[i] });
      i += 1;
    } else {
      ops.push({ kind: "add", text: b[j] });
      j += 1;
    }
  }
  while (i < m) {
    ops.push({ kind: "del", text: a[i] });
    i += 1;
  }
  while (j < n) {
    ops.push({ kind: "add", text: b[j] });
    j += 1;
  }

  const changed = [];
  for (let k = 0; k < ops.length; k += 1) {
    if (ops[k].kind !== "same") changed.push(k);
  }
  if (!changed.length) return [];

  const ranges = [];
  for (const index of changed) {
    const start = Math.max(0, index - context);
    const end = Math.min(ops.length - 1, index + context);
    const last = ranges[ranges.length - 1];
    if (last && start <= last.end + 1) {
      last.end = Math.max(last.end, end);
    } else {
      ranges.push({ start, end });
    }
  }

  const oldBefore = new Array(ops.length + 1).fill(0);
  const newBefore = new Array(ops.length + 1).fill(0);
  let oldNo = 0;
  let newNo = 0;
  for (let k = 0; k < ops.length; k += 1) {
    oldBefore[k] = oldNo;
    newBefore[k] = newNo;
    if (ops[k].kind !== "add") oldNo += 1;
    if (ops[k].kind !== "del") newNo += 1;
  }

  const rows = [];
  for (const range of ranges) {
    let oldCount = 0;
    let newCount = 0;
    for (let k = range.start; k <= range.end; k += 1) {
      if (ops[k].kind !== "add") oldCount += 1;
      if (ops[k].kind !== "del") newCount += 1;
    }
    const oldStart = oldCount === 0 ? oldBefore[range.start] : oldBefore[range.start] + 1;
    const newStart = newCount === 0 ? newBefore[range.start] : newBefore[range.start] + 1;
    rows.push({ kind: "hunk", text: `@@ -${oldStart},${oldCount} +${newStart},${newCount} @@` });
    for (let k = range.start; k <= range.end; k += 1) {
      const op = ops[k];
      rows.push({
        kind: op.kind,
        text: op.text,
        oldNo: op.kind === "add" ? null : oldBefore[k] + 1,
        newNo: op.kind === "del" ? null : newBefore[k] + 1,
      });
    }
  }
  return rows;
}

function playbookDiff(before, after) {
  const rows = diffPlaybook(before, after);
  if (!rows.length) {
    return h("div", { class: "playbook-diff" },
      h("div", { class: "diff-hunk", text: "No text changes" }),
    );
  }
  return h("div", { class: "playbook-diff" }, ...rows.map(diffRowNode));
}

function playbookProposalCard(proposal) {
  return h("article", { class: "task-card" },
    h("div", { class: "task-head" },
      h("div", { class: "task-main" },
        h("div", { class: "task-title", text: "Update operator playbook" }),
        h("div", { class: "task-meta" },
          h("span", { class: "chip playbook", text: "playbook" }),
          h("span", { text: "operator" }),
          h("span", { class: "dim", text: `revision ${proposal.base_revision}` }),
          h("span", { class: "mono", title: proposal.id, text: short(proposal.id, 18) }),
        ),
      ),
      h("div", { class: "task-when dim", text: fmtTime(proposal.created_at) }),
    ),
    h("div", { class: "task-body" },
      playbookDiff(proposal.current_body, proposal.body),
      h("div", { class: "actions" },
        isAdmin()
          ? button("Approve", () => playbookDecision(proposal.id, true), "btn orange", state.actionBusy)
          : null,
        isAdmin()
          ? button("Reject", () => playbookDecision(proposal.id, false), "btn small danger", state.actionBusy)
          : null,
        button("Open Notes", () => { location.hash = "notes"; }, "btn small ghost"),
      ),
    ),
  );
}

async function renderInbox(seq) {
  const data = await api(`/api/v1/ui/inbox${repoQuery()}`);
  if (seq !== undefined && (seq !== state.refreshSeq || state.tab !== "inbox")) return;
  if (unchanged("inbox", data)) return;
  const items = data.tasks || [];
  const decisions = data.runs || [];
  const proposals = data.playbook_proposals || [];
  const devshells = data.devshells || [];
  const depApprovals = data.dep_approvals || [];
  const messages = data.user_messages || [];
  const readMessages = data.read_user_messages || [];
  const waiting = items.filter((item) => ["draft", "changes_requested", "blocked", "needs_rework", "approved", "awaiting_human_merge", "review_error"].includes(item.task.state));
  const groups = new Map();
  const groupFor = (repo) => {
    const key = repo || "unknown repo";
    if (!groups.has(key)) groups.set(key, { tasks: [], proposals: [], devshells: [], depApprovals: [], messages: [], read: [] });
    return groups.get(key);
  };
  for (const item of items) groupFor(item.repo).tasks.push(item);
  for (const proposal of proposals) groupFor(proposal.repo).proposals.push(proposal);
  for (const devshell of devshells) groupFor(devshell.repo).devshells.push(devshell);
  for (const approval of depApprovals) groupFor(approval.repo).depApprovals.push(approval);
  for (const message of messages) groupFor(message.repo).messages.push(message);
  for (const message of readMessages) groupFor(message.repo).read.push(message);
  const priority = {
    draft: 0,
    changes_requested: 1,
    blocked: 2,
    needs_rework: 2,
    review_error: 3,
    awaiting_human_merge: 4,
    approved: 5,
    submitted: 6,
    reviewing: 7,
  };
  const sortedGroups = [...groups.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([repo, group]) => [
      repo,
      group.tasks.sort((a, b) =>
        (priority[a.task.state] ?? 9) - (priority[b.task.state] ?? 9)
        || String(b.task.updated_at || "").localeCompare(String(a.task.updated_at || "")),
      ),
      group.proposals.sort((a, b) =>
        String(b.created_at || "").localeCompare(String(a.created_at || "")),
      ),
      group.devshells,
      group.depApprovals,
      group.messages.sort((a, b) =>
        String(b.created_at || "").localeCompare(String(a.created_at || "")),
      ),
      group.read.sort((a, b) =>
        String(b.created_at || "").localeCompare(String(a.created_at || "")),
      ),
    ]);
  const body = h("div", { class: "view" },
    h("div", { class: "grid cols-4" },
      card("Needs action", waiting.length + decisions.length + proposals.length + devshells.length + depApprovals.length + messages.length, "human decision required", waiting.length + decisions.length + proposals.length + devshells.length + depApprovals.length + messages.length > 0),
      card("Changes requested", items.filter((item) => item.task.state === "changes_requested").length, "retry to continue"),
      card("Blocked", items.filter((item) => item.task.state === "blocked").length, "fix, retry, or cancel"),
      card("In review pipeline", items.filter((item) => ["submitted", "reviewing"].includes(item.task.state)).length, "automatic"),
    ),
    decisions.length
      ? section("Run decisions", table(
        ["Goal", "Repository", "Action"],
        decisions.map((run) => [
          h("div", { class: "cell-stack" },
            h("span", { class: "truncate", title: run.goal, text: short(run.goal, 56) }),
            h("span", { class: "mono dim", title: run.id, text: short(run.id, 18) }),
          ),
          h("span", { class: "truncate", title: run.repo, text: short(repoName(run.repo), 28) }),
          h("div", { class: "actions" },
            button("Approve plan", () => runAction(run.id, "approve-plan"), "btn orange", state.actionBusy),
          ),
        ]),
      ), null, "Plan-approval runs waiting to start")
      : null,
    items.length || proposals.length || devshells.length || depApprovals.length || messages.length || readMessages.length
      ? h("div", { class: "repo-groups" }, ...sortedGroups.map(([repo, tasks, repoProposals, repoDevshells, repoDepApprovals, repoMessages, repoRead]) => {
        const parts = [];
        if (repoMessages.length) {
          parts.push(`${repoMessages.length} message${repoMessages.length === 1 ? "" : "s"}`);
        }
        if (repoDevshells.length) {
          parts.push(`${repoDevshells.length} env approval${repoDevshells.length === 1 ? "" : "s"}`);
        }
        if (repoDepApprovals.length) {
          parts.push(`${repoDepApprovals.length} dependency approval${repoDepApprovals.length === 1 ? "" : "s"}`);
        }
        if (repoProposals.length) {
          parts.push(`${repoProposals.length} playbook change${repoProposals.length === 1 ? "" : "s"}`);
        }
        if (tasks.length) {
          parts.push(`${tasks.length} task${tasks.length === 1 ? "" : "s"}`);
        }
        return h("section", { class: "repo-group" },
          h("div", { class: "repo-group-head" },
            h("h3", { title: repo, text: repoName(repo) }),
            h("span", { class: "dim", text: parts.join(" · ") }),
          ),
          h("div", { class: "repo-group-body" },
            ...repoMessages.map(userMessageCard),
            ...(repoRead.length
              ? [h("details", { class: "read-notes" },
                h("summary", { text: `Read notes (${repoRead.length})` }),
                ...repoRead.map(userMessageCard))]
              : []),
            ...repoDevshells.map(devshellApprovalCard),
            ...repoDepApprovals.map(depApprovalCard),
            ...repoProposals.map(playbookProposalCard),
            ...tasks.map(taskCard),
          ),
        );
      }))
      : (decisions.length ? null : section("Needs human", h("div", { class: "empty" },
        h("p", { text: "Nothing needs a decision right now." }),
        h("p", { class: "dim", text: "Plan approvals, playbook changes, environment approvals, dependency approvals, blocked tasks, requested changes, and approved tasks waiting to merge will appear here." }),
      ))),
  );
  view.replaceChildren(body);
}

function userMessageCard(message) {
  const unread = !message.read_at;
  const questions = message.questions || [];
  const hasQuestions = questions.length > 0;
  const isAnswered = message.answers !== null && message.answers !== undefined;
  const bodyChildren = [h("div", { class: "markdown note-body" }, renderMarkdown(message.body))];
  if (hasQuestions) {
    bodyChildren.push(
      isAnswered
        ? userMessageAnswerSummary(message)
        : userMessageQuestionForm(message),
    );
  }
  const actions = [];
  if (!isAnswered) {
    actions.push(
      hasQuestions
        ? button("Submit answers", () => submitUserMessageAnswers(message), "btn small", state.actionBusy)
        : null,
    );
    if (unread) {
      actions.push(
        button("Mark read", () => markUserMessageRead(message), "btn small ghost", state.actionBusy),
      );
    }
  }
  return h("article", { class: "task-card", "data-message-id": message.id },
    h("div", { class: "task-head" },
      h("div", { class: "task-main" },
        h("div", { class: "task-title", text: message.title }),
        h("div", { class: "task-meta" },
          h("span", { class: `chip${unread ? " env" : ""}`, text: unread ? "unread" : "read" }),
          ...(hasQuestions
            ? [h("span", { class: "chip", text: isAnswered ? "answered" : `${questions.length} question${questions.length === 1 ? "" : "s"}` })]
            : []),
          ...(message.run_id
            ? [h("span", { class: "mono dim", title: message.run_id, text: `run ${short(message.run_id, 18)}` })]
            : []),
          ...(message.task_id
            ? [h("span", { class: "mono dim", title: message.task_id, text: short(message.task_id, 18) })]
            : []),
        ),
      ),
      h("div", { class: "task-when dim", text: fmtTime(message.created_at) }),
    ),
    h("div", { class: "task-body" },
      ...bodyChildren,
      actions.length ? h("div", { class: "actions" }, ...actions) : null,
    ),
  );
}

/* The answer form for a message with questions: each question gets preset
   choices (when provided) plus a free-text field for the user's own answer. */
function userMessageQuestionForm(message) {
  const blocks = (message.questions || []).map((question) => {
    const name = `umsg-${message.id}-${question.id}`;
    const hasOptions = (question.options || []).length > 0;
    const children = [h("div", { class: "umsg-question-text", text: question.question })];
    if (hasOptions) {
      children.push(
        h("div", { class: "umsg-option-list" },
          ...question.options.map((option) =>
            h("label", { class: "check" },
              h("input", { type: "radio", name, value: option }),
              h("span", { text: option }),
            ),
          ),
        ),
      );
    }
    children.push(
      h("input", {
        type: "text",
        class: "umsg-custom-answer",
        placeholder: hasOptions ? "Or type your own answer" : "Your answer",
        "data-question-id": question.id,
      }),
    );
    return h("div", { class: "field umsg-question", "data-question-id": question.id }, ...children);
  });
  return h("div", { class: "umsg-question-form" }, ...blocks);
}

/* Read-only summary of the answers a user already gave. */
function userMessageAnswerSummary(message) {
  const answers = message.answers || {};
  const rows = (message.questions || []).map((question) =>
    h("div", { class: "umsg-answer-row" },
      h("div", { class: "umsg-answer-q", text: question.question }),
      h("div", { class: "umsg-answer-a", text: answers[question.id] || "(no answer)" }),
    ),
  );
  return h("div", { class: "umsg-answer-summary" }, ...rows);
}

/* Collect the answers from the message card's form and POST them. A question
   is answered by picking a preset or typing a custom answer; unanswered
   questions are skipped. At least one answer is required. */
async function submitUserMessageAnswers(message) {
  if (state.actionBusy) {
    toast("Another action is still running");
    return;
  }
  const card = document.querySelector(`[data-message-id="${CSS.escape(message.id)}"]`);
  if (!card) {
    toast("Message card not found", true);
    return;
  }
  const answers = {};
  for (const question of message.questions || []) {
    const block = card.querySelector(`.umsg-question[data-question-id="${CSS.escape(question.id)}"]`);
    if (!block) continue;
    let answer = "";
    const selected = block.querySelector(`input[name="umsg-${message.id}-${question.id}"]:checked`);
    if (selected) {
      answer = selected.value;
    } else {
      const custom = block.querySelector(".umsg-custom-answer");
      if (custom && custom.value.trim()) answer = custom.value.trim();
    }
    if (answer) answers[question.id] = answer;
  }
  if (Object.keys(answers).length === 0) {
    toast("Pick an answer or type one for at least one question", true);
    return;
  }
  state.actionBusy = true;
  let ok = false;
  try {
    await api(`/api/v1/ui/user-messages/${encodeURIComponent(message.id)}/answer`, {
      method: "POST",
      body: JSON.stringify({ answers }),
    });
    ok = true;
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.actionBusy = false;
  }
  if (ok) await refresh({ silent: true });
}

async function markUserMessageRead(message) {
  if (state.actionBusy) {
    toast("Another action is still running");
    return;
  }
  state.actionBusy = true;
  let ok = false;
  try {
    await api(`/api/v1/ui/user-messages/${encodeURIComponent(message.id)}/read`, { method: "POST" });
    ok = true;
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.actionBusy = false;
  }
  if (ok) await refresh({ silent: true });
}

/* One diff block per changed Nix file, compared against the last approved
   devshell revision — the same presentation the playbook proposals use. */
function devshellDiff(diffFiles) {
  const rows = [];
  for (const file of diffFiles || []) {
    rows.push(h("div", { class: "diff-hunk", text: file.path }));
    for (const row of diffPlaybook(file.before ?? "", file.after ?? "")) {
      rows.push(diffRowNode(row));
    }
  }
  if (!rows.length) {
    rows.push(h("div", { class: "diff-hunk", text: "No file changes since the approved revision" }));
  }
  return h("div", { class: "playbook-diff" }, ...rows);
}

function devshellApprovalCard(devshell) {
  const failed = devshell.status === "failed";
  return h("article", { class: "task-card" },
    h("div", { class: "task-head" },
      h("div", { class: "task-main" },
        h("div", { class: "task-title", text: "Environment approval" }),
        h("div", { class: "task-meta" },
          h("span", { class: "chip env", text: failed ? "capture failed" : "pending approval" }),
          h("span", { class: "mono dim", title: devshell.source_hash, text: short(devshell.source_hash, 18) }),
          h("span", { class: "dim", text: `base ${short(devshell.source_sha, 12)}` }),
        ),
      ),
      h("div", { class: "task-when dim", text: fmtTime(devshell.requested_at) }),
    ),
    h("div", { class: "task-body" },
      h("div", { class: `task-status ${failed ? "bad" : "warn"}` },
        h("strong", { text: failed ? "Devshell capture failed" : "Repository devshell awaiting approval" }),
        h("span", {
          text: failed
            ? "The environment capture errored. Retry the approval to rebuild it, or reject to keep the fallback package environment."
            : "New or changed Nix files were detected at the run's base commit. Approve to capture and use this environment, or reject to keep the fallback package environment.",
        }),
      ),
      devshell.error
        ? h("div", { class: "task-status bad", text: devshell.error })
        : null,
      devshellDiff(devshell.diff_files),
      h("div", { class: "actions" },
        isAdmin()
          ? button(failed ? "Retry approval" : "Approve revision", () => decideDevshellApproval(devshell, true), "btn small orange", state.actionBusy)
          : null,
        isAdmin()
          ? button("Reject", () => decideDevshellApproval(devshell, false), "btn small danger", state.actionBusy)
          : null,
        isAdmin() ? null : h("span", { class: "dim", text: "Repository devshell approval requires an administrator." }),
      ),
    ),
  );
}

async function decideDevshellApproval(devshell, approve) {
  if (state.actionBusy) {
    toast("Another action is still running");
    return;
  }
  if (approve && !confirm(
    `Approve repository devshell revision ${short(devshell.source_hash, 16)}?\n\n`
    + `Kongchi will evaluate the repository flake from base commit ${short(devshell.source_sha, 16)} on the host and capture its environment. This can run repository-provided shell hooks.`,
  )) return;
  state.actionBusy = true;
  let ok = false;
  try {
    await api("/api/v1/devshells", {
      method: "POST",
      body: JSON.stringify({
        repo: devshell.repo,
        source_hash: devshell.source_hash,
        approve,
      }),
    });
    toast(approve ? "Devshell approved and captured" : "Devshell revision rejected");
    ok = true;
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.actionBusy = false;
  }
  if (ok) await refresh({ silent: true });
}

function depApprovalCard(approval) {
  const diff = approval.diff || {};
  const manifests = diff.manifests || [];
  return h("article", { class: "task-card" },
    h("div", { class: "task-head" },
      h("div", { class: "task-main" },
        h("div", { class: "task-title", text: "Dependency approval" }),
        h("div", { class: "task-meta" },
          h("span", { class: "chip env", text: "pending approval" }),
          h("span", { class: "mono dim", title: approval.source_hash, text: short(approval.source_hash, 18) }),
          h("span", { class: "dim", text: `base ${short(approval.source_sha, 12)}` }),
        ),
      ),
      h("div", { class: "task-when dim", text: fmtTime(approval.requested_at) }),
    ),
    h("div", { class: "task-body" },
      h("div", { class: "task-status warn" },
        h("strong", { text: "Dependency changes awaiting approval" }),
        h("span", { text: "A changeset declares new, changed, or removed dependencies. Approve to let verification fetch them, or reject to revise the dependency set." }),
      ),
      ...manifests.map(depManifestChanges),
      h("div", { class: "actions" },
        isAdmin()
          ? button("Approve", () => decideDepApproval(approval, true), "btn small orange", state.actionBusy)
          : null,
        isAdmin()
          ? button("Reject", () => decideDepApproval(approval, false), "btn small danger", state.actionBusy)
          : null,
        isAdmin() ? null : h("span", { class: "dim", text: "Dependency approval requires an administrator." }),
      ),
    ),
  );
}

function depManifestChanges(manifest) {
  const chips = [];
  for (const dep of manifest.added || []) {
    chips.push(h("span", { class: "chip", text: `+ ${dep.name}${dep.version ? ` ${dep.version}` : ""}` }));
  }
  for (const change of manifest.changed || []) {
    chips.push(h("span", { class: "chip", text: `~ ${change.name}: ${change.from ?? "none"} → ${change.to ?? "any"}` }));
  }
  for (const dep of manifest.removed || []) {
    chips.push(h("span", { class: "chip", text: `- ${dep.name}` }));
  }
  return h("div", { class: "task-status" },
    h("strong", { class: "mono", text: manifest.manifest }),
    chips.length
      ? h("div", { class: "chip-row" }, ...chips)
      : h("span", { class: "dim", text: "no declared changes" }),
  );
}

async function decideDepApproval(approval, approve) {
  if (state.actionBusy) {
    toast("Another action is still running");
    return;
  }
  if (approve && !confirm(
    `Approve dependency changes ${short(approval.source_hash, 16)}?\n\n`
    + `Kongchi will treat the declared dependencies as approved so verification can fetch them.`,
  )) return;
  state.actionBusy = true;
  let ok = false;
  try {
    await api("/api/v1/dep-approvals", {
      method: "POST",
      body: JSON.stringify({
        repo: approval.repo,
        source_hash: approval.source_hash,
        approve,
      }),
    });
    toast(approve ? "Dependency changes approved" : "Dependency changes rejected");
    ok = true;
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.actionBusy = false;
  }
  if (ok) await refresh({ silent: true });
}

function nextStep(stateName) {
  return {
    draft: "Not queued. Queue it to start, or cancel it so the run can land.",
    changes_requested: "The reviewer requested changes. Retry the implementer, or cancel the task.",
    blocked: "A decision is needed. Resolve the cause, then retry or cancel.",
    needs_rework: "Retries ran out before the task passed. Retry the implementer, or cancel the task.",
    submitted: "Submitted. Verification and review run automatically.",
    reviewing: "A reviewer is working on this change.",
    approved: "Approved. Merge it into the run branch.",
    merging: "The merge gate is running integration checks on the merged tree. The run branch updates when they pass.",
    awaiting_human_merge: "The reviewer raised no actionable in-scope change. Merge it, or cancel the task.",
    review_error: "The reviewer did not produce a usable review after one correction. Retry the review, or cancel the task.",
    merged: "Merged into the run branch.",
    ready: "Ready for the scheduler.",
    running: "An agent is working on this task.",
  }[stateName] || "";
}

// The scheduler stores the raw tail of a failed check as the dispatch reason
// (e.g. an auto-merge whose post-merge integration checks failed). The inbox
// card must stay readable on a phone, so summarize it to one line; the full
// text remains in the task details view.
function mergeFailureHint(reason) {
  const text = String(reason ?? "").trim();
  if (!text) return "Merge or cancel.";
  const commands = [...new Set(
    [...text.matchAll(/`([^`\n]+)`\s+exited\s+[1-9]\d*/g)].map((match) => match[1]),
  )];
  if (commands.length) {
    const list = commands.length <= 2
      ? commands.join(" and ")
      : `${commands.slice(0, 2).join(", ")} (+${commands.length - 2} more)`;
    return `Auto-merge rolled back — ${list} failed on the merged tree. Fix them, then merge.`;
  }
  const firstLine = text.split("\n").map((line) => line.trim()).find(Boolean) || text;
  return firstLine.length > 140 ? `${firstLine.slice(0, 140)}…` : firstLine;
}

function taskCard(item) {
  const task = item.task;
  const review = item.latest_review;
  const changeset = item.changeset;
  const attachments = item.attachments || [];
  const queuePosition = Number(item.build_queue_position) || 0;
  const reviewerActive = Boolean(item.reviewer_active);
  const mergeConflict = item.merge_conflict;
  const reviewMatchesHead = Boolean(review && changeset && review.head_sha === changeset.head_sha);
  const currentReview = reviewMatchesHead ? review : null;
  const approved = currentReview?.verdict === "approve";
  const verified = ["passed", "unverified"].includes(item.verification);
  const canQueue = task.state === "draft";
  const canRetry = ["changes_requested", "blocked", "needs_rework"].includes(task.state);
  const canRetryReview = Boolean(changeset) && ["changes_requested", "blocked", "review_error"].includes(task.state) && !mergeConflict;
  const canApprove = !mergeConflict && Boolean(changeset) && verified && !approved && !reviewerActive && !["merged", "cancelled"].includes(task.state);
  const canMerge = !mergeConflict && Boolean(changeset)
    && (approved || ["approved", "awaiting_human_merge"].includes(task.state))
    && task.state !== "merged";
  const canCancel = !["merged", "cancelled"].includes(task.state);
  const canEdit = !["merged", "cancelled"].includes(task.state)
    && !TASK_READONLY_ROLES.has(String(task.role || "").toLowerCase());
  const busy = state.actionBusy;

  const status = mergeConflict
    ? mergeConflict.status === "manual"
      ? { tone: "bad", title: "Merge conflict — manual resolution required", hint: "The resolver failed or was cancelled." }
      : { tone: "warn", title: "Merge conflict — resolver is working", hint: "No action needed." }
    : reviewerActive && task.state === "reviewing"
    ? { tone: "info", title: "Reviewer is reviewing the current change", hint: "No action needed." }
    : task.state === "submitted" && item.verification === "pending"
      ? queuePosition
        ? { tone: "info", title: `Verification queued — position ${queuePosition}`, hint: "Waiting for a free build slot." }
        : item.verification_started
          ? { tone: "info", title: "Verification is running", hint: "No action needed." }
          : { tone: "info", title: "Verification queued", hint: "Waiting for a free verifier slot." }
      : item.verification === "unverified" && ["submitted", "reviewing", "approved"].includes(task.state)
        ? { tone: "warn", title: "Unverified change set", hint: "No checks ran. Review may continue; merging requires a human decision." }
      : task.state === "submitted"
        ? { tone: "info", title: "Waiting for the reviewer to start", hint: "No action needed." }
        : task.state === "reviewing"
          ? { tone: "warn", title: "Review is in progress", hint: "No reviewer session is active right now." }
          : task.state === "changes_requested"
            ? { tone: "warn", title: "Changes requested", hint: "Retry the implementer or cancel." }
            : task.state === "needs_rework"
              ? { tone: "warn", title: "Needs rework", hint: "Retries ran out. Retry the implementer, or cancel." }
            : task.state === "awaiting_human_merge"
              ? item.dispatch_reason?.startsWith("merge_failed:")
                ? { tone: "warn", title: "Auto-merge failed", hint: mergeFailureHint(item.dispatch_reason) }
                : { tone: "warn", title: "Awaiting human merge", hint: "Review raised no actionable in-scope finding. Merge or cancel." }
              : task.state === "review_error"
                ? { tone: "bad", title: "Review failed", hint: "The reviewer did not produce a usable verdict. Retry the review or cancel." }
                : task.state === "blocked"
                  ? { tone: "bad", title: "Task blocked", hint: "Resolve the cause, retry, or cancel." }
                  : task.state === "draft"
                ? { tone: "warn", title: "Draft task", hint: "Queue it to start, or cancel it so the run can land." }
                : task.state === "approved"
                  ? { tone: "good", title: "Approved", hint: state.autoMerge ? "Merging automatically." : "Ready to merge." }
                  : { tone: "info", title: task.state, hint: nextStep(task.state) };

  const primary = canQueue
    ? button("Queue task", (event) => taskAction(task.id, "queue", null, event.currentTarget), "btn orange", busy)
    : canRetry
      ? button("Retry", (event) => taskAction(task.id, "retry", null, event.currentTarget), "btn orange", busy)
      : canMerge
        ? button("Merge", (event) => taskAction(task.id, "merge", null, event.currentTarget), "btn orange", busy)
        : h("span", { class: "dim", text: status.hint });

  const reviewBody = currentReview
    ? h("details", { class: "review" },
      h("summary", {}, `Review for current head — ${currentReview.verdict}`),
      h("div", { class: "review-note markdown" }, renderMarkdown(currentReview.notes || "(no notes)")),
    )
    : review
      ? h("details", { class: "review stale" },
        h("summary", {}, `Previous review (old head) — ${review.verdict}`),
        h("div", { class: "review-note markdown" }, renderMarkdown(review.notes || "(no notes)")),
      )
      : h("div", { class: "dim", text: reviewerActive ? "No review for the current head yet." : "No review yet." });

  const manualOverride = canApprove && ["submitted", "reviewing"].includes(task.state)
    ? h("details", { class: "override" },
      h("summary", {}, "Manual override"),
      h("p", { class: "dim", text: "Approve the current head without waiting for the reviewer." }),
      button(
        "Approve current head",
        (event) => taskAction(task.id, "approve", changeset.head_sha, event.currentTarget),
        "btn small",
        busy,
      ),
    )
    : null;

  return h("article", { class: "task-card" },
    h("div", { class: "task-head" },
      h("div", { class: "task-main" },
        h("div", { class: "task-title", title: task.title }, task.title),
        h("div", { class: "task-meta" },
          chip(task.state),
          item.pending_devshell
            ? h("span", { class: "chip env", title: "This task's repository has a devshell revision awaiting approval — see the inbox.", text: "env approval" })
            : null,
          h("span", { text: task.role }),
          h("span", { text: fmtUSD(task.spent_usd) }),
          changeset
            ? h("span", {
              class: "dim",
              text: item.verification === "pending" && queuePosition
                ? `verify queued #${queuePosition}`
                : `verify ${item.verification || "pending"}`,
            })
            : null,
          h("span", { class: "mono", title: task.id, text: short(task.id, 18) }),
        ),
      ),
      h("div", { class: "task-when dim", text: fmtTime(task.updated_at) }),
    ),
    h("div", { class: "task-body" },
      h("div", { class: `task-status ${status.tone}` },
        h("strong", { text: status.title }),
        h("span", { text: status.hint }),
      ),
      reviewBody,
      mergeConflict
        ? h("div", { class: "files", title: (mergeConflict.files || []).join("\n") },
          `conflict files: ${(mergeConflict.files || []).join(", ")}`)
        : null,
      (item.files || []).length
        ? h("div", { class: "files", title: (item.files || []).join("\n") },
          `owns: ${short((item.files || []).join(", "), 120)}`)
        : null,
      changeset
        ? h("div", { class: "files" },
          h("span", { class: "dim", text: `head ${short(changeset.head_sha, 10)} ·` }),
          ...(changeset.files || []).map((file) => h("button", {
            class: "file-link",
            type: "button",
            title: file,
            onclick: () => openGitDiff("task", task.id, file, task.title),
          }, file)),
        )
        : null,
      attachments.length
        ? h("div", { class: "task-images" },
          ...attachments.map((attachment) => isDataImageUrl(attachment.data)
            ? h("a", { href: attachment.data, target: "_blank", rel: "noreferrer" },
                h("img", { src: attachment.data, alt: attachment.name, title: attachment.name }),
              )
            : h("span", { class: "chip", text: attachment.name || "attachment" })),
        )
        : null,
      h("div", { class: "actions" },
        primary,
        button("Details", () => openTaskDetails(task.id), "btn small ghost"),
        canCancel ? button("Nudge", () => openNudge(task), "btn small ghost", busy) : null,
        changeset ? button("View diff", () => openGitDiff("task", task.id, null, task.title), "btn small ghost") : null,
        canEdit ? button("Edit", () => openTaskEditor(task.id), "btn small ghost", busy) : null,
        canRetryReview ? button("Retry review", (event) => taskAction(task.id, "retry-review", null, event.currentTarget), "btn small", busy) : null,
        manualOverride,
        canCancel ? button("Cancel", (event) => taskAction(task.id, "cancel", null, event.currentTarget), "btn small danger", busy) : null,
      ),
    ),
  );
}

async function taskAction(taskId, action, head, buttonNode) {
  if (state.actionBusy) {
    toast("Another action is still running");
    return;
  }
  if (action === "cancel" && !confirm("Cancel this task? The scheduler will stop working on it.")) return;
  const original = buttonNode?.textContent;
  state.actionBusy = true;
  let ok = false;
  if (buttonNode) {
    buttonNode.disabled = true;
    buttonNode.textContent = "Working…";
  }
  try {
    if (action === "queue" || action === "retry") {
      await api(`/api/v1/tasks/${taskId}`, { method: "PATCH", body: JSON.stringify({ state: "ready" }) });
      toast(action === "queue" ? "Task queued" : "Task queued for retry");
    } else if (action === "retry-review") {
      await api(`/api/v1/tasks/${taskId}/review/retry`, { method: "POST" });
      toast("Review queued");
    } else if (action === "cancel") {
      await api(`/api/v1/tasks/${taskId}`, { method: "PATCH", body: JSON.stringify({ state: "cancelled" }) });
      toast("Task cancelled");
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
      if (action === "approve-merge") {
        await api(`/api/v1/tasks/${taskId}/merge`, { method: "POST" });
        toast("Approved; merge started");
      } else {
        toast("Approved");
      }
    } else if (action === "merge") {
      await api(`/api/v1/tasks/${taskId}/merge`, { method: "POST" });
      toast("Merge started; integration checks run in the background");
    }
    ok = true;
  } catch (error) {
    toast(error.message, true);
    if (buttonNode) {
      buttonNode.disabled = false;
      buttonNode.textContent = original;
    }
  } finally {
    state.actionBusy = false;
  }
  if (ok) await refresh({ silent: true });
}

/* ----------------------------------------------------------------- agents */

const SVG_NS = "http://www.w3.org/2000/svg";

function svgEl(tag, attrs = {}, text = null) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === undefined || value === null || value === false) continue;
    node.setAttribute(key, value);
  }
  if (text !== null) node.textContent = text;
  return node;
}

const OPERATOR_NODE = "__operator__";

function renderAgentGraph(sessions, messages, operatorMessages = [], operator = null) {
  const nodes = new Map();
  const ensure = (taskId, role, title, taskState, active = false, sessionItem = null) => {
    if (!taskId) return null;
    let node = nodes.get(taskId);
    if (!node) {
      node = { id: taskId, role, title, state: taskState, active: false, sessionItem: null };
      nodes.set(taskId, node);
    }
    node.active = node.active || active;
    if (taskState) node.state = taskState;
    if (role) node.role = role;
    if (title) node.title = title;
    if (sessionItem && sessionItem.session.state === "running") node.sessionItem = sessionItem;
    return node;
  };

  if (operator?.repo) {
    nodes.set(OPERATOR_NODE, {
      id: OPERATOR_NODE,
      role: "operator",
      title: `operator — ${repoName(operator.repo)}`,
      state: operator.state,
      active: operator.state === "running",
      operator: true,
      unread: operator.unread || 0,
      sessionItem: operator.session_id
        ? {
          session: {
            session_id: operator.session_id,
            role: "kongchi-operator",
            state: operator.state,
            task_id: OPERATOR_NODE,
            created_at: null,
            host: null,
          },
          task: null,
          run: { repo: operator.repo, goal: null },
          activity: operator.activity,
        }
        : null,
    });
  }

  const reviewEdges = [];
  for (const item of sessions) {
    if (!["starting", "running"].includes(item.session.state)) continue;
    const task = item.task;
    const taskNode = ensure(
      item.session.task_id,
      item.session.role || task?.role,
      task?.title || item.session.task_id,
      task?.state,
      true,
      item,
    );
    const role = String(item.session.role || task?.role || "").toLowerCase();
    if (role === "reviewer" || role === "kongchi-reviewer") {
      const nodeId = `review:${item.session.session_id}`;
      nodes.set(nodeId, {
        id: nodeId,
        role: "reviewer",
        title: `review — ${task?.title || task?.id || item.session.task_id}`,
        state: item.session.state,
        active: true,
        reviewer: true,
        sessionItem: item,
      });
      if (taskNode) {
        reviewEdges.push({
          from: taskNode.id,
          to: nodeId,
          created: item.session.created_at,
        });
      }
    }
  }

  const edges = new Map();
  const addEdge = (from, to, kind, id, created) => {
    if (!from || !to || from === to) return;
    const key = `${from}->${to}`;
    let edge = edges.get(key);
    if (!edge) {
      edge = { from, to, count: 0, kinds: new Set(), ids: [], latest: created };
      edges.set(key, edge);
    }
    edge.count += 1;
    edge.kinds.add(kind);
    edge.ids.push(id);
    if (String(created) > String(edge.latest)) edge.latest = created;
  };
  for (const edge of reviewEdges) {
    addEdge(edge.from, edge.to, "review", `review:${edge.to}`, edge.created);
  }
  for (const message of messages) {
    const from = message.from_operator ? OPERATOR_NODE : message.from?.task_id;
    ensure(message.to?.task_id, message.to?.role, message.to?.title);
    if (from !== OPERATOR_NODE) {
      ensure(message.from?.task_id, message.from?.role, message.from?.title);
    }
    addEdge(from, message.to?.task_id, message.kind, message.id, message.created_at);
  }
  for (const message of operatorMessages) {
    ensure(message.task_id, message.task?.role, message.task?.title);
    addEdge(message.task_id, OPERATOR_NODE, message.kind, message.id, message.created_at);
  }

  const scope = state.repo || "*";
  const previous = state.graphSeen;
  const baseline = previous && previous.scope === scope ? previous.ids : null;
  const seenNow = new Set([
    ...messages.map((message) => message.id),
    ...operatorMessages.map((message) => message.id),
  ]);
  state.graphSeen = { scope, ids: seenNow };

  const list = [...nodes.values()];
  const width = 920;
  const height = 360;
  const cx = width / 2;
  const cy = height / 2;
  const rx = Math.max(150, Math.min(330, 80 + list.length * 40));
  const ry = Math.max(100, Math.min(135, 50 + list.length * 16));
  const operatorNode = list.find((node) => node.operator);
  const positioned = operatorNode ? list.filter((node) => !node.operator) : list;
  if (operatorNode) {
    operatorNode.x = cx;
    operatorNode.y = cy;
  }
  positioned.forEach((node, index) => {
    if (!operatorNode && positioned.length === 1) {
      node.x = cx;
      node.y = cy;
    } else if (positioned.length === 1) {
      node.x = cx + 230;
      node.y = cy;
    } else if (!operatorNode && positioned.length === 2) {
      node.x = cx + (index === 0 ? -220 : 220);
      node.y = cy;
    } else {
      const angle = -Math.PI / 2 + (index * Math.PI * 2) / positioned.length;
      node.x = cx + rx * Math.cos(angle);
      node.y = cy + ry * Math.sin(angle);
    }
  });

  const graph = svgEl("svg", { viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": "Agent communication graph" });
  const defs = svgEl("defs");
  const marker = svgEl("marker", {
    id: "agent-arrow",
    viewBox: "0 0 10 10",
    refX: "9",
    refY: "5",
    markerWidth: "6",
    markerHeight: "6",
    orient: "auto-start-reverse",
  });
  marker.append(svgEl("path", { d: "M 0 0 L 10 5 L 0 10 z", fill: "#7a3200" }));
  defs.append(marker);
  graph.append(defs);

  for (const edge of edges.values()) {
    const from = nodes.get(edge.from);
    const to = nodes.get(edge.to);
    if (!from || !to) continue;
    const dx = to.x - from.x;
    const dy = to.y - from.y;
    const length = Math.hypot(dx, dy) || 1;
    const mx = (from.x + to.x) / 2 - (dy / length) * 22;
    const my = (from.y + to.y) / 2 + (dx / length) * 22;
    const pulse = baseline !== null && edge.ids.some((id) => !baseline.has(id));
    const line = svgEl("path", {
      d: `M ${from.x} ${from.y} Q ${mx} ${my} ${to.x} ${to.y}`,
      class: `graph-edge${pulse ? " pulse" : ""}`,
      "marker-end": "url(#agent-arrow)",
      "stroke-width": Math.min(4, 1 + edge.count * 0.5),
      "data-count": edge.count,
    });
    line.append(svgEl("title", {}, `${from.role} → ${to.role} · ${edge.count} message${edge.count === 1 ? "" : "s"} · ${[...edge.kinds].join(", ")}`));
    graph.append(line);
    graph.append(svgEl("text", {
      x: mx,
      y: my - 5,
      class: "graph-edge-label",
    }, String(edge.count)));
  }

  for (const node of list) {
    const group = svgEl("g", {
      class: `graph-node${node.active ? " active" : ""}${node.operator ? " operator" : ""}${node.reviewer ? " reviewer" : ""}`,
      tabindex: "0",
      role: "button",
      "aria-label": `${node.role || "agent"} ${node.title || node.id}`,
    });
    group.append(svgEl("circle", { cx: node.x, cy: node.y, r: node.operator ? 16 : node.active ? 14 : 10 }));
    const role = svgEl("text", { x: node.x, y: node.y + 26, class: "graph-role" }, node.role || "agent");
    const label = svgEl("text", { x: node.x, y: node.y + 40, class: "graph-label" }, short(node.title || node.id, 24));
    const tooltip = node.operator
      ? `operator · ${operator.unread || 0} unread · ${node.state}`
      : `${node.role || "agent"} · ${node.title || node.id} · ${node.state || "unknown"}`;
    group.append(role, label, svgEl("title", {}, tooltip));
    const open = (event) => {
      event.stopPropagation();
      showAgentCard(event.clientX ?? 200, event.clientY ?? 200, node);
    };
    group.addEventListener("click", open);
    group.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        const rect = group.getBoundingClientRect();
        showAgentCard(rect.left, rect.bottom, node);
      }
    });
    graph.append(group);
  }

  state.graphNodes = nodes;
  return h("div", { class: "agent-graph-wrap" },
    graph,
    h("div", { class: "graph-legend" },
      h("span", { class: "graph-legend-item" }, h("span", { class: "graph-dot active" }), "active agent"),
      h("span", { class: "graph-legend-item" }, h("span", { class: "graph-dot" }), "recent agent"),
      h("span", { class: "graph-legend-item" }, h("span", { class: "graph-line" }), "message link"),
      h("span", { class: "dim", text: `${list.length} agents · ${edges.size} links` }),
    ),
  );
}

function closeAgentCard() {
  state.agentPopover?.card?.remove();
  state.agentPopover = null;
}

function agentCardChildren(node) {
  const item = node.sessionItem;
  const session = item?.session;
  const task = item?.task;
  const run = item?.run;
  const activity = item?.activity;
  const action = !session
    ? h("div", { class: "dim", text: "No active session." })
    : activity?.kind === "tool"
      ? h("div", {},
        h("div", { class: "popover-action-head" },
          h("strong", { text: activity.name || "tool" }),
          chip(activity.status || "unknown"),
        ),
        activity.detail ? h("pre", { class: "popover-command", text: activity.detail }) : null,
      )
      : activity?.kind === "text"
        ? h("div", { class: "popover-text", text: activity.text })
        : h("div", { class: "dim", text: "Waiting for the next action." });

  if (node.operator) {
    return [
      h("div", { class: "popover-head" },
        h("div", {},
          h("strong", { text: "operator" }),
          h("div", { class: "dim", text: node.title }),
        ),
      ),
      h("div", { class: "popover-badges" },
        chip(session?.state || node.state || "not started"),
        chip(`${node.unread || 0} unread`),
      ),
      h("div", { class: "popover-section" },
        h("div", { class: "popover-label", text: "Current action · live" }),
        action,
      ),
      h("div", { class: "popover-grid" },
        popoverField("Repository", node.title.replace(/^operator — /, "")),
        popoverField("Session", session?.session_id || "not started"),
        popoverField("Unread", String(node.unread || 0)),
      ),
    ];
  }

  return [
    h("div", { class: "popover-head" },
      h("div", {},
        h("strong", { text: node.role || "agent" }),
        h("div", { class: "dim", text: node.title || node.id }),
      ),
    ),
    h("div", { class: "popover-badges" },
      chip(task?.state || node.state || "unknown"),
      session ? chip(session.state) : h("span", { class: "dim", text: "no active session" }),
    ),
    h("div", { class: "popover-section" },
      h("div", { class: "popover-label", text: "Current action · live" }),
      action,
    ),
    h("div", { class: "popover-grid" },
      popoverField("Task", task?.title || node.title || "—"),
      popoverField("Repository", run?.repo ? repoName(run.repo) : "—"),
      popoverField("Run goal", run?.goal || "—"),
      popoverField("Started", session ? fmtTime(session.created_at) : "—"),
      popoverField("Spend", task ? fmtUSD(task.spent_usd) : "—"),
      popoverField("Task ID", task?.id || node.id),
    ),
  ];
}

function showAgentCard(x, y, node) {
  if (state.agentPopover?.taskId === node.id) {
    closeAgentCard();
    return;
  }
  closeAgentCard();
  const card = h("aside", { class: "agent-popover" }, ...agentCardChildren(node));
  document.body.append(card);
  const width = 380;
  const left = Math.max(10, Math.min(x + 12, window.innerWidth - width - 12));
  const top = Math.max(10, Math.min(y + 12, window.innerHeight - card.offsetHeight - 12));
  card.style.left = `${left}px`;
  card.style.top = `${top}px`;
  state.agentPopover = { taskId: node.id, card };
  const outside = (event) => {
    if (card.contains(event.target)) return;
    closeAgentCard();
    document.removeEventListener("click", outside, true);
  };
  setTimeout(() => document.addEventListener("click", outside, true), 0);
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeAgentCard();
  }, { once: true });
}

function updateOpenAgentCard() {
  const open = state.agentPopover;
  if (!open) return;
  const node = state.graphNodes?.get(open.taskId);
  if (!node) {
    closeAgentCard();
    return;
  }
  open.card.replaceChildren(...agentCardChildren(node));
}

function popoverField(label, value) {
  return h("div", { class: "popover-field" },
    h("span", { class: "popover-label", text: label }),
    h("span", { text: value }),
  );
}

function agentsQuery() {
  return state.agentsAll
    ? `${repoQuery()}${repoQuery() ? "&" : "?"}all=1`
    : repoQuery();
}

async function renderAgents(seq) {
  const data = await api(`/api/v1/ui/agents${agentsQuery()}`);
  if (seq !== undefined && (seq !== state.refreshSeq || state.tab !== "agents")) return;
  renderAgentsData(data);
}

function renderAgentsData(data) {
  const SESSIONS_PER_PAGE = 20;
  const sessions = data.sessions || [];
  const messages = data.messages || [];
  const pipeline = data.pipeline || [];
  const operatorMessages = data.operator_messages || [];
  const operator = data.operator || null;
  const hasGraph = Boolean(operator?.repo)
    || sessions.some((item) => ["starting", "running"].includes(item.session.state))
    || messages.length > 0;
  const inReview = pipeline
    .filter((item) => ["submitted", "reviewing"].includes(item.state))
    .reduce((sum, item) => sum + (item.count || 0), 0);
  const pageCount = Math.max(1, Math.ceil(sessions.length / SESSIONS_PER_PAGE));
  state.agentPage = Math.min(Math.max(state.agentPage, 0), pageCount - 1);
  const pageStart = state.agentPage * SESSIONS_PER_PAGE;
  const pageSessions = sessions.slice(pageStart, pageStart + SESSIONS_PER_PAGE);
  const pageEnd = pageStart + pageSessions.length;
  const pager = pageCount > 1
    ? h("div", { class: "actions" },
      button("Prev", () => {
        state.agentPage = Math.max(0, state.agentPage - 1);
        renderAgentsData(data);
      }, "btn small", state.agentPage === 0),
      h("span", { class: "dim", text: `Page ${state.agentPage + 1} of ${pageCount}` }),
      button("Next", () => {
        state.agentPage = Math.min(pageCount - 1, state.agentPage + 1);
        renderAgentsData(data);
      }, "btn small", state.agentPage >= pageCount - 1),
    )
    : null;
  if (!hasGraph) state.graphNodes = new Map();
  view.replaceChildren(
    h("div", { class: "grid cols-4" },
      card("Active agents", data.active ?? 0, "starting or running", true),
      card("Agent messages", messages.length + operatorMessages.length, "recent exchanges"),
      card("Tasks", data.task_count ?? 0, "in selected scope"),
      card("In review", inReview, "submitted or reviewing"),
    ),
    section("Agent network",
      hasGraph
        ? renderAgentGraph(sessions, messages, operatorMessages, operator)
        : h("div", { class: "empty" },
          h("p", { text: state.agentsAll ? "No agent activity in this scope." : "No active agent sessions." }),
          h("p", { class: "dim", text: state.agentsAll
            ? "Agents appear here when sessions start or when they message each other."
            : "Idle history is hidden. Show all sessions to inspect completed work." }),
        ),
      h("div", { class: "actions" },
        button(state.agentsAll ? "Active only" : "Show all sessions", () => {
          state.agentsAll = !state.agentsAll;
          state.agentPage = 0;
          refresh();
        }, "btn small ghost"),
      ),
      state.agentsAll
        ? "Updates every 5 seconds · all recent sessions"
        : "Updates every 5 seconds · active sessions only",
    ),
    section("Agent sessions", table(
      ["Role", "Session state", "Task", "Task state", "Started", ""],
      pageSessions.map((item) => {
        const control = agentSessionControl(item);
        return [
          h("span", { class: "nowrap", title: item.session.role, text: item.session.role }),
          chip(item.session.state),
          h("span", { class: "truncate", title: item.task?.title || item.session.task_id, text: short(item.task?.title || item.session.task_id, 52) }),
          item.task ? chip(item.task.state) : h("span", { class: "dim", text: "—" }),
          fmtTime(item.session.created_at),
          h("div", { class: "actions" },
            button("Inspect", () => inspectSession(control), "btn small"),
            button("Context", () => inspectContext(control), "btn small ghost"),
            button("Transcript", () => inspectTranscript(control), "btn small ghost"),
            button("Stop", () => stopSession(control), "btn small danger",
              state.actionBusy || !["starting", "running"].includes(item.session.state)),
          ),
        ];
      }),
    ), pager, `${sessions.length} recent session${sessions.length === 1 ? "" : "s"}${pageCount > 1 ? ` · showing ${pageStart + 1}–${pageEnd}` : ""}`),
  );
  updateOpenAgentCard();
}

/* ------------------------------------------------------------------ usage */

const USAGE_WINDOWS = [
  ["", "All retained"],
  ["24h", "Last 24 hours"],
  ["7d", "Last 7 days"],
  ["30d", "Last 30 days"],
];

function usageSinceValue() {
  const ms = { "24h": 24 * 3600e3, "7d": 7 * 24 * 3600e3, "30d": 30 * 24 * 3600e3 }[state.usageSince];
  if (!ms) return "";
  if (!state.usageSinceAt) {
    state.usageSinceAt = new Date(Date.now() - ms).toISOString();
  }
  return state.usageSinceAt;
}

function restoreButton(kind, id) {
  return button("Restore", () => restoreArchive(kind, id), "btn small");
}

async function restoreArchive(kind, id) {
  try {
    await api("/api/v1/ui/archive", {
      method: "POST",
      body: JSON.stringify({ kind, id }),
    });
    toast(`Restored ${kind}`);
    state.usageReady = false;
    state.usageRendered = false;
    state.archiveData = null;
    state.archiveLoading = false;
    state.archiveSeq += 1;
    await refresh();
  } catch (error) {
    toast(error.message, true);
  }
}

async function loadArchive() {
  if (state.archiveLoading) return;
  const repo = state.repo;
  const generation = ++state.archiveSeq;
  state.archiveLoading = true;
  state.archiveError = null;
  state.usageRendered = false;
  if (state.tab === "usage") await refresh({ silent: true });
  try {
    const params = new URLSearchParams();
    if (repo) params.set("repo", repo);
    const data = await api(`/api/v1/ui/archive?${params.toString()}`);
    if (generation !== state.archiveSeq || repo !== state.repo) return;
    state.archiveData = data;
  } catch (error) {
    if (generation !== state.archiveSeq || repo !== state.repo) return;
    state.archiveError = error;
    state.archiveData = null;
  } finally {
    // Always clear the in-flight flag; a repo switch or a newer request may
    // have bumped archiveSeq, but the button must never stay stuck.
    state.archiveLoading = false;
    if (generation === state.archiveSeq) state.usageRendered = false;
  }
  if (state.tab === "usage") await refresh({ silent: true });
}

async function renderUsage(seq) {
  if (!state.usageReady) {
    state.usageRendered = false;
    view.replaceChildren(loadingView("Usage"));
  }
  const since = usageSinceValue();
  const params = new URLSearchParams();
  if (state.repo) params.set("repo", state.repo);
  if (since) params.set("since", since);
  try {
    const data = await api(`/api/v1/ui/usage?${params.toString()}`);
    if (seq !== undefined && (seq !== state.refreshSeq || state.tab !== "usage")) return;
    state.usageReady = true;
    const sameUsage = unchanged("usage", data);
    if (state.usageRendered && sameUsage) return;
    state.usageRendered = true;
    const telemetry = data.telemetry || {};
    const totals = telemetry.totals || {};
    const analytics = data.analytics || {};
    const windowSelect = h("select", {
      id: "usage-window",
      "aria-label": "Telemetry window",
      onchange: (event) => {
        state.usageSince = event.target.value;
        state.usageSinceAt = "";
        state.renderedTab = "";
        refresh();
      },
    }, ...USAGE_WINDOWS.map(([value, label]) =>
      h("option", { value, text: label, selected: state.usageSince === value })));
    const metric = (label, value, detail) => [
      h("span", { text: label }),
      h("span", { class: "num", text: String(value ?? 0) }),
      h("span", { class: "dim", text: detail || "—" }),
    ];
    const telemetryRows = [
      metric("Prompt input", totals.prompt_bytes ?? 0, `${totals.prompt_tokens_estimated ?? 0} estimated tokens`),
      metric("Task titles", totals.task_title_events ?? 0, `longest ${totals.task_title_max_length ?? 0} chars`),
      metric("Notes injected", totals.notes_injected ?? 0, `${totals.notes_bytes ?? 0} bytes`),
      metric("Notes by kind", `${totals.plan_notes ?? 0} plan · ${totals.spec_notes ?? 0} spec · ${totals.handoff_notes ?? 0} handoff`),
      metric("Scope waits", `${totals.scope_wait_ms ?? 0} ms`, `longest ${totals.scope_wait_max_ms ?? 0} ms`),
      metric("Abandoned spend", fmtUSD((totals.abandoned_micros_usd ?? 0) / 1e6), `database reconciliation ${fmtUSD(data.abandoned_spend_usd)}`),
      metric("Review churn",
        data.review_churn?.verdict_changes ?? totals.review_verdict_changes ?? 0,
        `${data.review_churn?.changes_requested_rounds ?? totals.review_changes_requested ?? 0} changes-requested rounds`),
      metric("Retained events", telemetry.retained_events ?? 0, "bounded store retention"),
    ];
    const runUsage = telemetry.runs || [];
    const runsTable = table(
      ["Repository", "Runs", "Tasks", "Spend"],
      (data.repos || []).map((repo) => [
        h("span", { class: "truncate", title: repo.repo, text: repo.repo }),
        h("span", { class: "num", text: repo.runs }),
        h("span", { class: "num", text: repo.tasks }),
        h("span", { class: "num", text: fmtUSD(repo.spend_usd) }),
      ]),
      "No runs recorded for this scope.",
    );
    const providerTable = table(
      ["Provider", "Requests", "Errors"],
      (data.broker?.by_provider || []).map((provider) => [
        h("strong", { text: provider.provider }),
        h("span", { class: "num", text: provider.requests }),
        h("span", { class: "num", text: provider.errors }),
      ]),
      "No broker traffic recorded.",
    );
    const archiveData = state.archiveData;
    const archiveCounts = archiveData?.counts || {};
    const archiveRows = archiveData
      ? [
          ...(archiveData.runs || []).map((entry) => [
            "Run",
            h("span", { class: "truncate", title: entry.run.goal, text: entry.run.goal }),
            h("span", { class: "dim", text: fmtTime(entry.archived_at) }),
            entry.restorable
              ? restoreButton("run", entry.run.id)
              : h("span", { class: "dim", text: "deleted" }),
          ]),
          ...(archiveData.tasks || []).map((entry) => [
            "Task",
            h("span", { class: "truncate", title: entry.task.title, text: entry.task.title }),
            h("span", { class: "dim", text: fmtTime(entry.archived_at) }),
            entry.direct
              ? restoreButton("task", entry.task.id)
              : h("span", { class: "dim", text: "via run" }),
          ]),
          ...(archiveData.usage_events || []).map((row) => [
            "Usage",
            h("span", { class: "truncate", title: `event ${row.event.id}`, text: `#${row.event.id} ${row.event.kind}` }),
            h("span", { class: "dim", text: row.direct ? fmtTime(row.event.archived_at) : "via run" }),
            row.direct
              ? restoreButton("usage", String(row.event.id))
              : h("span", { class: "dim", text: "via run" }),
          ]),
        ]
      : [];
    const archiveBody = state.archiveError
      ? h("div", { class: "empty" },
          h("p", { text: `Archive unavailable: ${state.archiveError.message || state.archiveError}` }),
          button("Retry archive", () => loadArchive(), "btn orange"))
      : archiveData
        ? table(["Kind", "Item", "Archived", ""], archiveRows,
            "No archived runs, tasks, or usage events.")
        : h("div", { class: "empty" },
            h("p", { text: "Archive is loaded on demand so the 5s usage poll stays cheap." }),
            button(state.archiveLoading ? "Loading…" : "Load archive", () => loadArchive(), "btn small", state.archiveLoading));
    view.replaceChildren(
      h("div", { class: "view-toolbar" },
        h("label", { class: "dim", for: "usage-window", text: "Telemetry window" }),
        windowSelect,
        h("span", { class: "dim", text: since ? `since ${fmtTime(since)}` : "all retained events" }),
        button("Refresh", () => refresh(), "btn small"),
      ),
      h("div", { class: "grid cols-4" },
        card("Total spend", fmtUSD(data.total_spend_usd), state.repo ? "selected repository" : "all repositories", true),
        card("Prompts collected", `${totals.prompt_bytes ?? 0} B`, `${totals.prompt_tokens_estimated ?? 0} estimated tokens`),
        card("Scope waits", `${totals.scope_wait_ms ?? 0} ms`, `longest ${totals.scope_wait_max_ms ?? 0} ms`),
        card("Abandoned spend", fmtUSD((totals.abandoned_micros_usd ?? 0) / 1e6), `${telemetry.retained_events ?? 0} retained events`),
      ),
      section("Cost by repository", runsTable, null, `${data.runs ?? 0} runs · ${data.tasks ?? 0} tasks`),
      section("Telemetry", table(["Metric", "Value", "Detail"], telemetryRows, "No telemetry events retained yet."),
        null, "Counts and byte totals only · no prompt or note bodies"),
      section("Telemetry by run", table(
        ["Run", "Events", "Prompt bytes", "Scope wait", "Abandoned spend"],
        runUsage.map((item) => {
          const usage = item.usage || {};
          return [
            h("span", { class: "mono", text: item.run_id }),
            h("span", { class: "num", text: usage.events ?? 0 }),
            h("span", { class: "num", text: usage.prompt_bytes ?? 0 }),
            h("span", { class: "num", text: `${usage.scope_wait_ms ?? 0} ms` }),
            h("span", { class: "num", text: fmtUSD((usage.abandoned_micros_usd ?? 0) / 1e6) }),
          ];
        }),
        "No per-run telemetry yet.",
      ), null, `${runUsage.length} run${runUsage.length === 1 ? "" : "s"} with retained events`),
      section("Failed checks", table(
        ["Check", "Failures"],
        (analytics.failed_checks || []).map((row) => [
          h("span", { class: "mono truncate", title: row.name, text: row.name }),
          h("span", { class: "num", text: row.failures }),
        ]),
        "No check failures recorded in this window.",
      ), null, "Verification evidence with a non-zero exit"),
      section("Conflict-prone files", table(
        ["File", "Conflicts"],
        (analytics.conflict_files || []).map((row) => [
          h("span", { class: "mono truncate", title: row.file, text: row.file }),
          h("span", { class: "num", text: row.conflicts }),
        ]),
        "No merge conflicts recorded.",
      ), null, "Across all recorded merge conflicts"),
      section("Failure classes", table(
        ["Class", "Tasks", "Tripped"],
        (analytics.failure_classes || []).map((row) => [
          h("span", { class: "mono", text: row.class }),
          h("span", { class: "num", text: row.tasks }),
          h("span", { class: "num", text: row.tripped }),
        ]),
        "No circuit-breaker failures recorded.",
      ), null, "Circuit-breaker failure classes across tasks"),
      section("Abandoned spend by repo", table(
        ["Repo", "Spend"],
        (analytics.abandoned_by_repo || []).map((row) => [
          h("span", { class: "truncate", title: row.repo, text: row.repo }),
          h("span", { class: "num", text: fmtUSD(row.spend_usd) }),
        ]),
        "No abandoned spend recorded.",
      ), null, "Cancelled or blocked task spend"),
      section("Archive", archiveBody,
        button(state.archiveLoading ? "Loading…" : "Refresh archive", () => loadArchive(), "btn small", state.archiveLoading),
        `${archiveCounts.runs ?? 0} runs · ${archiveCounts.tasks ?? 0} tasks · ${archiveCounts.usage_events ?? 0} usage events${archiveData?.usage_truncated ? " · newest 200 usage events" : ""}`),
      section("Provider traffic", providerTable, null, "Recent requests recorded by the broker"),
    );
  } catch (error) {
    if (seq !== undefined && (seq !== state.refreshSeq || state.tab !== "usage")) return;
    state.usageReady = false;
    state.usageRendered = false;
    view.replaceChildren(errorView("Usage", error, () => refresh()));
  }
}

/* -------------------------------------------------------------- diagnostics */


const DIAG_BROKER_LIMITS = [25, 50, 100, 200];
const DIAG_SANDBOX_TIMEOUT_MS = 20000;
const TASK_TITLE_LIMIT = 200;
const TASK_FILES_LIMIT = 64;
const TASK_FILE_CHARS_LIMIT = 256;
const TASK_FILES_BYTES_LIMIT = 8192;
const TASK_BUDGET_MAX = 1000;
const TASK_PRIORITY_MAX = 100;
const TASK_EDIT_FIELDS = ["title", "budget", "priority", "files"];
const TASK_READONLY_ROLES = new Set(["architect", "reviewer", "redteam", "red-team"]);

const diag = {
  doctor: null, doctorError: "",
  info: null, infoError: "",
  config: null, configError: "",
  sandbox: null, sandboxError: "", sandboxBusy: false,
  broker: null, brokerError: "", brokerLimit: 50, brokerBusy: false, clearBusy: false,
  loading: false,
};
const hostConfigUi = { daemon_url: "", broker_url: "", doc: "", filename: "", error: "", fields: {}, busy: false };

const DIAG_SECRET_KEY = /(token|secret|password|credential|authorization|api[_-]?key)s?$/i;
const DIAG_ENV_KEY = /_env$|env_var$|_var$/i;
const DIAG_PLACEHOLDER_VALUE = /^(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\{\{env:[A-Za-z_][A-Za-z0-9_]*\}\}|\{env:[A-Za-z_][A-Za-z0-9_]*\}|env:[A-Za-z_][A-Za-z0-9_]*|\$[A-Za-z_][A-Za-z0-9_]*|[A-Z][A-Z0-9_]*)$/;
const DIAG_PLACEHOLDER_EMBEDDED = /\$\{[A-Za-z_][A-Za-z0-9_]*\}|\{\{?env:[A-Za-z_][A-Za-z0-9_]*\}?\}|env:[A-Za-z_][A-Za-z0-9_]*|\$[A-Za-z_][A-Za-z0-9_]*/;
const DIAG_BODY_KEY = /^(?:prompt|system|system_prompt|messages?|body|content|text|instructions?|notes?|spec|handoff|command|commands?)$/i;

function isPlaceholderValue(value) {
  if (typeof value !== "string") return false;
  const trimmed = value.trim();
  return DIAG_PLACEHOLDER_VALUE.test(trimmed) || DIAG_PLACEHOLDER_EMBEDDED.test(trimmed);
}

function redactText(text) {
  return String(text ?? "").replace(/\/\/[^/\s@]*@/g, "//[redacted]@");
}

function stripUrlUserinfo(value) {
  return String(value ?? "").replace(/^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)[^/\s@]*@/, "$1");
}

function redactTree(value, depth = 0) {
  if (depth > 12) return "[truncated]";
  if (Array.isArray(value)) return value.map((item) => redactTree(item, depth + 1));
  if (value && typeof value === "object") {
    const out = {};
    for (const [key, item] of Object.entries(value)) {
      if (DIAG_SECRET_KEY.test(key) && !DIAG_ENV_KEY.test(key) && !isPlaceholderValue(item)) out[key] = "[redacted]";
      else out[key] = redactTree(item, depth + 1);
    }
    return out;
  }
  return typeof value === "string" ? redactText(value) : value;
}

function redactBodyTree(value, depth = 0) {
  if (depth > 12) return "[truncated]";
  if (Array.isArray(value)) return value.map((item) => redactBodyTree(item, depth + 1));
  if (value && typeof value === "object") {
    const out = {};
    for (const [key, item] of Object.entries(value)) {
      if (DIAG_BODY_KEY.test(key) && typeof item !== "boolean" && typeof item !== "number") {
        out[key] = "[redacted]";
      } else {
        out[key] = redactBodyTree(item, depth + 1);
      }
    }
    return out;
  }
  return typeof value === "string" ? redactText(value) : value;
}

function redactedJson(value) {
  return redactText(JSON.stringify(redactTree(value), null, 2));
}

function redactHostDocumentText(text) {
  const raw = String(text ?? "");
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object") return JSON.stringify(redactTree(parsed), null, 2);
  } catch {
    // Not JSON; fall through to URL-userinfo redaction only.
  }
  return redactText(raw);
}

function diagErrorBlock(message, retry) {
  return h("div", { class: "empty" },
    h("p", { text: message || "Request failed." }),
    retry ? button("Retry", retry, "btn orange") : null,
  );
}

function diagRows(entries) {
  const visible = entries.filter(([, value]) => value !== undefined && value !== null && value !== "");
  return h("div", { class: "detail-block" },
    ...visible.map(([label, value]) => h("div", { class: "detail-row" },
      h("span", { class: "label", text: label }),
      h("span", { text: typeof value === "object" ? redactedJson(value) : redactText(String(value)) }),
    )),
  );
}

async function loadDiagnostics(seq) {
  if (diag.loading) return;
  diag.loading = true;
  renderDiagnosticsView();
  const results = await Promise.allSettled([
    api("/api/v1/diagnostics/doctor"),
    api("/api/v1/diagnostics/info"),
    api("/api/v1/diagnostics/config"),
    api(`/api/v1/diagnostics/broker/requests?limit=${diag.brokerLimit}${state.repo ? `&repo=${encodeURIComponent(state.repo)}` : ""}`),
  ]);
  diag.loading = false;
  if (seq !== undefined && (seq !== state.refreshSeq || state.tab !== "diagnostics")) return;
  const [doctor, info, config, broker] = results;
  if (doctor.status === "fulfilled") { diag.doctor = doctor.value; diag.doctorError = ""; } else diag.doctorError = doctor.reason?.message || String(doctor.reason);
  if (info.status === "fulfilled") { diag.info = info.value; diag.infoError = ""; } else diag.infoError = info.reason?.message || String(info.reason);
  if (config.status === "fulfilled") { diag.config = config.value; diag.configError = ""; } else diag.configError = config.reason?.message || String(config.reason);
  if (broker.status === "fulfilled") { diag.broker = broker.value; diag.brokerError = ""; } else diag.brokerError = broker.reason?.message || String(broker.reason);
  renderDiagnosticsView();
}

async function renderDiagnostics(seq) {
  if (seq !== undefined && (seq !== state.refreshSeq || state.tab !== "diagnostics")) return;
  await loadDiagnostics(seq);
}

async function loadBrokerHistory() {
  if (diag.brokerBusy) return;
  diag.brokerBusy = true;
  diag.brokerError = "";
  renderDiagnosticsView();
  try {
    diag.broker = await api(`/api/v1/diagnostics/broker/requests?limit=${diag.brokerLimit}${state.repo ? `&repo=${encodeURIComponent(state.repo)}` : ""}`);
  } catch (error) {
    diag.brokerError = error.message;
  } finally {
    diag.brokerBusy = false;
    renderDiagnosticsView();
  }
}

async function clearBrokerHistory() {
  if (diag.clearBusy || diag.brokerBusy) return;
  if (!confirm("Clear the broker request history?\n\nOnly the in-memory metadata ring is cleared; provider credentials are never stored in it.")) return;
  diag.clearBusy = true;
  renderDiagnosticsView();
  try {
    const result = await api(`/api/v1/diagnostics/broker/requests${repoQuery()}`, { method: "DELETE" });
    const cleared = Number(result?.cleared ?? 0);
    diag.broker = { ...(diag.broker || {}), requests: [], redacted: true, cleared };
    toast(`Cleared ${cleared} broker request${cleared === 1 ? "" : "s"}`);
  } catch (error) {
    toast(error.message, true);
  } finally {
    diag.clearBusy = false;
    renderDiagnosticsView();
  }
}

async function runSandboxProbe() {
  if (diag.sandboxBusy) return;
  diag.sandboxBusy = true;
  diag.sandboxError = "";
  renderDiagnosticsView();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), DIAG_SANDBOX_TIMEOUT_MS);
  try {
    diag.sandbox = await api("/api/v1/diagnostics/sandbox", { signal: controller.signal });
  } catch (error) {
    diag.sandbox = null;
    diag.sandboxError = error.name === "AbortError"
      ? `Sandbox probe timed out after ${DIAG_SANDBOX_TIMEOUT_MS / 1000}s.`
      : error.message;
  } finally {
    clearTimeout(timer);
    diag.sandboxBusy = false;
    renderDiagnosticsView();
  }
}

function agentSessionControl(item) {
  return {
    id: item.session.session_id || item.session.id,
    role: item.session.role,
    state: item.session.state,
    taskId: item.session.task_id,
    taskTitle: item.task?.title,
    repo: item.run?.repo,
    startedAt: item.session.created_at,
    lastActivity: item.session.ended_at,
    pid: null,
    raw: item,
  };
}

async function inspectSession(session) {
  const generation = openLoadingModal(`Session ${short(session.id, 18)}`);
  try {
    const data = await api(`/api/v1/agent-sessions/${encodeURIComponent(session.id)}${repoQuery()}`);
    if (generation !== modalGeneration || !$("modal").open) return;
    $("modal").close();
    const detail = data?.session || data || {};
    const task = data?.task || null;
    openInfoModal(`Session ${short(session.id, 18)}`, [
      diagRows([
        ["Session", detail.id || session.id],
        ["Role", detail.role || session.role],
        ["State", detail.state || session.state],
        ["Task", task?.title || detail.task_id || session.taskTitle],
        ["Task state", task?.state],
        ["Repository", detail.repo || session.repo],
        ["Started", fmtTime(detail.started_at || session.startedAt)],
        ["Last activity", fmtTime(detail.last_activity || session.lastActivity)],
        ["PID", detail.pid ?? detail.process_id ?? session.pid],
        ["Host", detail.host || detail.endpoint],
      ]),
      h("div", { class: "detail-section" },
        h("strong", { text: "Raw session (redacted)" }),
        h("pre", { class: "detail-pre", text: redactedJson(redactBodyTree(data)) }),
      ),
    ]);
  } catch (error) {
    if (generation === modalGeneration) {
      $("modal").close();
      toast(error.message, true);
    }
  }
}

async function inspectContext(session) {
  const generation = openLoadingModal(`Context ${short(session.id, 18)}`);
  try {
    const data = await api(`/api/v1/agent-sessions/${encodeURIComponent(session.id)}/context${repoQuery()}`);
    if (generation !== modalGeneration || !$("modal").open) return;
    $("modal").close();
    const context = data?.context || {};
    const sections = Array.isArray(context.sections) ? context.sections : [];
    const nodes = [
      diagRows([
        ["Session", data?.session?.id || session.id],
        ["Role", context.role || session.role],
        ["Task", data?.task?.title || context.task_id],
        ["Captured", fmtTime(context.created_at)],
        ["Prompt", `${context.bytes ?? 0} B · ~${context.estimated_tokens ?? 0} tokens`],
      ]),
      h("div", { class: "actions" },
        button("Copy full prompt", () => copyText(context.prompt || ""), "btn small"),
      ),
      sections.length
        ? h("div", { class: "context-sections" },
          ...sections.map((section, index) => h("details", { class: "context-section", open: index === 0 },
            h("summary", {},
              h("span", { text: section.label || section.kind || "Context" }),
              h("span", { class: "dim", text: ` · ${section.bytes ?? 0} B · ~${section.estimated_tokens ?? 0} tokens` }),
            ),
            h("div", { class: "context-section-body" },
              button("Copy section", () => copyText(section.text || ""), "btn small ghost"),
              h("pre", { class: "context-pre", text: section.text || "(empty)" }),
            ),
          )),
        )
        : h("div", { class: "empty", text: "No context sections recorded for this session." }),
    ];
    openInfoModal(`Context ${short(session.id, 18)}`, nodes);
  } catch (error) {
    if (generation === modalGeneration) {
      $("modal").close();
      toast(error.message, true);
    }
  }
}

function transcriptParts(message) {
  // OpenCode emits three message shapes: agent turns carry a typed
  // `content`/`parts` array, the opening prompt is a bare `text` string, and
  // status events ({id, outcome, time, type}) carry neither. Normalize all of
  // them to a parts list so the viewer never falls through to raw JSON.
  if (Array.isArray(message?.content)) return message.content;
  if (Array.isArray(message?.parts)) return message.parts;
  const text = typeof message?.text === "string" ? message.text
    : typeof message?.content === "string" ? message.content
    : "";
  return text.trim() ? [{ type: "text", text }] : [];
}

function transcriptMessageNode(message, index) {
  // Agent turns are labeled by `agent`; the opening prompt has no role field
  // and is just `text`; status events carry a `type`. Fall back in that order.
  const role = message?.agent || message?.role || message?.type
    || (typeof message?.text === "string" && message.text.trim() ? "user" : "message");
  const created = message?.time?.created ?? message?.created ?? message?.info?.time?.created;
  const parts = transcriptParts(message);
  const body = parts.length
    ? parts.map((part) => {
      const type = part?.type || "part";
      if (type === "tool_use" || type === "tool_call" || type === "tool") {
        const name = part.name || part.tool || part?.state?.title || "tool";
        const detail = part.input ?? part.args ?? part.state ?? part;
        return h("div", { class: "transcript-tool" },
          h("div", { class: "transcript-tool-head" },
            h("strong", { text: name }),
            part.status ? chip(part.status) : null,
          ),
          h("pre", { class: "context-pre", text: JSON.stringify(detail, null, 2) }),
        );
      }
      if (type === "tool_result" || type === "tool-result") {
        const output = part.output ?? part.result ?? part.content ?? part;
        return h("div", { class: "transcript-tool" },
          h("div", { class: "transcript-tool-head" }, h("strong", { text: "tool result" })),
          h("pre", { class: "context-pre", text: typeof output === "string" ? output : JSON.stringify(output, null, 2) }),
        );
      }
      // Any part carrying readable text (text, reasoning, …) renders as a
      // prose block; a non-generic type becomes a label so reasoning stays
      // distinguishable from the assistant's answer.
      if (typeof part?.text === "string" && part.text.trim()) {
        const label = type === "text" || type === "part" ? null : type;
        return label
          ? h("div", { class: "transcript-tool" },
              h("div", { class: "transcript-tool-head" }, h("strong", { text: label })),
              h("pre", { class: "context-pre", text: part.text }),
            )
          : h("pre", { class: "context-pre", text: part.text });
      }
      return h("pre", { class: "context-pre", text: JSON.stringify(part, null, 2) });
    })
    : [h("pre", { class: "context-pre", text: JSON.stringify(message, null, 2) })];
  return h("details", { class: "transcript-message", open: index === 0 },
    h("summary", {},
      h("strong", { text: role }),
      created ? h("span", { class: "dim", text: ` · ${fmtTime(created)}` }) : null,
    ),
    h("div", { class: "transcript-body" }, ...body),
  );
}

function transcriptView(messages) {
  const list = Array.isArray(messages?.data)
    ? messages.data
    : Array.isArray(messages)
      ? messages
      : Array.isArray(messages?.messages)
        ? messages.messages
        : [];
  if (!list.length) {
    return h("div", { class: "empty", text: "No transcript messages were captured." });
  }
  return h("div", { class: "transcript" }, ...list.map((message, index) => transcriptMessageNode(message, index)));
}

async function inspectTranscript(session) {
  const generation = openLoadingModal(`Transcript ${short(session.id, 18)}`);
  try {
    const data = await api(`/api/v1/agent-sessions/${encodeURIComponent(session.id)}/transcript${repoQuery()}`);
    if (generation !== modalGeneration || !$("modal").open) return;
    $("modal").close();
    const transcript = data?.transcript || {};
    openInfoModal(`Transcript ${short(session.id, 18)}`, [
      diagRows([
        ["Session", data?.session?.id || session.id],
        ["Role", transcript.role || session.role],
        ["Task", data?.task?.title || transcript.task_id],
        ["Captured", fmtTime(transcript.created_at)],
        ["Size", `${transcript.bytes ?? 0} B`],
      ]),
      h("div", { class: "actions" },
        button("Copy raw JSON", () => copyText(JSON.stringify(transcript.messages ?? {}, null, 2)), "btn small"),
      ),
      transcriptView(transcript.messages),
    ]);
  } catch (error) {
    if (generation !== modalGeneration) return;
    $("modal").close();
    if (error?.status === 404) {
      // A session that has not finished yet has no captured stream; show an
      // informative empty state instead of an error toast.
      openInfoModal(`Transcript ${short(session.id, 18)}`, [
        h("div", { class: "empty", text: "No transcript captured yet — it is recorded when the session completes or is stopped." }),
      ]);
    } else {
      toast(error.message, true);
    }
  }
}

async function stopSession(session) {
  if (state.actionBusy) return;
  if (!confirm(`Stop the ${session.role} session ${session.id}?\n\nKongchi terminates the agent process and leaves the task in a truthful state. Stopping an already stopped session is safe to repeat.`)) return;
  state.actionBusy = true;
  try {
    const result = await api(`/api/v1/agent-sessions/${encodeURIComponent(session.id)}/stop${repoQuery()}`, { method: "POST" });
    if (result?.already_stopped === true) toast("Session already stopped (already_stopped)");
    else toast(`Session stopped (${result?.state || "stopped"})`);
  } catch (error) {
    if (error?.code === "already_stopped" || /already[_ ]stopped/i.test(String(error?.code || error?.message || ""))) {
      toast("Session already stopped (already_stopped)");
    } else {
      toast(error.message, true);
    }
  } finally {
    state.actionBusy = false;
    await refresh();
  }
}

function hostDocumentText(data) {
  if (typeof data === "string") return data;
  if (!data || typeof data !== "object") return String(data ?? "");
  for (const key of ["document", "config", "content", "text", "host_config", "json"]) {
    const value = data[key];
    if (typeof value === "string") return value;
    if (value && typeof value === "object") return JSON.stringify(value, null, 2);
  }
  return JSON.stringify(data, null, 2);
}

function hostConfigFieldErrors(error) {
  const err = error?.payload?.error || {};
  const out = {};
  const add = (field, message) => {
    if (typeof field === "string" && message !== undefined && message !== null) out[field] = String(message);
  };
  if (err.field || err.message) add(err.field, err.message);
  if (Array.isArray(err.fields)) err.fields.forEach((item) => add(item.field, item.message || item.error || item));
  else if (err.fields && typeof err.fields === "object") Object.entries(err.fields).forEach(([field, message]) => add(field, message));
  if (Array.isArray(err.details)) err.details.forEach((item) => add(item.field, item.message));
  return out;
}

async function generateHostConfig() {
  if (hostConfigUi.busy) return;
  if (!state.repo) {
    toast("Select a repository first", true);
    return;
  }
  const daemonInput = ($("host-config-daemon")?.value ?? hostConfigUi.daemon_url).trim();
  const brokerInput = ($("host-config-broker")?.value ?? hostConfigUi.broker_url).trim();
  const daemon = stripUrlUserinfo(daemonInput).trim();
  const broker = stripUrlUserinfo(brokerInput).trim();
  hostConfigUi.daemon_url = daemon;
  hostConfigUi.broker_url = broker;
  const params = new URLSearchParams({ repo: state.repo });
  if (daemon) params.set("daemon_url", daemon);
  if (broker) params.set("broker_url", broker);
  hostConfigUi.busy = true;
  hostConfigUi.error = "";
  hostConfigUi.fields = {};
  renderDiagnosticsView();
  try {
    const data = await api(`/api/v1/host-config?${params.toString()}`);
    const documentText = redactHostDocumentText(hostDocumentText(data));
    if (!documentText.trim()) throw new Error("Host config response was empty");
    hostConfigUi.doc = documentText;
    hostConfigUi.filename = `kongchi-host-${repoName(state.repo)}.json`;
    toast("Host config generated");
  } catch (error) {
    hostConfigUi.error = error.message;
    hostConfigUi.fields = hostConfigFieldErrors(error);
  } finally {
    hostConfigUi.busy = false;
    renderDiagnosticsView();
  }
}

function downloadText(filename, text) {
  const blob = new Blob([text], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const anchor = h("a", { href: url, download: filename || "kongchi-host.json" });
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function doctorSection() {
  const refresh = () => loadDiagnostics();
  if (diag.doctorError) return section("Doctor", diagErrorBlock(diag.doctorError, refresh), button("Retry", refresh, "btn small"));
  if (!diag.doctor) {
    return section("Doctor", h("div", { class: "empty", text: diag.loading ? "Checking the daemon…" : "No diagnosis loaded." }), button("Check", refresh, "btn small", diag.loading));
  }
  const data = diag.doctor;
  const checks = Array.isArray(data.checks) ? data.checks : [];
  const failed = checks.filter((check) => check.status === "fail").length;
  const warned = checks.filter((check) => check.status === "warn").length;
  return section("Doctor",
    h("div", {},
      h("div", { class: "grid cols-4" },
        card("Overall", data.ok === false ? "attention needed" : "healthy", `${checks.length} check${checks.length === 1 ? "" : "s"}`, data.ok === false),
        card("Failures", String(failed), "status = fail", failed > 0),
        card("Warnings", String(warned), "status = warn"),
        card("Generated", fmtTime(data.generated_at), "bounded local probes"),
      ),
      table(["Check", "Status", "Detail", "Hint"], checks.map((check) => [
        h("strong", { text: check.name || "—" }),
        chip(check.status || "unknown"),
        check.detail || "—",
        check.hint || "—",
      ]), "No checks reported."),
      data.sandbox
        ? h("details", { class: "setup" },
          h("summary", { text: "Sandbox summary (redacted)" }),
          h("pre", { class: "detail-pre", text: redactedJson(data.sandbox) }),
        )
        : null,
    ),
    button(diag.loading ? "Refreshing…" : "Refresh", refresh, "btn small", diag.loading),
    `generated ${fmtTime(data.generated_at)}`,
  );
}

function infoSection() {
  const refresh = () => loadDiagnostics();
  if (diag.infoError) return section("Info", diagErrorBlock(diag.infoError, refresh), button("Retry", refresh, "btn small"));
  if (!diag.info) return section("Info", h("div", { class: "empty", text: diag.loading ? "Reading runtime info…" : "No runtime info loaded." }));
  const info = diag.info;
  const counts = info.counts || {};
  const scheduler = info.scheduler || {};
  const opencode = info.opencode || {};
  const broker = info.broker || {};
  const paths = info.paths || {};
  return section("Info",
    h("div", {},
      diagRows([
        ["Name", info.name],
        ["Version", info.version],
        ["PID", info.pid],
        ["Bind", info.bind],
        ["Generated", fmtTime(info.generated_at)],
        ["Config path", info.config?.path],
        ["Config exists", info.config?.exists === undefined ? undefined : String(info.config.exists)],
        ["Runs", counts.runs],
        ["Active tasks", counts.active_tasks],
        ["Active agents", counts.active_agents],
        ["Scheduler", scheduler.enabled === undefined ? undefined : `${scheduler.enabled ? "enabled" : "disabled"} · max ${scheduler.max_concurrent ?? "—"}`],
        ["OpenCode", opencode.external === undefined ? undefined : opencode.external ? "external" : "managed"],
        ["Managed host running", opencode.managed_host_running === undefined ? undefined : String(opencode.managed_host_running)],
        ["OpenCode min version", opencode.min_version],
        ["Broker", broker.enabled === undefined ? undefined : `${broker.enabled ? "enabled" : "disabled"} · history cap ${broker.history_limit ?? "—"}`],
      ]),
      Object.keys(paths).length
        ? h("details", { class: "setup" },
          h("summary", { text: "Paths" }),
          h("pre", { class: "detail-pre", text: redactedJson(paths) }),
        )
        : null,
    ),
    button(diag.loading ? "Refreshing…" : "Refresh", refresh, "btn small", diag.loading),
    "Runtime identity and bounded counts",
  );
}

function configSection() {
  const refresh = () => loadDiagnostics();
  if (diag.configError) return section("Config", diagErrorBlock(diag.configError, refresh), button("Retry", refresh, "btn small"));
  if (!diag.config) return section("Config", h("div", { class: "empty", text: diag.loading ? "Reading the effective config…" : "No config loaded." }));
  const data = diag.config;
  return section("Config",
    h("div", {},
      h("div", { class: "actions", style: "margin-bottom:8px" },
        h("span", { class: "chip", text: `redacted: ${data.redacted}` }),
        h("span", { class: "chip", text: `source: ${data.source || "runtime"}` }),
        h("span", { class: `chip ${data.exists ? "approved" : "blocked"}`, text: data.exists ? "exists" : "missing" }),
        h("span", { class: "mono dim", text: data.path || "—" }),
      ),
      h("pre", { class: "detail-pre", text: redactedJson(data.config ?? {}) }),
      h("p", { class: "hint", text: "Secret-shaped values are replaced with \"[redacted]\" and URL userinfo is removed before the payload leaves the daemon." }),
    ),
    button(diag.loading ? "Refreshing…" : "Refresh", refresh, "btn small", diag.loading),
    "Effective runtime config",
  );
}

function sandboxSection() {
  let body;
  if (diag.sandboxBusy) {
    body = h("div", { class: "empty" },
      h("p", { text: "Running the bounded sandbox probe…" }),
      h("p", { class: "dim", text: `The console gives up after ${DIAG_SANDBOX_TIMEOUT_MS / 1000}s; the daemon enforces its own hard limit.` }),
    );
  } else if (diag.sandboxError) {
    body = diagErrorBlock(diag.sandboxError, runSandboxProbe);
  } else if (!diag.sandbox) {
    body = h("div", { class: "empty" },
      h("p", { text: "No probe has run in this session." }),
      h("p", { class: "dim", text: "Run it explicitly to check the sandbox binary and configured limits." }),
    );
  } else {
    const data = diag.sandbox;
    const probe = data.probe || {};
    const checks = Array.isArray(data.checks) ? data.checks : [];
    const probeLabel = probe.ok === true ? "ok" : probe.ok === false ? "failed" : (probe.status || "—");
    const flags = [
      data.allow_degraded ? "allow_degraded" : null,
      data.require_landlock ? "require_landlock" : null,
      data.require_user_namespaces ? "require_user_namespaces" : null,
      data.require_cgroup_v2 ? "require_cgroup_v2" : null,
    ].filter(Boolean);
    body = h("div", {},
      h("div", { class: "grid cols-4" },
        card("Probe", String(probeLabel), probe.reason ? short(String(probe.reason), 80) : "bounded probe", probe.ok === false),
        card("Binary", data.binary ? short(String(data.binary), 36) : "—", "sandbox executable"),
        card("Checks", `${checks.filter((check) => check.status === "ok").length}/${checks.length}`, "passing"),
        card("Required flags", flags.length ? String(flags.length) : "none", flags.length ? flags.join(", ") : "no strict requirements"),
      ),
      checks.length
        ? table(["Check", "Status", "Detail", "Hint"], checks.map((check) => [
          h("strong", { text: check.name || "—" }),
          chip(check.status || "unknown"),
          check.detail || "—",
          check.hint || "—",
        ]))
        : null,
      h("details", { class: "setup" },
        h("summary", { text: "Limits, sizes, and raw probe (redacted)" }),
        h("pre", { class: "detail-pre", text: redactedJson({ probe: data.probe, limits: data.limits, sizes: data.sizes }) }),
      ),
    );
  }
  return section("Sandbox probe", body,
    button(diag.sandboxBusy ? "Probing…" : "Run sandbox probe", runSandboxProbe, "btn orange", diag.sandboxBusy),
    "Explicit run only · 20s client timeout",
  );
}

function brokerHistorySection() {
  const refresh = loadBrokerHistory;
  if (diag.brokerError) return section("Broker history", diagErrorBlock(diag.brokerError, refresh), button("Retry", refresh, "btn small"));
  if (!diag.broker) return section("Broker history", h("div", { class: "empty", text: diag.loading ? "Reading broker history…" : "No history loaded." }));
  const requests = Array.isArray(diag.broker.requests) ? [...diag.broker.requests] : [];
  requests.sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")));
  const limitSelect = h("label", { class: "dim" },
    "Limit ",
    h("select", {
      id: "diagnostics-broker-limit",
      onchange: (event) => {
        const next = Number(event.target.value);
        diag.brokerLimit = DIAG_BROKER_LIMITS.includes(next) ? next : 50;
        loadBrokerHistory();
      },
    }, ...DIAG_BROKER_LIMITS.map((limit) => h("option", {
      value: String(limit),
      selected: diag.brokerLimit === limit,
      text: String(limit),
    }))),
  );
  const actions = h("div", { class: "actions" },
    limitSelect,
    button(diag.brokerBusy ? "Loading…" : "Refresh", refresh, "btn small", diag.brokerBusy),
    button(diag.clearBusy ? "Clearing…" : "Clear", clearBrokerHistory, "btn small danger", diag.clearBusy || diag.brokerBusy || requests.length === 0),
  );
  return section("Broker history",
    h("div", {},
      h("div", { class: "actions", style: "margin-bottom:8px" },
        h("span", { class: "chip", text: `redacted: ${diag.broker.redacted}` }),
        h("span", { class: "dim", text: `${requests.length} of ${diag.broker.cap ?? "?"} retained` }),
      ),
      table(["Time", "Host", "Provider", "Model", "Status", "Latency"], requests.map((request) => {
        const host = redactText(request.host || "—");
        const model = redactText(request.model || "—");
        return [
          fmtTime(request.created_at),
          h("span", { title: host, text: short(host, 24) }),
          h("strong", { text: redactText(request.provider || "—") }),
          h("span", { title: model, text: short(model, 28) }),
          chip(String(request.status ?? "—")),
          h("span", { class: "num", text: request.latency_ms === undefined || request.latency_ms === null ? "—" : `${request.latency_ms} ms` }),
        ];
      }), "No broker requests recorded."),
    ),
    actions,
    `Newest first · max ${diag.broker.cap ?? DIAG_BROKER_LIMITS[DIAG_BROKER_LIMITS.length - 1]}`,
  );
}

function hostConfigSection() {
  if (!hostConfigUi.daemon_url) hostConfigUi.daemon_url = location.origin;
  const fieldHint = (name) => hostConfigUi.fields[name]
    ? h("div", { class: "hint", text: `⚠ ${hostConfigUi.fields[name]}` })
    : null;
  const form = h("div", { class: "form-grid one" },
    h("div", { class: "field" },
      h("label", { for: "host-config-daemon", text: "Daemon URL" }),
      h("input", {
        id: "host-config-daemon",
        type: "text",
        value: hostConfigUi.daemon_url,
        placeholder: location.origin,
        oninput: (event) => { hostConfigUi.daemon_url = event.target.value; },
      }),
      fieldHint("daemon_url"),
    ),
    h("div", { class: "field" },
      h("label", { for: "host-config-broker", text: "Broker URL (optional)" }),
      h("input", {
        id: "host-config-broker",
        type: "text",
        value: hostConfigUi.broker_url,
        placeholder: "Leave blank to use the daemon's broker settings",
        oninput: (event) => { hostConfigUi.broker_url = event.target.value; },
      }),
      fieldHint("broker_url"),
    ),
    h("p", { class: "hint", text: "Credentials are referenced by environment-variable name (for example {env:MCP_TOKEN} or ${MCP_TOKEN}); the document never embeds a credential. URL userinfo is stripped before generation." }),
    h("p", { class: "hint", text: "The daemon builds and validates the document before returning it. Edit the inputs above and regenerate to re-validate." }),
  );
  let preview;
  if (hostConfigUi.busy) {
    preview = h("div", { class: "empty", text: "Generating the external host config…" });
  } else if (hostConfigUi.doc) {
    preview = h("div", {},
      h("div", { class: "actions", style: "margin-bottom:8px" },
        button("Copy", () => copyText(hostConfigUi.doc), "btn small"),
        button("Download", () => downloadText(hostConfigUi.filename, hostConfigUi.doc), "btn small"),
        h("span", { class: "dim", text: "Env placeholders are preserved; URL userinfo is stripped." }),
      ),
      h("pre", { class: "detail-pre", text: hostConfigUi.doc }),
      h("p", { class: "hint", text: "The daemon validated this document before returning it; credentials remain env references." }),
    );
  } else {
    preview = h("div", { class: "empty" },
      h("p", { text: "Preview is generated on demand for the selected repository." }),
      h("p", { class: "dim", text: "The document is the same schema the daemon reads; credentials stay outside it." }),
    );
  }
  const errorNode = hostConfigUi.error
    ? h("div", { class: "task-status bad", text: hostConfigUi.error })
    : null;
  return section("External host config",
    h("div", {}, form, errorNode, preview),
    button(hostConfigUi.busy ? "Generating…" : "Generate & validate", generateHostConfig, "btn orange", hostConfigUi.busy || !state.repo),
    state.repo ? `Repository: ${repoName(state.repo)} · validated by the daemon` : "Select a repository to generate config",
  );
}

function renderDiagnosticsView() {
  if (state.tab !== "diagnostics") return;
  view.replaceChildren(
    h("div", { class: "view-toolbar" },
      h("span", { class: "dim", text: state.repo ? `Scoped to ${repoName(state.repo)}` : "All repositories" }),
      button(diag.loading ? "Refreshing…" : "Refresh", () => loadDiagnostics(), "btn small", diag.loading),
    ),
    doctorSection(),
    infoSection(),
    configSection(),
    sandboxSection(),
    brokerHistorySection(),
    hostConfigSection(),
  );
}

/* ------------------------------------------------------------- task editing */

function taskEditField(name, label, value, type = "text", attrs = {}) {
  const id = `task-edit-${name}`;
  const control = type === "textarea"
    ? h("textarea", { id, rows: "5", text: value ?? "" })
    : h("input", { id, type, value: value ?? "", ...attrs });
  return h("div", { class: "field" },
    h("label", { for: id, text: label }),
    control,
    h("div", { class: "hint", id: `${id}-error`, text: "" }),
  );
}

function utf8ByteLength(text) {
  if (typeof TextEncoder === "function") return new TextEncoder().encode(String(text)).length;
  return String(text).length;
}

function deniedTaskPath(value) {
  return value.split("/").some((segment) =>
    segment === ".git"
    || segment === ".kongchi"
    || segment === ".env"
    || segment.startsWith(".env."));
}

function normalizeTaskFiles(entries) {
  const errors = [];
  const seen = new Set();
  const files = [];
  for (const raw of entries) {
    let value = String(raw ?? "").replace(/\\/g, "/").trim();
    if (!value) continue;
    value = value.replace(/^(?:\.\/)+/, "").replace(/\/+$/, "");
    while (value.includes("//")) value = value.replace(/\/\//g, "/");
    if (!value) continue;
    if ([...value].length > TASK_FILE_CHARS_LIMIT) {
      errors.push(`Path is longer than ${TASK_FILE_CHARS_LIMIT} characters: ${short(value, 40)}`);
      continue;
    }
    if (/[\u0000-\u001f\u007f]/.test(value)) {
      errors.push(`Path contains control characters: ${short(value, 40)}`);
      continue;
    }
    if (value.startsWith("/") || /^[A-Za-z]:/.test(value)) {
      errors.push(`Path must be repo-relative: ${short(value, 40)}`);
      continue;
    }
    const segments = value.split("/");
    if (segments.some((segment) => segment === "" || segment === "." || segment === "..")) {
      errors.push(`Path must not contain empty, . or .. segments: ${short(value, 40)}`);
      continue;
    }
    if (deniedTaskPath(value)) {
      errors.push(`Path is always denied by the scope policy: ${short(value, 40)}`);
      continue;
    }
    if (!seen.has(value)) {
      seen.add(value);
      files.push(value);
    }
  }
  if (files.length > TASK_FILES_LIMIT) errors.push(`At most ${TASK_FILES_LIMIT} files or globs are allowed`);
  const normalized = files.slice(0, TASK_FILES_LIMIT);
  if (utf8ByteLength(JSON.stringify(normalized)) > TASK_FILES_BYTES_LIMIT) {
    errors.push(`Files and globs must serialize to ${TASK_FILES_BYTES_LIMIT} bytes or fewer`);
  }
  return { files: normalized, errors };
}

function clearTaskEditErrors() {
  for (const name of TASK_EDIT_FIELDS) {
    const node = $(`task-edit-${name}-error`);
    if (node) node.textContent = "";
  }
  const general = $("task-edit-error");
  if (general) {
    general.textContent = "";
    general.hidden = true;
  }
}

function taskEditFieldName(field) {
  const name = String(field || "").replace(/\[\d*\]$/, "");
  if (name === "budget_usd" || name === "budget") return "budget";
  if (name === "scope" || name === "files") return "files";
  if (name === "title" || name === "priority") return name;
  return "";
}

function showTaskEditServerError(error) {
  clearTaskEditErrors();
  const payload = error?.payload || {};
  const rawError = payload.error;
  const err = rawError && typeof rawError === "object" ? rawError : {};
  const general = $("task-edit-error");
  const leftover = [];
  const add = (field, message) => {
    if (message === undefined || message === null || message === "") return;
    const name = taskEditFieldName(field);
    const node = name ? $(`task-edit-${name}-error`) : null;
    if (node) node.textContent = `⚠ ${message}`;
    else leftover.push(field ? `${field}: ${message}` : String(message));
  };
  add(err.field, err.message);
  if (!err.field && !err.fields && !err.details) {
    const match = String(err.message || "").match(/^(title|budget_usd|budget|priority|files|scope)\b[: ]/i);
    if (match) add(match[1], err.message);
  }
  const addEntry = (item) => {
    if (typeof item === "string") add("", item);
    else if (item && typeof item === "object") add(item.field, item.message || item.error || item.detail);
  };
  if (Array.isArray(err.fields)) err.fields.forEach(addEntry);
  else if (err.fields && typeof err.fields === "object") Object.entries(err.fields).forEach(([field, message]) => add(field, message));
  if (Array.isArray(err.details)) err.details.forEach(addEntry);
  if (Array.isArray(payload.errors)) payload.errors.forEach(addEntry);
  if (typeof payload.detail === "string" && !leftover.length && !err.field) leftover.push(payload.detail);
  if (general) {
    const text = leftover.join("; ") || (err.field ? "" : err.message || error.message);
    general.textContent = text;
    general.hidden = !text;
  }
}

function validateTaskEdit() {
  const errors = [];
  const title = val("task-edit-title").trim();
  if (!title) errors.push(["title", "Title is required."]);
  else if ([...title].length > TASK_TITLE_LIMIT) errors.push(["title", `Title must be ${TASK_TITLE_LIMIT} characters or fewer.`]);
  const budgetText = val("task-edit-budget").trim();
  const budget = Number(budgetText);
  if (budgetText === "" || !Number.isFinite(budget) || budget < 0 || budget > TASK_BUDGET_MAX) {
    errors.push(["budget", `Budget must be a finite number between 0 and ${TASK_BUDGET_MAX}.`]);
  }
  const priorityText = val("task-edit-priority").trim();
  const priority = Number(priorityText);
  if (priorityText === "" || !Number.isSafeInteger(priority) || priority < 0 || priority > TASK_PRIORITY_MAX) {
    errors.push(["priority", `Priority must be an integer between 0 and ${TASK_PRIORITY_MAX}.`]);
  }
  const fileCheck = normalizeTaskFiles(lines("task-edit-files"));
  for (const message of fileCheck.errors) errors.push(["files", message]);
  for (const [field, message] of errors) {
    const node = $(`task-edit-${field}-error`);
    if (node) node.textContent = `⚠ ${message}`;
  }
  return { errors, body: errors.length ? null : { title, budget_usd: budget, priority, files: fileCheck.files } };
}

async function openTaskEditor(taskId) {
  const generation = openLoadingModal(`Edit ${short(taskId, 18)}`);
  try {
    const packet = await api(`/api/v1/tasks/${encodeURIComponent(taskId)}/packet${repoQuery()}`);
    if (generation !== modalGeneration || !$("modal").open) return;
    $("modal").close();
    const task = packet.task || {};
    const files = Array.isArray(packet.files) ? packet.files : [];
    const general = h("div", { class: "task-status bad", id: "task-edit-error", text: "", hidden: true });
    openModal(`Edit ${short(task.id || taskId, 18)}`, [
      general,
      taskEditField("title", `Title (max ${TASK_TITLE_LIMIT} characters)`, task.title || "", "text", { maxlength: TASK_TITLE_LIMIT }),
      taskEditField("budget", `Budget (USD, 0–${TASK_BUDGET_MAX})`, task.budget_usd ?? 0, "number", { min: "0", max: String(TASK_BUDGET_MAX), step: "any" }),
      taskEditField("priority", `Priority (integer, 0–${TASK_PRIORITY_MAX}, higher first)`, task.priority ?? 50, "number", { min: "0", max: String(TASK_PRIORITY_MAX), step: "1" }),
      taskEditField("files", "Files / scope (one repo-relative path or glob per line)", files.join("\n"), "textarea"),
      h("p", { class: "hint", text: `Up to ${TASK_FILES_LIMIT} entries, ${TASK_FILE_CHARS_LIMIT} characters each, ${TASK_FILES_BYTES_LIMIT} bytes total. .git, .kongchi, and .env* are denied; absolute paths, . or .. segments, and control characters are rejected. Duplicates are removed.` }),
      h("p", { class: "hint", text: `Task ${task.id || taskId} · ${task.state || "unknown"} · spend ${fmtUSD(task.spent_usd)} of ${fmtUSD(task.budget_usd)}` }),
    ], async () => {
      clearTaskEditErrors();
      const result = validateTaskEdit();
      if (result.errors.length) {
        const generalNode = $("task-edit-error");
        if (generalNode) {
          generalNode.textContent = "Fix the highlighted fields before saving.";
          generalNode.hidden = false;
        }
        throw new Error("Fix the highlighted fields before saving.");
      }
      try {
        await api(`/api/v1/tasks/${encodeURIComponent(task.id || taskId)}${repoQuery()}`, {
          method: "PATCH",
          body: JSON.stringify(result.body),
        });
      } catch (error) {
        showTaskEditServerError(error);
        throw error;
      }
      toast("Task updated");
      state.renderedTab = "";
      await refresh({ silent: true });
    });
  } catch (error) {
    if (generation === modalGeneration) {
      $("modal").close();
      toast(error.message, true);
    }
  }
}

/* --------------------------------------------------------------- settings */

async function renderSettings(seq) {
  if (!isAdmin()) {
    if (seq !== undefined && (seq !== state.refreshSeq || state.tab !== "settings")) return;
    const nav = h("div", { class: "settings-nav", role: "tablist" },
      h("button", {
        class: "settings-tab active",
        type: "button",
        role: "tab",
        "aria-selected": "true",
        text: "Users",
      }),
    );
    view.replaceChildren(h("div", { class: "view" }, nav, usersPanel(null, null)));
    return;
  }
  const [settingsData, providerData, hostData, pushStatus] = await Promise.all([
    api("/api/v1/ui/settings"),
    api("/api/v1/ui/providers"),
    api("/api/v1/ui/hosts"),
    fetchPushStatus(),
  ]);
  state.pushStatus = pushStatus;
  if (seq !== undefined && (seq !== state.refreshSeq || state.tab !== "settings")) return;
  const settings = settingsData.settings || {};
  const repoSettings = state.repo
    ? await api(`/api/v1/ui/repos/settings?path=${encodeURIComponent(state.repo)}`)
    : null;
  const usersData = state.settingsTab === "users" && isAdmin()
    ? await api("/api/v1/ui/users")
    : null;
  const auditData = state.settingsTab === "users" && isAdmin()
    ? await api("/api/v1/ui/users/audit?limit=100")
    : null;
  if (seq !== undefined && (seq !== state.refreshSeq || state.tab !== "settings")) return;
  if (unchanged(`settings:${state.settingsTab}`, [settingsData, providerData, hostData, repoSettings, usersData, auditData, pushStatus])) return;

  const nav = h("div", { class: "settings-nav", role: "tablist" },
    ...SETTINGS_TABS.filter(([id]) => id !== "users" || isAdmin()).map(([id, label]) => h("button", {
      class: `settings-tab${state.settingsTab === id ? " active" : ""}`,
      type: "button",
      role: "tab",
      "aria-selected": String(state.settingsTab === id),
      text: label,
      onclick: () => {
        if (state.settingsTab === id) {
          renderSettings();
          return;
        }
        location.hash = `settings/${id}`;
      },
    })),
  );

  let panel;
  if (state.settingsTab === "models") {
    panel = modelsPanel(settings);
  } else if (state.settingsTab === "providers") {
    panel = providersPanel(providerData);
  } else if (state.settingsTab === "clients") {
    panel = clientsPanel(hostData, settings);
  } else if (state.settingsTab === "repo") {
    panel = repoSettingsPanel(repoSettings);
  } else if (state.settingsTab === "users") {
    panel = usersPanel(usersData, auditData);
  } else if (state.settingsTab === "advanced") {
    panel = advancedPanel(settings, settingsData);
  } else {
    panel = generalPanel(settings);
  }

  view.replaceChildren(h("div", { class: "view" }, nav, panel));
}

function usersPanel(data, audit) {
  const account = state.user || {};
  const accountSection = h("section", { class: "settings-group span-2" },
    h("div", { class: "settings-group-head" },
      h("h3", { text: "Your account" }),
      button("Sign out", signOut, "btn small danger"),
    ),
    h("div", { class: "settings-group-body" },
      h("div", { class: "account-row" },
        h("span", { class: "user-row-color", style: `background:${safeColor(account.color, "#e8792f")}` }),
        h("span", { text: account.name || "Signed in" }),
        account.is_admin
          ? h("span", { class: "user-admin-tag", text: "admin" })
          : h("span", { class: "dim", text: "user" }),
      ),
    ),
  );
  if (!data) {
    return h("div", { class: "settings-panel" },
      h("div", { class: "settings-groups" }, accountSection),
    );
  }
  const users = data.users || [];
  const repos = data.repos || [];
  const userRows = users.map((user) => [
    h("span", {},
      h("span", { class: "user-row-color", style: `background:${safeColor(user.color, "#e8792f")}` }),
      user.name,
    ),
    user.is_admin
      ? h("span", { class: "user-admin-tag", text: "admin" })
      : h("span", { class: "dim", text: "user" }),
    user.disabled ? "disabled" : "active",
    user.is_admin
      ? h("span", { class: "dim", text: "all repositories" })
      : (user.repos || []).length
        ? h("div", { class: "user-repo-list" },
          ...(user.repos || []).map((repo) => h("span", {
            class: "user-repo-chip",
            title: repo,
            text: repoName(repo),
          })))
        : h("span", { class: "dim", text: "no repository access" }),
    h("div", { class: "actions" },
      button("Edit", () => openUserEditor(user, repos), "btn small ghost"),
      user.is_admin ? null : button("Access", () => openUserAccess(user, repos), "btn small ghost"),
      button("Delete", () => deleteUser(user), "btn small danger"),
    ),
  ]);
  const entries = audit?.entries || [];
  const auditRows = entries.map((entry) => [
    h("span", {},
      h("span", { class: "user-row-color", style: `background:${safeColor(entry.user_color, "#e8792f")}` }),
      entry.user_name,
    ),
    fmtTime(entry.created_at),
    entry.action,
    entry.repo ? h("span", { class: "mono", title: entry.repo, text: repoName(entry.repo) }) : "—",
    String(entry.status),
  ]);
  return h("div", { class: "settings-panel" },
    h("div", { class: "settings-groups" },
      accountSection,
      h("section", { class: "settings-group span-2" },
        h("div", { class: "settings-group-head" },
          h("h3", { text: "Console users" }),
          button("Add user", () => openUserEditor(null, repos), "btn small orange"),
        ),
        h("div", { class: "settings-group-body" },
          table(["Name", "Role", "Status", "Repositories", "Actions"], userRows, "No console users."),
        ),
      ),
      h("section", { class: "settings-group span-2" },
        h("div", { class: "settings-group-head" }, h("h3", { text: "Recent actions" })),
        h("div", { class: "settings-group-body" },
          table(["User", "When", "Action", "Repository", "Status"], auditRows, "No recorded actions yet."),
        ),
      ),
    ),
  );
}

function openUserEditor(user, repos) {
  const editing = Boolean(user);
  const fields = [
    fieldText("user-name", "Name", user?.name || "", "text", undefined, 40),
    fieldText("user-password", editing ? "New password (leave blank to keep)" : "Password", "", "password", undefined, 200),
    fieldText("user-color", "Color", user?.color || "#e8792f", "color"),
    fieldText("user-admin", "Administrator", Boolean(user?.is_admin), "checkbox"),
  ];
  if (editing) fields.push(fieldText("user-disabled", "Disabled", Boolean(user?.disabled), "checkbox"));
  openModal(editing ? `Edit ${user.name}` : "Add console user", fields, async () => {
    const body = {
      name: val("user-name").trim(),
      color: val("user-color"),
      is_admin: checked("user-admin"),
    };
    const password = val("user-password");
    if (password) body.password = password;
    if (editing) {
      body.disabled = checked("user-disabled");
      await api(`/api/v1/ui/users/${encodeURIComponent(user.id)}`, {
        method: "PATCH",
        body: JSON.stringify(body),
      });
    } else {
      if (!password) throw new Error("A password is required for a new user.");
      await api("/api/v1/ui/users", { method: "POST", body: JSON.stringify(body) });
    }
    toast(editing ? "User updated" : "User created");
    state.renderedTab = "";
    await refresh({ silent: true });
  });
}

function openUserAccess(user, repos) {
  const items = repos.map((repo, index) => [`user-access-${index}`, repo]);
  const fields = items.length
    ? [h("div", { class: "user-access-grid" },
      ...items.map(([id, repo]) => h("label", { class: "check" },
        h("input", {
          id,
          type: "checkbox",
          checked: (user.repos || []).includes(repo),
        }),
        h("span", { class: "mono", text: repo }),
      )),
    )]
    : [h("div", { class: "empty", text: "No repositories have been added yet." })];
  openModal(`Repository access · ${user.name}`, fields, async () => {
    const selected = items.filter(([id]) => checked(id)).map(([, repo]) => repo);
    await api(`/api/v1/ui/users/${encodeURIComponent(user.id)}/repos`, {
      method: "PUT",
      body: JSON.stringify({ repos: selected }),
    });
    toast("Repository access updated");
    state.renderedTab = "";
    await refresh({ silent: true });
  });
}

async function deleteUser(user) {
  if (!confirm(`Delete console user ${user.name}?`)) return;
  try {
    await api(`/api/v1/ui/users/${encodeURIComponent(user.id)}`, { method: "DELETE" });
    toast("User deleted");
    state.renderedTab = "";
    await refresh({ silent: true });
  } catch (error) {
    toast(error.message, true);
  }
}

function generalPanel(settings) {
  const scheduler = settings.scheduler || {};
  const opencode = settings.opencode || {};
  const notify = settings.notify || {};
  const git = settings.git || {};
  // WEB-005: the settings GET masks secrets; remember the masked display
  // values so saveGeneralSettings can tell "untouched" from "replaced".
  state.settingsSecrets = {
    "notify-ntfy-topic": (notify.ntfy_topic_masked || "").trim(),
    "notify-ntfy-token": (notify.ntfy_token_masked || "").trim(),
  };
  const push = state.pushStatus || {};
  const pushAvailable = pushSupported();
  const pushSubscribed = Boolean(push.subscribed);
  const pushEnabled = Boolean(push.enabled);
  const pushBusyNow = state.pushBusy;
  let pushStatusText;
  let pushStatusClass;
  if (!pushAvailable) {
    pushStatusText = "unsupported";
    pushStatusClass = "warn";
  } else if (pushSubscribed) {
    pushStatusText = "subscribed";
    pushStatusClass = "ok";
  } else if (pushEnabled) {
    pushStatusText = "ready to enable";
    pushStatusClass = "warn";
  } else {
    pushStatusText = "push disabled";
    pushStatusClass = "warn";
  }
  return section("General",
    h("div", {},
      h("div", { class: "settings-stack" },
        settingsSection("Runtime", [
          h("div", { class: "settings-action-row" },
            h("span", { class: "settings-action-name", text: "OpenCode" }),
            button("Restart OpenCode", restartOpencode, "btn small", state.actionBusy || !opencode.managed),
            h("span", { class: "settings-action-note", text: "Kongchi starts and supervises this process." }),
          ),
          opencode.stale
            ? h("div", { class: "settings-action-note below", text: "Provider or client changes are waiting for a restart." })
            : null,
          opencode.last_error
            ? h("div", { class: "settings-action-note below", text: `Last OpenCode error: ${opencode.last_error}` })
            : null,
          h("div", { class: "settings-action-row" },
            h("span", { class: "settings-action-name", text: "OpenCode password" }),
            h("span", {
              class: `pill ${opencode.password_set ? "ok" : "warn"}`,
              text: opencode.password_set ? `set (${opencode.password_masked})` : "not set",
            }),
            h("span", { class: "settings-action-note", text: "Masked on read; the settings API still accepts the raw value." }),
          ),
          h("div", { class: "settings-action-row" },
            h("span", { class: "settings-action-name", text: "Kongchi" }),
            button("Restart Kongchi", restartKongchi, "btn small danger", state.actionBusy || (state.overview?.counts?.active_agents ?? 0) > 0),
            h("span", { class: "settings-action-note", text: "Active agents and operator turns block restart." }),
          ),
          h("div", { class: "settings-action-row" },
            h("span", { class: "settings-action-name", text: "Desktop notifications" }),
            button(state.notificationsEnabled ? "Disable notifications" : "Enable notifications", toggleNotifications, "btn small"),
            h("span", { class: "settings-action-note", text: "Notify when the inbox grows while this tab is hidden." }),
          ),
          h("div", { class: "settings-action-row" },
            h("span", { class: "settings-action-name", text: "Live automation" }),
            button(state.schedulerPaused ? "Resume" : "Pause", toggleSchedulerPause, "btn small"),
            h("span", { class: "settings-action-note", text: "Pause dispatch immediately; restarting Kongchi resumes it." }),
          ),
        ]),
        settingsSection("Automation", [
          fieldText("scheduler-enabled", "Scheduler active", scheduler.enabled, "checkbox"),
          fieldText("scheduler-max", "Parallel agents", scheduler.max_concurrent, "number"),
          h("p", {
            class: "hint",
            text: "Task agents only — operator conversations run alongside the workers and never consume a slot.",
          }),
          fieldText("build-queue-concurrency", "Parallel builds", (settings.build || {}).queue_concurrency, "number"),
          h("p", {
            class: "hint",
            text: "Checks run through a build queue; 1 keeps builds from swamping the box. Raise it only when builds target different repos.",
          }),
          fieldText("scheduler-auto-review", "Automatic review", scheduler.auto_review, "checkbox"),
          fieldText("scheduler-auto-merge", "Automatic merge into run branch", scheduler.auto_merge, "checkbox"),
          fieldText("scheduler-redteam", "Require red-team before landing", scheduler.require_redteam_for_landing, "checkbox"),
          fieldText("scheduler-integration", "Require final integration before landing", scheduler.require_integration_for_landing, "checkbox"),
          fieldText("scheduler-implementer-timeout", "Implementer session timeout (seconds)", scheduler.implementer_timeout_secs, "number"),
        ]),
        settingsSection("Agents", [
          fieldText("agents-web-search", "Web search for agents", (settings.agents || {}).web_search !== false, "checkbox"),
          h("p", {
            class: "hint",
            text: "Agents can use OpenCode's built-in web search tool to look up up-to-date package and release information. Takes effect the next time the OpenCode host starts.",
          }),
        ]),
        settingsSection("Git push", [
          h("p", {
            class: "hint",
            text: "Push a run's branches to its repository's remote (GitHub, GitLab, self-hosted — anything with an origin) from its runs card. SSH-based remotes authenticate with a key registered here.",
          }),
          h("div", { class: "settings-action-row" },
            h("span", { class: "settings-action-name", text: "SSH key" }),
            h("span", { class: `pill ${git.registered ? "ok" : "warn"}`, text: git.registered ? "registered" : "not registered" }),
            git.ssh_key_path
              ? h("span", { class: "settings-action-note mono", title: git.ssh_key_path, text: short(git.ssh_key_path, 40) })
              : null,
          ),
          git.registered && git.public_key
            ? h("div", { class: "field" },
              h("label", { text: "Public key — add it to your git host's SSH keys (e.g. GitHub → Settings → SSH keys)" }),
              h("div", { class: "git-public-key", text: git.public_key }),
            )
            : null,
          h("div", { class: "settings-action-row" },
            h("span", { class: "settings-action-name", text: "Key action" }),
            button(
              git.registered ? "Regenerate key" : "Generate SSH key",
              () => generateGitKey(Boolean(git.registered)),
              "btn small",
              state.actionBusy,
            ),
            h("span", {
              class: "settings-action-note",
              text: git.registered
                ? "Regenerating replaces the key; re-add the new public key to your git host."
                : "Generates an ed25519 key pair and registers the private half.",
            }),
          ),
          fieldText("git-ssh-key-path", "Or register an existing SSH key path", git.ssh_key_path || ""),
          h("p", {
            class: "hint",
            text: "Repos whose landing mode is 'pr' push the run branch and open a pull request through the GitHub API. The token lives here (global config, outside the repo tree) — secrets are masked: leave a masked value untouched to keep it, type a new value to replace it, or clear the field to remove it.",
          }),
          fieldText("git-github-token", "GitHub token for PR landing", git.github_token_masked || "", "text", undefined, undefined, "e.g. a personal access token with repo scope"),
          fieldText("git-github-api-base", "GitHub API base (GitHub Enterprise only)", git.github_api_base || "", "text", undefined, undefined, "https://api.github.com"),
        ]),
        settingsSection("Notifications", [
          h("p", {
            class: "hint",
            text: "Push things that need you to ntfy.sh. The topic works like a password: pick an unguessable one and subscribe to it in the ntfy app. Secrets are masked here — leave a masked value untouched to keep it, type a new value to replace it, or clear the field to remove it.",
          }),
          fieldText("notify-ntfy-topic", "ntfy topic", notify.ntfy_topic_masked || "", "text", undefined, undefined, "pick an unguessable topic"),
          fieldText("notify-ntfy-server", "ntfy server", notify.ntfy_server || "https://ntfy.sh"),
          fieldText("notify-ntfy-token", "ntfy token (optional)", notify.ntfy_token_masked || "", "text", undefined, undefined, "optional bearer token"),
          fieldText("notify-reminder-secs", "Re-push unresolved items every (seconds, 0 = once)", notify.ntfy_reminder_secs ?? 3600, "number"),
        ]),
        settingsSection("Push notifications (PWA)", [
          h("p", {
            class: "hint",
            text: "Deliver push to this device with a service worker (Web Push + VAPID). On iOS, install the console to the Home Screen first (Share → Add to Home Screen) — iOS only allows notifications for installed PWAs.",
          }),
          h("div", { class: "settings-action-row" },
            h("span", { class: "settings-action-name", text: "Status" }),
            h("span", { class: `pill ${pushStatusClass}`, text: pushStatusText }),
            h("span", { class: "settings-action-note", text: pushAvailable
              ? "Subscribing registers this device to receive push while the console is installed."
              : "This browser lacks service worker / push support." }),
          ),
          h("div", { class: "settings-action-row" },
            h("span", { class: "settings-action-name", text: "Subscription" }),
            h("div", { class: "actions" },
              button(pushSubscribed ? "Disable notifications" : "Enable notifications",
                pushSubscribed ? disablePushNotifications : enablePushNotifications,
                "btn small", pushBusyNow || !pushAvailable),
              button("Send test notification", sendTestPush, "btn small ghost", pushBusyNow || !pushAvailable || !pushSubscribed),
            ),
            h("span", { class: "settings-action-note", text: pushSubscribed
              ? "This device is subscribed; send a test to confirm delivery."
              : "Enable subscribes this device; the test button sends one notification." }),
          ),
        ]),
      ),
      h("div", { class: "form-actions" },
        button("Save general settings", saveGeneralSettings, "btn orange"),
        h("span", { class: "hint", text: "Scheduler and notification changes apply immediately." }),
      ),
    ),
  );
}

function modelsPanel(settings) {
  const models = settings.models || {};
  return section("Models",
    h("div", {},
      h("div", { class: "form-grid one" },
        fieldText("model-implementer", "Implementer", models.implementer),
        fieldText("model-reviewer", "Reviewer", models.reviewer),
        fieldText("model-architect", "Architect", models.architect),
        fieldText("model-redteam", "Red-team", models.redteam),
        fieldText("model-operator", "Operator", models.operator),
      ),
      h("div", { class: "form-actions" },
        button("Save models", saveModelSettings, "btn orange"),
        h("span", { class: "hint", text: "Use provider/model IDs; the provider must exist under Settings → Providers. Changes apply immediately to new runs and chat turns." }),
      ),
    ),
  );
}

function advancedPanel(settings, settingsData) {
  const scheduler = settings.scheduler || {};
  const sandbox = settings.sandbox || {};
  const cgroup = sandbox.cgroup_status || {};
  return section("Advanced",
    h("div", {},
      h("div", { class: "settings-stack" },
        settingsSection("Scheduler", [
          fieldText("scheduler-interval", "Poll interval seconds", scheduler.interval_secs, "number"),
        ]),
        settingsSection("Sandbox", [
          fieldText("sandbox-timeout", "Shell timeout seconds", sandbox.shell_timeout_secs, "number"),
          fieldText("sandbox-cgroup", "Cgroup limits", sandbox.cgroup_enabled, "checkbox"),
          h("div", { class: "field" },
            h("label", { text: "Cgroup status" }),
            h("div", { class: "status-row" },
              h("span", {
                class: `chip ${cgroup.active ? "approved" : "blocked"}`,
                text: cgroup.active ? "active" : cgroup.enabled ? "inactive" : "disabled",
              }),
              h("span", { class: "dim", text: cgroup.detail || "status unavailable" }),
            ),
          ),
          h("p", { class: "hint", text: "Memory, pids, CPU, worktree, and tmpfs caps stay in kongchi.toml." }),
        ]),
      ),
      h("div", { class: "form-actions" },
        button("Save advanced settings", saveAdvancedSettings, "btn orange"),
        h("span", { class: "hint", text: "Advanced changes are written to kongchi.toml and apply immediately." }),
      ),
    ),
    null,
    `Config: ${settingsData.config_path}`,
  );
}

function providersPanel(providerData) {
  return section("Providers",
    h("div", {},
      h("div", { class: "actions", style: "margin-bottom:10px" },
        button("+ Add provider", () => openProvider()),
      ),
      table(
        ["Provider", "Auth", "Upstream", "Models", "Secret", ""],
        (providerData.providers || []).map((provider) => [
          h("strong", { text: provider.id }),
          provider.auth || "bearer",
          h("span", { class: "truncate", title: provider.upstream || "", text: short(provider.upstream || "—", 42) }),
          h("span", { title: (provider.models || []).join(", "), text: short((provider.models || []).join(", ") || "all", 34) }),
          h("span", {
            class: `chip ${provider.has_credential || provider.oauth?.has_refresh_token ? "approved" : "blocked"}`,
            text: provider.has_credential || provider.oauth?.has_refresh_token ? "set" : "missing",
          }),
          h("div", { class: "actions" },
            button("Edit", () => openProvider(provider), "btn small", state.actionBusy),
            button("Delete", () => deleteProvider(provider.id), "btn small danger", state.actionBusy),
          ),
        ]),
        "No providers configured. Add one to route model traffic through the broker.",
      ),
      h("p", { class: "hint", text: `File: ${providerData.file}${providerData.encrypted ? " (encrypted)" : ""}. Changes apply immediately; managed OpenCode restarts when no agents or operator turn are active.` }),
    ),
  );
}

function clientsPanel(hostData, settings) {
  const broker = settings.broker || {};
  const brokerUrl = broker.public_url || (broker.bind ? `http://${broker.bind}` : "http://127.0.0.1:8788");
  const hosts = hostData.hosts || [];
  const token = state.hostToken;
  const setupCommand = `kongchi host config --dir "$CLIENT_DIR" --mcp-url "$KONGCHI_DAEMON/mcp" --mcp-token "$MCP_TOKEN" --broker-url ${brokerUrl} --broker-token "$CLIENT_TOKEN"`;
  return section("Broker clients",
    h("div", {},
      h("div", { class: "actions", style: "margin-bottom:10px" },
        button("+ Create client", () => openHost()),
      ),
      token
        ? h("div", { class: "token-box" },
          h("div", { class: "token-head" },
            h("strong", { text: `${token.name} token` }),
            h("span", { class: "chip", text: "shown once" }),
          ),
          h("code", { text: token.token }),
          h("div", { class: "actions" },
            button("Copy token", () => copyText(token.token)),
            button("Dismiss", () => { state.hostToken = null; state.renderedTab = ""; renderSettings(); }, "btn small ghost"),
          ),
          h("p", { class: "hint", text: "Store this token in the OpenCode client. It cannot be shown again; rotate if lost." }),
        )
        : null,
      table(
        ["Client", "Status", "Providers", "Models", ""],
        hosts.map((host) => [
          h("strong", { text: host.name }),
          h("span", { class: `chip ${host.enabled ? "approved" : "blocked"}`, text: host.enabled ? "enabled" : "disabled" }),
          h("span", { title: (host.providers || []).join(", "), text: short((host.providers || []).join(", ") || "all", 32) }),
          h("span", { title: (host.models || []).join(", "), text: short((host.models || []).join(", ") || "all", 32) }),
          h("div", { class: "actions" },
            button(host.enabled ? "Disable" : "Enable", () => hostAction(host.name, host.enabled ? "disable" : "enable"), "btn small", state.actionBusy),
            button("Rotate", () => hostAction(host.name, "rotate"), "btn small", state.actionBusy),
            button("Delete", () => hostAction(host.name, "delete"), "btn small danger", state.actionBusy),
          ),
        ]),
        "No broker clients configured. Create one to issue a token for an OpenCode process.",
      ),
      h("details", { class: "setup" },
        h("summary", { text: "External client setup" }),
        h("code", { text: setupCommand }),
        h("div", { class: "actions", style: "margin-top:8px" },
          button("Copy setup command", () => copyText(setupCommand), "btn small"),
        ),
        h("p", { class: "hint", text: "Only for external clients. Set CLIENT_DIR, KONGCHI_DAEMON, MCP_TOKEN, and CLIENT_TOKEN first." }),
      ),
      settingsSection("Broker networking", [
        fieldText("broker-bind", "Bind", broker.bind),
        fieldText("broker-public", "Public URL", broker.public_url),
        fieldText("broker-allow-remote", "Allow remote", broker.allow_remote, "checkbox"),
        fieldText("broker-rate", "Per-client requests/min", broker.rate_limit_per_minute, "number"),
        fieldText("broker-provider-rate", "Per-provider limits (name=value per line)", toLines(broker.provider_rate_limits), "textarea"),
        h("div", { class: "form-actions" },
          button("Save broker networking", saveBrokerNetworking, "btn orange"),
          h("span", { class: "hint", text: "Bind and public URL changes apply on the next daemon restart." }),
        ),
      ]),
    ),
  );
}

/* Segmented landing-mode toggle: radio-style buttons mirroring the
 * settings-tab accent. saveRepoSettings reads the active button from the
 * container id, so no hidden input or select is needed. */
function landingModeToggle(current) {
  const selected = current === "pr" ? "pr" : "land";
  const options = [
    ["land", "Merge the run branch into the base branch locally."],
    ["pr", "Push the run branch and open a pull request."],
  ];
  return h("div", { class: "field" },
    h("label", { text: "Landing mode" }),
    h("div", { class: "landing-toggle", id: "repo-landing-mode", role: "radiogroup", "aria-label": "Landing mode" },
      ...options.map(([mode, hint]) => h("button", {
        type: "button",
        class: `landing-option${selected === mode ? " active" : ""}`,
        role: "radio",
        "aria-checked": String(selected === mode),
        "data-mode": mode,
        title: hint,
        text: mode,
        onclick: (event) => {
          for (const sibling of event.currentTarget.parentElement.children) {
            const active = sibling === event.currentTarget;
            sibling.classList.toggle("active", active);
            sibling.setAttribute("aria-checked", String(active));
          }
        },
      })),
    ),
    h("p", { class: "hint", text: "land merges the run branch into the base branch locally; pr pushes it and opens a pull request." }),
  );
}

function repoSettingsPanel(repoSettings) {
  if (!state.repo || !repoSettings) {
    return section("Repository settings", h("div", { class: "empty" },
      h("p", { text: "Select a repository with the switcher to edit its settings." }),
      button("Add repo", () => openAddRepo(), "btn orange"),
    ));
  }
  const current = repoSettings.settings || {};
  return section(`Repository settings · ${state.repos.find((repo) => repo.path === state.repo)?.name || state.repo}`, h("div", {},
    h("div", { class: "form-grid one" },
      fieldText("repo-base", "Base branch", current.base_branch),
      landingModeToggle(current.landing_mode),
      fieldText("repo-paths", "Writable paths (one per line)", toLines(current.paths), "textarea"),
      fieldText("repo-deny", "Denied paths (one per line)", toLines(current.deny_paths), "textarea"),
      fieldText(
        "repo-agent-timeout",
        "Nudge the operator when an agent session runs long (a reminder, not a kill)",
        current.agent_timeout_enabled !== false,
        "checkbox",
      ),
      fieldText(
        "repo-agent-timeout-minutes",
        "Agent check-in interval (minutes)",
        current.agent_timeout_minutes ?? 30,
        "number",
      ),
      fieldText(
        "repo-implementer-retries",
        "Automatically retry implementer work failures (off = every failed task waits for you)",
        current.implementer_retry_enabled !== false,
        "checkbox",
      ),
      fieldText(
        "repo-implementer-retry-budget",
        "Attempts per window (0 = off; check-ins at each window boundary)",
        current.implementer_retry_budget ?? 2,
        "number",
      ),
    ),
    h("div", { class: "task-status warn" },
      h("strong", { text: "Checks live in the repository, not here" }),
      h("span", { text: "Declare repo-level checks in a tracked kongchi_checks.toml at the repository root ([[check]] tables with a command and an optional path scope). Tasks without any declared checks are blocked from auto-merge unless they are documentation-only." }),
    ),
    h("div", { class: "form-actions" },
      button("Save repository settings", saveRepoSettings, "btn orange"),
      button("Remove repository", removeRepo, "btn small danger"),
    ),
    null,
    `Stored in the daemon database · legacy file: ${repoSettings.settings_path}`,
  ));
}

function settingsSection(title, fields, wide = false) {
  return h("section", { class: `settings-group${wide ? " span-2" : ""}` },
    h("div", { class: "settings-group-head" }, h("h3", { text: title })),
    h("div", { class: "settings-group-body" }, ...fields),
  );
}

function fieldText(id, label, value, type = "text", step = type === "number" ? "1" : undefined, maxlength = undefined, placeholder = undefined, oninput = undefined) {
  if (type === "checkbox") {
    return h("label", { class: "check field check-field" },
      h("input", { id, type: "checkbox", checked: Boolean(value) }),
      h("span", { text: label }),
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
    h("input", {
      id,
      type,
      value: value ?? "",
      min: type === "number" ? "0" : undefined,
      step: type === "number" ? step : undefined,
      maxlength: maxlength,
      placeholder: placeholder || undefined,
      oninput,
    }),
  );
}

function fieldSelect(id, label, value, options) {
  return h("div", { class: "field" },
    h("label", { for: id, text: label }),
    h("select", { id },
      ...options.map(([optionValue, optionLabel]) =>
        h("option", {
          value: optionValue,
          selected: String(value ?? "") === optionValue,
          text: optionLabel,
        })),
    ),
  );
}

const toLines = (value) => {
  if (Array.isArray(value)) return value.join("\n");
  if (value && typeof value === "object") {
    return Object.entries(value).map(([key, item]) => `${key}=${item}`).join("\n");
  }
  return value ?? "";
};

async function restartKongchi() {
  if (state.actionBusy) {
    toast("Another action is still running");
    return;
  }
  if (!confirm("Restart Kongchi? The console will reconnect when it is back.")) return;
  state.actionBusy = true;
  try {
    await api("/api/v1/ui/restart", { method: "POST" });
    toast("Kongchi restarting…");
    state.renderedTab = "";
    setTimeout(waitForKongchi, 1200);
  } catch (error) {
    toast(error.message, true);
    state.actionBusy = false;
  }
}

async function waitForKongchi() {
  for (let attempt = 0; attempt < 40; attempt += 1) {
    try {
      const response = await fetch("/health", { cache: "no-store" });
      if (response.ok) {
        location.reload();
        return;
      }
    } catch {
      // The old process is gone; keep waiting for the replacement.
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  state.actionBusy = false;
  toast("Kongchi did not come back; reload the page", true);
}

async function restartOpencode() {
  if (state.actionBusy) {
    toast("Another action is still running");
    return;
  }
  state.actionBusy = true;
  try {
    const data = await api("/api/v1/ui/opencode/restart", { method: "POST" });
    toast("OpenCode restarted");
    if (data.opencode?.last_error) toast(data.opencode.last_error, true);
    state.renderedTab = "";
    await refresh({ silent: true });
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.actionBusy = false;
  }
}

function requireNumbers(fields) {
  for (const [id, label] of fields) {
    const input = $(id);
    if (!input) continue;
    if (!input.value.trim() || !Number.isFinite(Number(input.value))) {
      toast(`${label} must be a number`, true);
      input.focus();
      return false;
    }
  }
  return true;
}

async function persistSettings(payload, message) {
  try {
    const data = await api("/api/v1/ui/settings", { method: "PUT", body: JSON.stringify(payload) });
    toast(message);
    if (data.host_warning) toast(data.host_warning, true);
    state.renderedTab = "";
    await renderSettings();
  } catch (error) {
    toast(error.message, true);
  }
}

async function generateGitKey(regenerate) {
  if (state.actionBusy) {
    toast("Another action is still running");
    return;
  }
  if (regenerate && !confirm("Regenerate the SSH key? The old key stops working for pushes.")) return;
  state.actionBusy = true;
  try {
    const data = await api("/api/v1/ui/settings/git/key", {
      method: "POST",
      body: JSON.stringify({ regenerate }),
    });
    toast(data.generated
      ? "SSH key generated — add the public key to your git host"
      : "SSH key already registered");
    state.renderedTab = "";
    await renderSettings();
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.actionBusy = false;
  }
}

/* WEB-005: the settings GET masks secrets. A secret field is sent only when
 * the user changed it: untouched keeps the masked display value (omitted →
 * the backend keeps the current secret), an empty field clears it, anything
 * else replaces it. The PUT contract itself is unchanged. */
function notifySettingsPayload() {
  const secrets = state.settingsSecrets || {};
  const payload = {
    ntfy_server: val("notify-ntfy-server"),
    ntfy_reminder_secs: num("notify-reminder-secs"),
  };
  for (const [field, id] of [
    ["ntfy_topic", "notify-ntfy-topic"],
    ["ntfy_token", "notify-ntfy-token"],
  ]) {
    const value = val(id).trim();
    const masked = (secrets[id] || "").trim();
    if (!value) payload[field] = "";
    else if (value !== masked) payload[field] = value;
  }
  return payload;
}

async function saveGeneralSettings() {
  if (!requireNumbers([
    ["scheduler-max", "Parallel agents"],
    ["build-queue-concurrency", "Parallel builds"],
    ["scheduler-implementer-timeout", "Implementer session timeout"],
    ["notify-reminder-secs", "Notification reminder interval"],
  ])) return;
  await persistSettings({
    scheduler: {
      enabled: checked("scheduler-enabled"),
      max_concurrent: num("scheduler-max"),
      auto_review: checked("scheduler-auto-review"),
      auto_merge: checked("scheduler-auto-merge"),
      require_redteam_for_landing: checked("scheduler-redteam"),
      require_integration_for_landing: checked("scheduler-integration"),
      implementer_timeout_secs: num("scheduler-implementer-timeout"),
    },
    build: {
      queue_concurrency: num("build-queue-concurrency"),
    },
    agents: {
      web_search: checked("agents-web-search"),
    },
    notify: notifySettingsPayload(),
    git: {
      ssh_key_path: val("git-ssh-key-path").trim(),
      github_token: val("git-github-token").trim(),
      github_api_base: val("git-github-api-base").trim(),
    },
  }, "General settings saved. Scheduler changes apply immediately; agent settings apply at the next OpenCode host start.");
}

async function saveModelSettings() {
  await persistSettings({
    models: {
      implementer: val("model-implementer"),
      reviewer: val("model-reviewer"),
      architect: val("model-architect"),
      redteam: val("model-redteam"),
      operator: val("model-operator"),
    },
  }, "Models saved. New runs and chat turns use the updated models immediately.");
}

async function saveAdvancedSettings() {
  if (!requireNumbers([
    ["scheduler-interval", "Poll interval"],
    ["sandbox-timeout", "Shell timeout"],
  ])) return;
  await persistSettings({
    scheduler: {
      interval_secs: num("scheduler-interval"),
    },
    sandbox: {
      shell_timeout_secs: num("sandbox-timeout"),
      cgroup_enabled: checked("sandbox-cgroup"),
    },
  }, "Advanced settings saved. Changes apply immediately.");
}

async function saveBrokerNetworking() {
  if (!requireNumbers([["broker-rate", "Per-client requests/min"]])) return;
  const providerLimits = {};
  for (const line of lines("broker-provider-rate")) {
    const [name, value] = line.split("=").map((part) => part.trim());
    if (name && value && Number.isFinite(Number(value))) providerLimits[name] = Number(value);
  }
  await persistSettings({
    broker: {
      bind: val("broker-bind"),
      public_url: val("broker-public"),
      allow_remote: checked("broker-allow-remote"),
      rate_limit_per_minute: num("broker-rate"),
      provider_rate_limits: providerLimits,
    },
  }, "Broker networking saved. Restart the daemon to apply.");
}

async function saveRepoSettings() {
  if (!state.repo) return;
  const payload = {
    path: state.repo,
    base_branch: val("repo-base"),
    // The landing-mode toggle is a radiogroup of buttons, not a form
    // control: read the active button's data-mode.
    landing_mode: $("repo-landing-mode")?.querySelector(".landing-option.active")?.dataset.mode || "land",
    paths: lines("repo-paths"),
    deny_paths: lines("repo-deny"),
    agent_timeout_enabled: checked("repo-agent-timeout"),
    agent_timeout_minutes: Number(val("repo-agent-timeout-minutes")) || 30,
    implementer_retry_enabled: checked("repo-implementer-retries"),
    implementer_retry_budget: Math.max(0, Number(val("repo-implementer-retry-budget")) || 0),
  };
  try {
    await api("/api/v1/ui/repos/settings", { method: "PUT", body: JSON.stringify(payload) });
    toast("Repository settings saved.");
  } catch (error) {
    toast(error.message, true);
  }
}

async function removeRepo() {
  if (!state.repo) return;
  if (!confirm(`Remove ${state.repo} from the console? Files are not touched.`)) return;
  try {
    await api(`/api/v1/ui/repos?path=${encodeURIComponent(state.repo)}`, { method: "DELETE" });
    state.repo = "";
    toast("Repository removed from the console");
    await refresh({ silent: true });
  } catch (error) {
    toast(error.message, true);
  }
}

/* -------------------------------------------------------------- providers */

function openProvider(provider = null) {
  const oauth = provider?.oauth || {};
  const oauthFields = h("div", { class: "form-grid one", id: "provider-oauth-fields" },
    fieldText("provider-token-url", "OAuth token URL", oauth.token_url || ""),
    fieldText("provider-client-id", "OAuth client id", oauth.client_id || ""),
    fieldText("provider-client-secret", "OAuth client secret (blank keeps existing)", "", "password"),
    fieldText("provider-refresh", "Refresh token (blank keeps existing)", "", "password"),
    fieldText("provider-scope", "OAuth scope", oauth.scope || ""),
    h("div", { class: "field" },
      h("label", { text: "OAuth auth style" }),
      h("select", { id: "provider-oauth-style" },
        ...["body", "basic"].map((style) => h("option", { value: style, selected: (oauth.auth_style || "body") === style, text: style })),
      ),
    ),
  );
  const fields = [
    fieldText("provider-name", "Provider id (deepseek, openai, …)", provider?.id || ""),
    fieldText("provider-upstream", "Upstream URL", provider?.upstream || ""),
    h("div", {
      class: "field-warning hidden",
      id: "provider-upstream-warning",
      text: "http is unencrypted — traffic travels in the clear; https is recommended.",
    }),
    h("div", { class: "field" },
      h("label", { text: "Auth style" }),
      h("select", { id: "provider-auth" },
        ...["bearer", "x-api-key", "oauth", "openai-oauth"].map((auth) =>
          h("option", { value: auth, selected: (provider?.auth || "bearer") === auth, text: auth }),
        ),
      ),
    ),
    fieldText("provider-credential", "API key (blank keeps existing)", "", "password"),
    fieldText("provider-models", "Models (comma separated, blank means all)", (provider?.models || []).join(", ")),
    h("div", { class: "divider" }),
    oauthFields,
  ];
  openModal(provider ? `Edit ${provider.id}` : "Add provider", fields, async () => {
    const name = val("provider-name").trim();
    const auth = val("provider-auth");
    const models = csv("provider-models");
    const payload = {
      upstream: val("provider-upstream").trim(),
      auth,
      credential: val("provider-credential") || null,
      models: models.length ? models : null,
      oauth: ["oauth", "openai-oauth"].includes(auth) ? {
        token_url: val("provider-token-url") || null,
        client_id: val("provider-client-id") || null,
        client_secret: val("provider-client-secret") || null,
        refresh_token: val("provider-refresh") || null,
        scope: val("provider-scope") || null,
        auth_style: val("provider-oauth-style"),
      } : null,
    };
    const data = await api(`/api/v1/ui/providers/${encodeURIComponent(name)}`, { method: "PUT", body: JSON.stringify(payload) });
    toast("Provider saved and applied");
    if (data.host_warning) toast(data.host_warning, true);
    state.renderedTab = "";
    await renderSettings();
  }, () => {
    const update = () => {
      const auth = val("provider-auth");
      $("provider-oauth-fields").classList.toggle("hidden", !["oauth", "openai-oauth"].includes(auth));
    };
    $("provider-auth").addEventListener("change", update);
    const upstreamInput = $("provider-upstream");
    const warnUnencrypted = () => {
      $("provider-upstream-warning").classList.toggle(
        "hidden",
        !upstreamInput.value.trim().toLowerCase().startsWith("http://"),
      );
    };
    upstreamInput.addEventListener("input", warnUnencrypted);
    if (provider) {
      const nameInput = $("provider-name");
      nameInput.disabled = true;
      nameInput.title = "Provider ids cannot be renamed; delete and re-create instead.";
    }
    update();
    warnUnencrypted();
  });
}

async function deleteProvider(name) {
  if (state.actionBusy) {
    toast("Another action is still running");
    return;
  }
  if (!confirm(`Remove provider ${name}? Broker clients using it will fail.`)) return;
  state.actionBusy = true;
  try {
    const data = await api(`/api/v1/ui/providers/${encodeURIComponent(name)}`, { method: "DELETE" });
    toast("Provider removed and applied");
    if (data.host_warning) toast(data.host_warning, true);
    state.renderedTab = "";
    await renderSettings();
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.actionBusy = false;
  }
}

/* ------------------------------------------------------------------ hosts */

function openHost() {
  openModal("Create broker client", [
    fieldText("host-name", "Client name", ""),
    fieldText("host-providers", "Allowed providers (comma separated, blank means all)", ""),
    fieldText("host-models", "Allowed models (comma separated, blank means all)", ""),
  ], async () => {
    const data = await api("/api/v1/ui/hosts", {
      method: "POST",
      body: JSON.stringify({
        name: val("host-name").trim(),
        providers: csv("host-providers").length ? csv("host-providers") : null,
        models: csv("host-models").length ? csv("host-models") : null,
      }),
    });
    state.hostToken = { name: data.host.name, token: data.token };
    toast("Broker client created");
    state.renderedTab = "";
    await renderSettings();
  });
}

async function hostAction(name, action) {
  if (state.actionBusy) {
    toast("Another action is still running");
    return;
  }
  if (action === "delete" && !confirm(`Delete broker client ${name}? Its token stops working immediately.`)) return;
  if (action === "rotate" && !confirm(`Rotate ${name}'s token? The old token stops working immediately.`)) return;
  state.actionBusy = true;
  try {
    const data = await api(`/api/v1/ui/hosts/${encodeURIComponent(name)}/${action}`, { method: "POST" });
    if (data.token) state.hostToken = { name, token: data.token };
    if (action === "delete" && state.hostToken?.name === name) state.hostToken = null;
    if (data.host_warning) toast(data.host_warning, true);
    toast(`Client ${action === "rotate" ? "rotated" : action + "d"}`);
    state.renderedTab = "";
    await renderSettings();
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.actionBusy = false;
  }
}

/* -------------------------------------------------------------------- repos */

/* The new-repository setup menu: type a path (folder suggestions appear as
 * you type), optionally give an origin remote address, and the daemon
 * initializes git in that folder and registers it with the console. */
function openAddRepo() {
  const suggestBox = h("div", { class: "repo-suggest", hidden: true });
  let suggestTimer = null;
  let suggestSeq = 0;
  const hideSuggestions = () => {
    suggestBox.replaceChildren();
    suggestBox.hidden = true;
  };
  const loadSuggestions = async (input) => {
    const seq = ++suggestSeq;
    let dirs = [];
    try {
      const data = await api(`/api/v1/ui/repos/suggest?path=${encodeURIComponent(input.value.trim())}`);
      dirs = data.dirs || [];
    } catch (_error) {
      dirs = [];
    }
    // Drop stale responses so a slow earlier query cannot overwrite a newer
    // one, and never populate a field the user has already left.
    if (seq !== suggestSeq || !input.isConnected) return;
    if (!dirs.length) {
      hideSuggestions();
      return;
    }
    suggestBox.replaceChildren(...dirs.map((dir) => h("button", {
      class: "repo-suggest-item",
      type: "button",
      title: dir,
      text: dir,
      onmousedown: (event) => {
        // mousedown runs before blur, and preventDefault keeps the input
        // focused so the choice fills the field without dismissing the menu.
        event.preventDefault();
        input.value = dir;
        hideSuggestions();
      },
    })));
    suggestBox.hidden = false;
  };
  const pathInput = h("input", {
    id: "repo-path",
    type: "text",
    value: "",
    placeholder: "/home/you/my-project",
    autocomplete: "off",
    oninput: () => {
      clearTimeout(suggestTimer);
      suggestTimer = setTimeout(() => loadSuggestions(pathInput), 150);
    },
    onblur: () => {
      clearTimeout(suggestTimer);
      suggestTimer = setTimeout(hideSuggestions, 150);
    },
    onkeydown: (event) => {
      if (event.key === "Escape") hideSuggestions();
    },
  });
  openModal("New repository", [
    h("div", { class: "field" },
      h("span", { class: "new-repo-note", text: "New repo — Kongchi initializes git in this folder." }),
    ),
    h("div", { class: "field" },
      h("label", { for: "repo-path", text: "Repository folder" }),
      pathInput,
      suggestBox,
    ),
    h("div", { class: "field" },
      h("label", { for: "repo-origin", text: "Origin remote URL (optional)" }),
      h("input", {
        id: "repo-origin",
        type: "text",
        value: "",
        placeholder: "git@your-git-host:you/repo.git",
      }),
      h("p", { class: "hint", text: "Wired up as the origin remote right after git init. Leave empty to skip." }),
    ),
  ], async () => {
    const path = val("repo-path").trim();
    if (!path) throw new Error("Enter a repository path");
    const data = await api("/api/v1/ui/repos/setup", {
      method: "POST",
      body: JSON.stringify({ path, origin_url: val("repo-origin").trim() || null }),
    });
    toast("Repository created");
    state.repo = data.repo?.path || "";
    state.usageReady = false;
    state.usageRendered = false;
    state.archiveData = null;
    state.archiveError = null;
    state.archiveLoading = false;
    state.archiveSeq += 1;
    await refresh({ silent: true });
  });
}

/* ------------------------------------------------------------------- modal */

function openModal(title, fields, onSubmit, after = null) {
  const generation = ++modalGeneration;
  const form = $("modal-form");
  form.replaceChildren(
    h("h2", { text: title }),
    h("div", { class: "form-grid one" }, ...fields),
    h("div", { class: "form-actions" },
      h("button", { class: "btn ghost", type: "button", text: "Cancel", onclick: () => $("modal").close() }),
      h("button", { class: "btn orange", type: "submit", value: "save", text: "Save" }),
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
  if (after) after(form);
  return generation;
}

function openLoadingModal(title) {
  return openInfoModal(title, [h("div", { class: "empty", text: "Loading…" })]);
}

/* Clicking the backdrop — the area outside the dialog box — closes the modal,
   matching the Escape key and the Close button. The press must also start on
   the backdrop so a text-selection drag that begins inside the content and
   ends outside does not dismiss the window. */
let modalBackdropPress = false;
$("modal").addEventListener("mousedown", (event) => {
  modalBackdropPress = event.target === $("modal");
});
$("modal").addEventListener("click", (event) => {
  if (event.target === $("modal") && modalBackdropPress) $("modal").close();
});

function openInfoModal(title, nodes, actions = null) {
  const generation = ++modalGeneration;
  const form = $("modal-form");
  form.replaceChildren(
    h("h2", { text: title }),
    h("div", { class: "form-grid one" }, ...nodes),
    /* Extra actions sit on the same footer line as Close: action left,
       Close right, instead of stacking on separate lines. */
    h("div", { class: `form-actions${actions?.length ? " split" : ""}` },
      ...(actions || []),
      h("button", { class: "btn ghost", type: "button", text: "Close", onclick: () => $("modal").close() }),
    ),
  );
  form.onsubmit = (event) => {
    event.preventDefault();
    $("modal").close();
  };
  $("modal").showModal();
  return generation;
}

/* -------------------------------------------------------------------- chat */

async function renderOperator(seq) {
  if (seq !== undefined && (seq !== state.refreshSeq || state.tab !== "operator")) return;
  const page = h("div", { class: "operator-page" },
    h("div", { class: "operator-status", id: "operator-status" },
      h("span", { class: "dot" }),
      h("span", { id: "operator-status-text", text: "Idle" }),
      h("div", { class: "operator-actions", id: "operator-actions" }),
      button("+", resetOperatorChat, "btn small ghost operator-new-chat", state.chatBusy || !state.repo, "New chat"),
    ),
    h("div", { class: "chat-log", id: "chat-log" }),
    h("form", { class: "chat-form", id: "chat-form", onsubmit: sendChat },
      h("textarea", {
        id: "chat-input",
        rows: "3",
        placeholder: "Ask the operator to plan a run, create tasks, or report status…",
        onkeydown: (event) => {
          if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
            event.preventDefault();
            $("chat-form")?.requestSubmit();
          }
        },
      }),
      h("div", { class: "chat-attach" },
        h("label", { class: "btn small ghost", for: "chat-image" }, "Attach images"),
        h("input", {
          id: "chat-image",
          type: "file",
          accept: "image/*",
          multiple: true,
          class: "hidden-file",
          onchange: readChatImages,
        }),
        h("span", { class: "dim", text: "Enter sends · Shift+Enter adds a line · PNG, JPEG, GIF, or WebP; vision depends on the selected model." }),
      ),
      h("div", { class: "attach-previews", id: "chat-previews" }),
      h("button", { class: "btn orange", type: "submit", id: "chat-send", text: "Send" }),
    ),
  );
  view.replaceChildren(page);
  await loadChat();
  await refreshOperatorActivity();
}

const repoName = (path) => path.split("/").filter(Boolean).pop() || path;

function renderChatPreviews() {
  const host = $("chat-previews");
  if (!host) return;
  host.replaceChildren(...state.chatImages.map((src, index) =>
    h("div", { class: "attach-preview" },
      isDataImageUrl(src)
        ? h("img", { src, alt: "Pending image attachment" })
        : h("span", { class: "dim", text: "Pending image unavailable" }),
      button("Remove", () => {
        state.chatImages.splice(index, 1);
        renderChatPreviews();
      }, "btn small ghost"),
    )));
}

function readChatImages(event) {
  const files = [...(event.target.files || [])];
  event.target.value = "";
  if (state.chatImages.length + files.length > 4) {
    toast("At most four images per message", true);
    return;
  }
  for (const file of files) {
    if (!file.type.startsWith("image/")) {
      toast(`${file.name} is not an image`, true);
      continue;
    }
    if (file.size > 2 * 1024 * 1024) {
      toast(`${file.name} is over 2 MiB`, true);
      continue;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === "string") {
        state.chatImages.push(reader.result);
        renderChatPreviews();
      }
    };
    reader.onerror = () => toast(`Could not read ${file.name}`, true);
    reader.readAsDataURL(file);
  }
}

async function resetOperatorChat() {
  if (!state.repo || state.chatBusy) return;
  if (!confirm(`Start a new operator chat for ${repoName(state.repo)}?`)) return;
  try {
    await api(`/api/v1/ui/chat?repo=${encodeURIComponent(state.repo)}`, { method: "DELETE" });
    toast("Operator chat cleared");
    await loadChat();
  } catch (error) {
    toast(error.message, true);
  }
}

function showChatRepoPicker(log, message) {
  log.replaceChildren();
  appendChat("system", message);
  if (!state.repos.length) {
    appendChat("system", "Loading repositories…");
    return;
  }
  const chooser = h("div", { class: "chat-repos" },
    ...state.repos.map((repo) => h("button", {
      class: "btn small",
      type: "button",
      text: repo.name,
      title: repo.path,
      onclick: () => selectRepo(repo.path),
    })),
  );
  log.append(chooser);
  log.scrollTop = log.scrollHeight;
}

const OPERATOR_TOOL_LABELS = {
  task_create: "Creating task",
  run_create: "Creating run",
  task_update_state: "Updating task",
  agent_message: "Messaging agent",
  operator_inbox: "Reading agent messages",
  operator_ack: "Acknowledging message",
  review_inbox: "Reading reviews",
  note_write: "Writing note",
  note_move: "Moving note",
  note_delete: "Deleting note",
  note_pin: "Pinning note",
  playbook_read: "Reading playbook",
  playbook_propose: "Proposing playbook",
  task_list: "Listing tasks",
  run_list: "Listing runs",
  run_get: "Reading run",
  operator_context: "Reading repo context",
};

function operatorToolLabel(name) {
  const normalized = String(name || "tool")
    .replace(/^kongchi[_-]/, "")
    .replaceAll("-", "_");
  return OPERATOR_TOOL_LABELS[normalized] || normalized.replaceAll("_", " ");
}

function operatorActivityText(data) {
  if (!data.active) return "Idle";
  const activity = data.activity;
  if (!activity) return "Working…";
  if (activity.kind === "tool") {
    const label = operatorToolLabel(activity.name);
    const status = activity.status && activity.status !== "running" ? ` · ${activity.status}` : "";
    return activity.detail ? `${label}${status} — ${activity.detail}` : `${label}${status}`;
  }
  if (activity.kind === "text") return short(activity.text, 160);
  return data.active ? "Working…" : "Idle";
}

function renderOperatorActivity(data) {
  const status = $("operator-status");
  if (!status) return;
  status.classList.toggle("running", Boolean(data.active));
  const text = $("operator-status-text");
  if (text) text.textContent = operatorActivityText(data);
  const host = $("operator-actions");
  if (host) {
    const actions = data.actions || [];
    host.replaceChildren(...actions.slice(-5).map((action) =>
      h("span", {
        class: `operator-action ${safeClassToken(action.status, "")}`,
        title: action.detail || "",
        text: operatorToolLabel(action.name),
      }),
    ));
  }
}

async function refreshOperatorActivity() {
  if (!state.user || !state.repo || state.tab !== "operator" || state.operatorActivityBusy) return;
  const repo = state.repo;
  state.operatorActivityBusy = true;
  try {
    const data = await api(`/api/v1/ui/chat/activity?repo=${encodeURIComponent(repo)}`);
    if (repo !== state.repo || state.tab !== "operator") return;
    renderOperatorActivity(data);
  } catch {
    // Transient while the managed host restarts.
  } finally {
    state.operatorActivityBusy = false;
  }
}

async function loadChat() {
  const input = $("chat-input");
  const send = $("chat-send");
  if (!state.repo) {
    input.disabled = true;
    send.disabled = true;
    showChatRepoPicker($("chat-log"), "Each repository has its own operator and chat history. Choose one:");
    return;
  }
  input.disabled = false;
  send.disabled = state.chatBusy;
  const log = $("chat-log");
  const requested = state.repo;
  state.chatImages = [];
  renderChatPreviews();
  try {
    const data = await api(`/api/v1/ui/chat?repo=${encodeURIComponent(requested)}`);
    if (requested !== state.repo) return;
    log.replaceChildren();
    if (data.warning) appendChat("system", data.warning);
    for (const message of data.messages || []) appendChat(message.role, message.text, message.images || []);
    if (!(data.messages || []).length) {
      appendChat("system", `Operator for ${repoName(requested)}. Ask for a status summary, a run plan, or task changes. It can only see and change this repository.`);
    }
    const bottom = () => { log.scrollTop = log.scrollHeight; };
    bottom();
    requestAnimationFrame(bottom);
  } catch (error) {
    if (requested === state.repo) appendChat("system", error.message);
  }
}

function renderInline(parent, text) {
  const pattern = /(\*\*[^*]+\*\*|`[^`]+`|\[\[[^\]]+\]\])/g;
  let last = 0;
  let match;
  while ((match = pattern.exec(text)) !== null) {
    if (match.index > last) parent.append(text.slice(last, match.index));
    const token = match[0];
    if (token.startsWith("**")) parent.append(h("strong", { text: token.slice(2, -2) }));
    else if (token.startsWith("[[")) parent.append(noteLinkNode(token.slice(2, -2)));
    else parent.append(h("code", { text: token.slice(1, -1) }));
    last = match.index + token.length;
  }
  if (last < text.length) parent.append(text.slice(last));
}

// Wiki-style note links: [[note/path]] or [[note/path|label]]. The target is
// normalized the same way note paths are (lowercase, whitespace and invalid
// characters become dashes) so "My Note" links to my-note.
function normalizeNoteLinkPath(raw) {
  const segments = String(raw ?? "")
    .trim()
    .split("/")
    .map((part) =>
      part
        .toLowerCase()
        .replace(/[^a-z0-9._-]+/g, "-")
        .replace(/-+/g, "-")
        .replace(/^-|-$/g, ""));
  if (!segments.length || segments.some((segment) => !segment || segment === "." || segment === "..")) {
    return null;
  }
  return segments.join("/");
}

function noteLinkNode(token) {
  const bar = token.indexOf("|");
  const target = bar === -1 ? token : token.slice(0, bar);
  const label = bar === -1 ? "" : token.slice(bar + 1);
  const path = normalizeNoteLinkPath(target);
  return h("button", {
    class: "note-link",
    type: "button",
    title: path ? `Open note ${path}` : "Note link",
    onclick: () => openNoteAtPath(path),
    text: label.trim() || target.trim(),
  });
}

// Open a note by path from anywhere in the console. If the note is not in
// the loaded set, fetch by prefix and select the closest match.
async function openNoteAtPath(path) {
  if (!path) {
    toast("Note link has no usable path", true);
    return;
  }
  const select = (note) => {
    state.pendingNotePath = note.path;
    state.noteSelection = note.path;
    if (state.tab !== "notes") location.hash = "notes";
    else renderNotesView();
  };
  const loaded = (state.notesData?.notes || []).find((note) => note.path === path);
  if (loaded) {
    select(loaded);
    return;
  }
  try {
    const data = await api(`/api/v1/ui/repos/notes${repoQuery()}${repoQuery() ? "&" : "?"}prefix=${encodeURIComponent(path)}`);
    const match = (data.notes || []).find((note) => note.path === path) || (data.notes || [])[0];
    if (!match) {
      toast(`Note ${path} not found`, true);
      return;
    }
    select(match);
  } catch (error) {
    toast(`Could not open note ${path}: ${error.message}`, true);
  }
}

function tableCells(line) {
  let text = line.trim();
  if (text.startsWith("|")) text = text.slice(1);
  if (text.endsWith("|")) text = text.slice(0, -1);
  return text.split("|").map((cell) => cell.trim());
}

function isTableSeparator(line) {
  const cells = tableCells(line);
  return cells.length > 0 && cells.every((cell) => /^:?-{3,}:?$/.test(cell));
}

function inlineNode(tag, text) {
  const node = h(tag);
  renderInline(node, text);
  return node;
}

function renderMarkdown(text) {
  const fragment = document.createDocumentFragment();
  const lines = String(text ?? "").split("\n");
  let fence = null;
  let code = [];
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (line.trimStart().startsWith("```")) {
      if (fence) {
        fragment.append(h("pre", { class: "md-code" }, h("code", { text: code.join("\n") })));
        fence = null;
        code = [];
      } else {
        fence = line.trim().slice(3) || "code";
      }
      continue;
    }
    if (fence) {
      code.push(line);
      continue;
    }
    if (line.includes("|") && index + 1 < lines.length && isTableSeparator(lines[index + 1])) {
      const headers = tableCells(line);
      const rows = [];
      let row = index + 2;
      while (row < lines.length && lines[row].includes("|") && lines[row].trim()) {
        rows.push(tableCells(lines[row]));
        row += 1;
      }
      const table = h("table", { class: "md-table" },
        h("thead", {}, h("tr", {}, ...headers.map((header) => inlineNode("th", header)))),
        h("tbody", {}, ...rows.map((cells) => h("tr", {},
          ...headers.map((_, column) => inlineNode("td", cells[column] || "")),
        ))),
      );
      fragment.append(h("div", { class: "md-table-wrap" }, table));
      index = row - 1;
      continue;
    }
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

function appendChat(role, text, images = []) {
  const log = $("chat-log");
  if (role === "handoff") {
    const match = String(text).match(/^Operator message \S+ from task (\S+)/);
    const summary = match ? `from ${match[1]}` : short(String(text).split("\n").find((line) => line.trim()) || "Agent handoff", 100);
    const details = h("details", { class: "msg handoff" },
      h("summary", {},
        h("span", { class: "role", text: "Agent handoff" }),
        h("span", { class: "truncate", text: summary }),
      ),
      h("div", { class: "msg-body" }, renderMarkdown(text)),
    );
    log.append(details);
    log.scrollTop = log.scrollHeight;
    return;
  }
  const body = h("div", { class: "msg-body" });
  if (role === "user") body.append(text);
  else body.append(renderMarkdown(text));
  if (images.length) {
    body.append(h("div", { class: "msg-images" },
      ...images.map((src) => isDataImageUrl(src)
        ? h("img", { src, alt: "Attached image", loading: "lazy" })
        : h("span", { class: "chip", text: "Image unavailable" })),
    ));
  }
  const label = { user: "Request", assistant: "Operator", system: "Notice", handoff: "Agent handoff" }[role] || role;
  log.append(h("div", { class: `msg ${safeClassToken(role, "")}` },
    h("span", { class: "role", text: label }),
    body,
  ));
  log.scrollTop = log.scrollHeight;
}

async function sendChat(event) {
  event.preventDefault();
  if (state.chatBusy) return;
  if (!state.repo) {
    toast("Select a repository for the operator", true);
    return;
  }
  const input = $("chat-input");
  const message = input.value.trim();
  if (!message) return;
  const requested = state.repo;
  const images = state.chatImages.slice();
  input.value = "";
  appendChat("user", `[${state.user?.name || "operator"}] ${message}`, images);
  state.chatImages = [];
  renderChatPreviews();
  state.chatBusy = true;
  $("chat-send").disabled = true;
  const pending = h("div", { class: "msg assistant pending" },
    h("span", { class: "role", text: "operator" }),
    h("div", { class: "msg-body", text: "Working…" }),
  );
  state.operatorPending = pending;
  $("chat-log").append(pending);
  $("chat-log").scrollTop = $("chat-log").scrollHeight;
  refreshOperatorActivity();
  try {
    const data = await api(`/api/v1/ui/chat?repo=${encodeURIComponent(requested)}`, {
      method: "POST",
      body: JSON.stringify({ message, repo: requested, images }),
    });
    pending.remove();
    state.operatorPending = null;
    if (requested === state.repo) {
      appendChat("assistant", data.reply || "(no reply)");
      refresh({ silent: true });
    } else {
      await loadChat();
    }
  } catch (error) {
    pending.remove();
    state.operatorPending = null;
    if (requested === state.repo) appendChat("system", error.message);
    else await loadChat();
  } finally {
    state.chatBusy = false;
    $("chat-send").disabled = false;
    $("chat-input")?.focus();
    refreshOperatorActivity();
  }
}

/* -------------------------------------------------------------------- auth */

function isAdmin() {
  return Boolean(state.user?.is_admin);
}

function showAuth(message = "", setup = false) {
  state.setupRequired = Boolean(setup);
  state.user = null;
  $("user-badge").classList.add("hidden");
  if ($("modal").open) $("modal").close();
  $("auth-screen").classList.remove("hidden");
  $("auth-title").textContent = setup ? "Create administrator" : "Sign in";
  // The hint only earns its space during first-run setup; the plain sign-in
  // form needs no explanation above the fields.
  $("auth-hint").textContent = setup
    ? "This Kongchi console has no users yet. Create the first administrator."
    : "";
  $("auth-hint").classList.toggle("hidden", !setup);
  $("auth-color-row").classList.toggle("hidden", !setup);
  $("auth-code-row").classList.toggle("hidden", !setup);
  $("auth-submit").textContent = setup ? "Create administrator" : "Sign in";
  $("auth-password").autocomplete = setup ? "new-password" : "current-password";
  $("auth-color").value = "#e8792f";
  $("auth-setup-code").value = "";
  $("auth-name").value = "";
  $("auth-password").value = "";
  $("auth-error").classList.toggle("hidden", !message);
  $("auth-error").textContent = message;
  setTimeout(() => $("auth-name")?.focus(), 0);
}

function hideAuth() {
  $("auth-screen").classList.add("hidden");
}

function applyUserUi() {
  if (!state.user) return;
  const badge = $("user-badge");
  badge.replaceChildren(
    h("span", { class: "user-dot", style: `background:${safeColor(state.user.color, "#e8792f")}` }),
    h("span", { class: "user-name", text: state.user.name }),
  );
  badge.title = state.user.is_admin ? `${state.user.name} (admin)` : state.user.name;
  badge.setAttribute("aria-label", badge.title);
  badge.classList.remove("hidden");
  document.querySelectorAll("#main-tabs .tab").forEach((tab) => {
    if (["diagnostics", "usage"].includes(tab.dataset.tab)) {
      tab.classList.toggle("hidden", !isAdmin());
    }
  });
  if (!isAdmin()) {
    state.settingsTab = "users";
    if (["diagnostics", "usage"].includes(state.tab)) {
      state.tab = "overview";
      if (location.hash !== "#overview") location.hash = "overview";
    }
  }
}

async function submitAuth(event) {
  event.preventDefault();
  if (state.authBusy) return;
  const name = $("auth-name").value.trim();
  const password = $("auth-password").value;
  if (!name || !password) {
    $("auth-error").textContent = "Name and password are required.";
    $("auth-error").classList.remove("hidden");
    return;
  }
  state.authBusy = true;
  $("auth-submit").disabled = true;
  $("auth-error").classList.add("hidden");
  try {
    const setup = state.setupRequired;
    const data = await api(setup ? "/api/v1/auth/setup" : "/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({
        name,
        password,
        color: setup ? $("auth-color").value : undefined,
        setup_code: setup ? $("auth-setup-code").value.trim() : undefined,
      }),
    });
    state.user = data.user;
    hideAuth();
    startConsole();
  } catch (error) {
    $("auth-error").textContent = error.message;
    $("auth-error").classList.remove("hidden");
  } finally {
    state.authBusy = false;
    $("auth-submit").disabled = false;
  }
}

async function signOut() {
  try {
    await api("/api/v1/auth/logout", { method: "POST" });
  } catch {
    // The local session is gone either way.
  }
  state.user = null;
  location.reload();
}

async function bootAuth() {
  try {
    const data = await api("/api/v1/auth/me");
    state.setupRequired = Boolean(data.setup_required);
    if (data.user) {
      state.user = data.user;
      hideAuth();
      startConsole();
    } else {
      showAuth("", state.setupRequired);
    }
  } catch (error) {
    showAuth(`Cannot reach the Kongchi daemon: ${error.message}`);
  }
}

/* -------------------------------------------------------------------- boot */

function startConsole() {
  if (!state.user) return;
  applyUserUi();
  if (!state.consoleStarted) {
    state.consoleStarted = true;
    document.querySelectorAll("#main-tabs .tab").forEach((item) => {
      const active = item.dataset.tab === state.tab;
      item.classList.toggle("active", active);
      item.setAttribute("aria-selected", String(active));
    });
    document.addEventListener("keydown", (event) => {
      if (!state.user) return;
      if (!(event.ctrlKey || event.metaKey) || event.key.toLowerCase() !== "k") return;
      event.preventDefault();
      if (state.tab === "search") $("search-input")?.focus();
      else location.hash = "search";
    });
    // One 5 s cadence for data views. Settings and diagnostics are static
    // forms, and the operator has its own lightweight activity poll, so
    // neither is re-rendered under the user's cursor. Hidden tabs and open
    // modals pause.
    const POLL_INTERVAL_MS = 5000;
    setInterval(() => {
      if (!state.user || document.hidden || state.actionBusy || state.chatBusy) return;
      if (state.tab === "settings" || state.tab === "diagnostics" || state.tab === "operator") return;
      if ($("modal").open) return;
      refresh();
    }, POLL_INTERVAL_MS);
    setInterval(() => {
      if (!state.user || document.hidden || state.tab !== "operator" || !state.repo) return;
      refreshOperatorActivity();
    }, POLL_INTERVAL_MS);
    document.addEventListener("visibilitychange", () => {
      if (!state.user || document.hidden) return;
      refresh();
      if (state.tab === "operator") refreshOperatorActivity();
    });
  }
  view.replaceChildren(section("Loading", h("div", { class: "empty", text: "Reading local state…" })));
  refreshPushStatus();
  refresh();
}

$("auth-form").addEventListener("submit", submitAuth);
bootAuth();
