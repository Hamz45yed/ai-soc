/**
 * Sable end-to-end browser suite.
 *
 * Starts the built API (which also serves the built web app) on a throwaway
 * SQLite database, resets that database before every test, and drives the real
 * UI in Chromium through Playwright. Console errors, page errors, failed
 * requests and unexpected HTTP errors fail the test that produced them.
 *
 * Usage:
 *   npm run test:e2e          # builds first, then runs this file
 *   node scripts/e2e.mjs      # against an existing build
 *
 * Requirements: `npx playwright install chromium`.
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { chromium } from "playwright";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PORT = Number(process.env.E2E_PORT || 8798);
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = path.join(ROOT, ".tmp");
const DB_PATH = path.join(TMP, `e2e-${process.pid}.db`);
const WEB_DIST = path.join(ROOT, "apps", "web", "dist", "index.html");
const API_DIST = path.join(ROOT, "apps", "api", "dist", "index.js");

if (!fs.existsSync(WEB_DIST) || !fs.existsSync(API_DIST)) {
  console.error("Missing build output. Run `npm run build` first (or use `npm run test:e2e`).");
  process.exit(1);
}

fs.mkdirSync(TMP, { recursive: true });
for (const suffix of ["", "-wal", "-shm"]) fs.rmSync(`${DB_PATH}${suffix}`, { force: true });

const { openDatabase } = await import(pathToFileURL(path.join(ROOT, "apps", "api", "dist", "db.js")).href);
const { resetAndSeed } = await import(pathToFileURL(path.join(ROOT, "apps", "api", "dist", "seed.js")).href);

function resetDatabase() {
  const db = openDatabase(DB_PATH);
  try {
    resetAndSeed(db);
  } finally {
    db.close();
  }
}

/* ------------------------------ test registry ----------------------------- */

const tests = [];
function test(name, fn, options = {}) {
  tests.push({ name, fn, ...options });
}

/* --------------------------------- server --------------------------------- */

const server = spawn(process.execPath, ["apps/api/dist/index.js"], {
  cwd: ROOT,
  env: {
    ...process.env,
    PORT: String(PORT),
    HOST: "127.0.0.1",
    DATABASE_PATH: DB_PATH,
    AI_PROVIDER: "local",
    WAZUH_MODE: "demo",
    NODE_ENV: "test",
  },
  stdio: ["ignore", "pipe", "pipe"],
});

let serverLog = "";
server.stdout.on("data", (chunk) => {
  serverLog += chunk.toString();
});
server.stderr.on("data", (chunk) => {
  serverLog += chunk.toString();
});

const E2E_USER = "maya";
const E2E_PASSWORD = "Sable-Test-Password-1";
const E2E_DISPLAY_NAME = "Maya Chen";

async function waitForServer() {
  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline) {
    if (server.exitCode != null) throw new Error(`Server exited early with code ${server.exitCode}:\n${serverLog}`);
    try {
      const response = await fetch(`${BASE}/api/health`);
      if (response.ok) return;
    } catch {
      // not listening yet
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`Server did not become ready on ${BASE}:\n${serverLog}`);
}

async function ensureTestAccount() {
  const status = await (await fetch(`${BASE}/api/auth/status`)).json();
  if (!status.setupRequired) return;
  for (let i = 0; i < 60; i += 1) {
    if (/First-run setup code: ([A-Z2-9-]+)/.test(serverLog)) break;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  const match = serverLog.match(/First-run setup code: ([A-Z2-9-]+)/);
  assert.ok(match, `setup code should be printed to the server console:\n${serverLog}`);
  const response = await fetch(`${BASE}/api/auth/setup`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      name: E2E_DISPLAY_NAME,
      username: E2E_USER,
      password: E2E_PASSWORD,
      setupCode: match[1],
    }),
  });
  assert.equal(response.status, 201, "test analyst account should be created");
}

async function loginContext(context) {
  const response = await context.request.post(`${BASE}/api/auth/login`, {
    data: { username: E2E_USER, password: E2E_PASSWORD },
  });
  assert.equal(response.status(), 200, "test analyst login should succeed");
}

/* --------------------------------- helpers -------------------------------- */

function waitUntil(fn, message, timeout = 8000) {
  return new Promise((resolve, reject) => {
    const started = Date.now();
    let lastError;
    const tick = async () => {
      try {
        const value = await fn();
        if (value) return resolve(value);
      } catch (error) {
        lastError = error;
      }
      if (Date.now() - started > timeout) {
        return reject(new Error(`Timed out waiting for ${message}${lastError ? ` (${lastError.message.split("\n")[0]})` : ""}`));
      }
      setTimeout(tick, 50);
    };
    void tick();
  });
}

function currentRoute(page) {
  const url = new URL(page.url());
  return `${url.pathname}${url.search}`;
}

async function goto(page, route) {
  await page.goto(`${BASE}${route}`, { waitUntil: "networkidle" });
}

async function waitForRoute(page, expected, timeout = 8000) {
  await waitUntil(
    () => currentRoute(page) === expected,
    `route ${expected} (currently ${currentRoute(page)})`,
    timeout,
  );
}

async function expectText(locator, pattern, message = "") {
  const expected = typeof pattern === "string" ? pattern.replace(/\s+/g, " ") : pattern;
  await waitUntil(async () => {
    const text = (await locator.innerText()).replace(/\s+/g, " ");
    return typeof expected === "string" ? text.includes(expected) : expected.test(text);
  }, `${message || "text"} ${pattern}`);
}

async function expectHidden(locator, message = "hidden element") {
  await waitUntil(async () => !(await locator.isVisible()), message);
}

async function apiJson(page, route, expectedStatus = 200) {
  const response = await page.request.get(`${BASE}${route}`);
  assert.equal(response.status(), expectedStatus, `GET ${route} should return ${expectedStatus}`);
  return response.json();
}

async function apiSend(page, method, route, data, expectedStatus = 200) {
  const response = await page.request.fetch(`${BASE}${route}`, {
    method,
    ...(data === undefined ? {} : { data }),
  });
  assert.equal(response.status(), expectedStatus, `${method} ${route} should return ${expectedStatus}`);
  return response.json();
}

async function waitForAssistant(page, previousCount = 0) {
  await waitUntil(
    async () => (await page.locator(".msg--assistant .msg__content").count()) > previousCount,
    "assistant reply",
    10_000,
  );
  return page.locator(".msg--assistant .msg__content").last();
}

async function openPalette(page) {
  await page.keyboard.press("Control+k");
  const dialog = page.getByRole("dialog", { name: "Search Sable" });
  await dialog.waitFor({ state: "visible" });
  const input = dialog.locator(".palette__input");
  await waitUntil(async () => input.evaluate((el) => el === document.activeElement), "palette input focused");
  return dialog;
}

/* ================================== TESTS ================================= */

/* -------------------------------- overview -------------------------------- */

test("overview: renders KPIs, shift tape, brief, attention list, cases and tactics", async ({ page }) => {
  await goto(page, "/");
  await page.getByRole("heading", { level: 1, name: /Maya\.$/ }).waitFor();
  assert.match(await page.locator("h1").innerText(), /^(Good|Still up|Welcome back)/);

  const kpiText = await page.locator(".kpi-strip").innerText();
  for (const label of ["Waiting on you", "Active investigations", "Triaged by AI", "Agents online"]) {
    assert.ok(kpiText.includes(label), `missing KPI ${label}`);
  }
  assert.match(kpiText, /Waiting on you\s+18/);
  assert.match(kpiText, /Active investigations\s+4/);
  assert.match(kpiText, /Triaged by AI\s+97/);
  assert.match(kpiText, /Agents online\s+12\s*\/ 14/);
  assert.ok(kpiText.includes("2 offline: backup-nas-01, legacy-erp-01"));

  assert.equal(await page.locator(".tape__col").count(), 24);
  await expectText(page.locator(".tape-panel .panel__sub"), "17 alerts in the last 24 hours");

  const attention = page.locator(".attn-row");
  assert.equal(await attention.count(), 5);
  assert.match(await attention.first().innerText(), /ALT-7001/);
  await expectText(page.locator(".attention-panel"), "Needs your judgment");

  await expectText(page.locator(".brief-panel"), "Credential stuffing reached root on jumphost-01");
  assert.equal(await page.locator(".brief-panel__list li").count(), 3);
  await expectText(page.locator(".brief-panel"), "Local engine");

  const cases = page.locator(".case-row");
  assert.equal(await cases.count(), 4);
  await expectText(page.locator(".case-list"), "INV-2041");

  const tactics = page.locator(".tactic-row");
  assert.ok((await tactics.count()) > 0, "expected tactic pressure rows");
  assert.ok((await page.locator(".tactic-row__name").first().innerText()).length > 2);

  assert.equal(await page.locator(".sidebar").getByRole("link", { name: /Overview/ }).getAttribute("aria-current"), "page");
  await expectText(page.locator(".mode-pill"), "Demo data");
});

test("overview: 24h/7d range toggle re-renders the shift tape and tooltip", async ({ page }) => {
  await goto(page, "/");
  const bars = page.locator(".tape__col");

  await page.getByRole("button", { name: "7 days" }).click();
  // The 7-day window starts at local midnight six days ago, so its total can
  // be 35 or 36 depending on the time of day the test runs.
  await expectText(page.locator(".tape-panel .panel__sub"), /Daily, by severity · \d+ alerts in the last 7 days/);
  assert.equal(await bars.count(), 7);
  assert.equal(await page.getByRole("button", { name: "7 days" }).getAttribute("aria-pressed"), "true");
  assert.equal(await page.getByRole("button", { name: "24 hours" }).getAttribute("aria-pressed"), "false");

  const labels = await bars.evaluateAll((nodes) => nodes.map((node) => node.getAttribute("aria-label")));
  assert.ok(labels.every((label) => /alerts — \d+ critical, \d+ high, \d+ medium, \d+ low/.test(label)));

  await bars.nth(6).focus();
  const tooltip = page.locator(".tape__tooltip");
  await tooltip.waitFor({ state: "visible" });
  await expectText(tooltip, "alerts");
  await bars.nth(6).blur();
  await expectHidden(tooltip, "tape tooltip after blur");

  await page.getByRole("button", { name: "24 hours" }).click();
  await expectText(page.locator(".tape-panel .panel__sub"), "17 alerts in the last 24 hours");
  assert.equal(await bars.count(), 24);
});

test("overview: attention rows, cases and review queue navigate correctly", async ({ page }) => {
  await goto(page, "/");
  await page.locator(".attn-row", { hasText: "ALT-7001" }).click();
  await waitForRoute(page, "/alerts/ALT-7001");
  await page.getByRole("heading", { name: "Successful SSH login after 47 failed attempts" }).waitFor();

  await goto(page, "/");
  await page.getByRole("link", { name: "Open INV-2041" }).click();
  await waitForRoute(page, "/investigations/INV-2041");

  await goto(page, "/");
  await page.locator(".case-row", { hasText: "INV-2042" }).click();
  await waitForRoute(page, "/investigations/INV-2042");

  await goto(page, "/");
  await page.getByRole("link", { name: "Review queue" }).click();
  await waitForRoute(page, "/alerts?view=decision");
  await expectText(page.locator(".alerts-page .page-head"), "Alert queue");
  assert.equal(await page.getByRole("tab", { name: /Needs decision/ }).getAttribute("aria-selected"), "true");
});

/* ------------------------------ alert queue ------------------------------- */

test("alerts: tabs, search, filters, sorting and pagination", async ({ page }) => {
  await goto(page, "/alerts");
  const rows = page.locator("tr.alert-row");
  await rows.first().waitFor();
  assert.equal(await rows.count(), 12);
  await expectText(page.locator(".pager__info"), "Showing 1–12 of 36");
  await expectText(page.locator(".pager__page"), "Page 1 of 3");
  assert.ok(await page.getByRole("button", { name: "Previous" }).isDisabled());
  assert.ok(!(await page.getByRole("button", { name: "Next" }).isDisabled()));

  await page.getByRole("button", { name: "Next" }).click();
  await waitForRoute(page, "/alerts?page=2");
  await expectText(page.locator(".pager__info"), "Showing 13–24 of 36");
  await expectText(page.locator(".pager__page"), "Page 2 of 3");
  assert.equal(await rows.count(), 12);
  const pageTwoFirst = await rows.first().locator("a.alert-row__title").innerText();

  await page.getByRole("button", { name: "Next" }).click();
  await waitForRoute(page, "/alerts?page=3");
  await expectText(page.locator(".pager__info"), "Showing 25–36 of 36");
  assert.ok(await page.getByRole("button", { name: "Next" }).isDisabled());
  assert.equal(await rows.count(), 12);

  await page.getByRole("tab", { name: /Needs decision/ }).click();
  await waitForRoute(page, "/alerts?view=decision");
  await waitUntil(
    async () => (await page.getByRole("tab", { name: /Needs decision/ }).getAttribute("aria-selected")) === "true",
    "Needs decision tab selected",
  );
  await expectText(page.locator(".pager__info"), "Showing 1–12 of 18");
  await expectText(page.locator(".pager__page"), "Page 1 of 2");

  const search = page.getByRole("searchbox", { name: "Search alerts", exact: true });
  await search.fill("jumphost");
  await waitForRoute(page, "/alerts?view=decision&q=jumphost");
  await waitUntil(async () => (await rows.count()) === 2, "2 decision alerts mention jumphost");
  const titles = await rows.locator("a.alert-row__title").allInnerTexts();
  assert.ok(titles.some((title) => /SSH login/.test(title)));
  assert.ok(titles.some((title) => /Sudo to root/.test(title)));
  const decisionTotal = await apiJson(page, "/api/alerts?view=decision&q=jumphost&limit=12");
  assert.equal(decisionTotal.total, 2);

  await page.getByRole("tab", { name: /^All alerts/ }).click();
  await waitForRoute(page, "/alerts?q=jumphost");
  await waitUntil(async () => (await rows.count()) === 4, "4 alerts mention jumphost on page 1");
  await search.fill("zzzz-no-match-zzzz");
  await waitForRoute(page, "/alerts?q=zzzz-no-match-zzzz");
  await expectText(page.locator(".empty"), "No alerts match these filters");
  await page.locator(".empty").getByRole("button", { name: "Clear filters" }).click();
  await waitForRoute(page, "/alerts");
  await waitUntil(async () => (await rows.count()) === 12, "full alert page restored");

  await page.getByLabel("Severity").selectOption("critical");
  await waitForRoute(page, "/alerts?severity=critical");
  await waitUntil(async () => (await rows.count()) === 2, "2 critical alerts");
  await expectText(page.locator(".pager__info"), "Showing 1–2 of 2");
  await expectText(page.locator(".pager__page"), "Page 1 of 1");
  const criticalText = await page.locator("tbody").innerText();
  assert.ok(criticalText.includes("ALT-7001") && criticalText.includes("ALT-7020"));
  assert.ok(await page.getByRole("button", { name: /Clear filters/ }).isVisible());

  await page.getByLabel("Status").selectOption("resolved");
  await waitForRoute(page, "/alerts?severity=critical&status=resolved");
  await waitUntil(async () => (await rows.count()) === 1, "1 resolved critical alert");
  assert.match(await rows.first().innerText(), /ALT-7020/);
  await expectText(page.locator(".filter-count"), "2");

  await page.getByRole("button", { name: /Clear filters/ }).click();
  await waitForRoute(page, "/alerts");
  await waitUntil(async () => (await rows.count()) === 12, "filters cleared before sort check");
  await page.getByLabel("Sort alerts").selectOption("severity");
  await waitForRoute(page, "/alerts?sort=severity");
  await expectText(rows.first(), "Critical");
  await expectText(rows.nth(1), "Critical");
  await expectText(rows.nth(2), "High");

  await page.getByLabel("Sort alerts").selectOption("oldest");
  await waitForRoute(page, "/alerts?sort=oldest");
  const oldest = await apiJson(page, "/api/alerts?sort=oldest&limit=1");
  await expectText(rows.first(), oldest.items[0].id);
  assert.notEqual(await rows.first().locator("a.alert-row__title").innerText(), pageTwoFirst);

  await page.getByLabel("Severity").selectOption("high");
  await waitForRoute(page, "/alerts?sort=oldest&severity=high");
  const highIds = await rows.evaluateAll((nodes) => nodes.map((node) => node.querySelector("a.alert-row__title")?.getAttribute("href")));
  assert.ok(highIds.length > 0 && highIds.length <= 12);

  await page.getByLabel("Status").selectOption("new");
  await waitForRoute(page, "/alerts?sort=oldest&severity=high&status=new");
  await waitUntil(async () => {
    const count = await rows.count();
    if (count === 0) return false;
    const statusText = await page.locator("tbody td.col-status").allInnerTexts();
    return statusText.every((text) => text.trim() === "New");
  }, "all rows show New status");

  await page.getByRole("button", { name: /Clear filters/ }).click();
  await waitForRoute(page, "/alerts");
  await waitUntil(async () => (await rows.count()) === 12, "cleared filters restore 12 rows");
  assert.equal(await page.getByLabel("Sort alerts").inputValue(), "newest");
});

test("alerts: a pending search debounce does not clobber a tab or filter changed right after typing", async ({ page }) => {
  await goto(page, "/alerts");
  const rows = page.locator("tr.alert-row");
  await rows.first().waitFor();
  const search = page.getByRole("searchbox", { name: "Search alerts", exact: true });

  // Type and immediately switch tabs before the 280ms search debounce fires.
  await search.fill("jumphost");
  await page.getByRole("tab", { name: /Needs decision/ }).click();
  await waitForRoute(page, "/alerts?view=decision&q=jumphost");
  await waitUntil(async () => (await rows.count()) === 2, "both view and search apply together");
  await page.waitForTimeout(450);
  assert.equal(currentRoute(page), "/alerts?view=decision&q=jumphost");
  assert.equal(await page.getByLabel("Sort alerts").inputValue(), "newest");

  // Clear filters (which resets the search draft, keeping the active tab) and immediately pick a sort.
  await page.getByRole("button", { name: /Clear filters/ }).click();
  await waitForRoute(page, "/alerts?view=decision");
  await page.getByLabel("Sort alerts").selectOption("severity");
  await page.waitForTimeout(450);
  assert.equal(currentRoute(page), "/alerts?view=decision&sort=severity");
  await expectText(rows.first(), "Critical");

  // A pending search debounce must not wipe out a filter chosen right after clearing.
  await goto(page, "/alerts");
  await search.fill("root");
  await page.getByRole("button", { name: /Clear filters/ }).click();
  await page.getByLabel("Severity").selectOption("critical");
  await page.waitForTimeout(450);
  assert.equal(currentRoute(page), "/alerts?severity=critical");
  await waitUntil(async () => (await rows.count()) === 2, "severity filter survives the search reset");
});

test("alerts: bulk selection, marking investigating, resolving and cancel", async ({ page }) => {
  await goto(page, "/alerts");
  const rows = page.locator("tr.alert-row");
  await rows.first().waitFor();

  const firstTwoIds = await rows.evaluateAll((nodes) =>
    nodes.slice(0, 2).map((node) => node.querySelector("input[type=checkbox]")?.getAttribute("aria-label")?.replace("Select ", "")),
  );
  await page.getByLabel(`Select ${firstTwoIds[0]}`).check();
  await page.getByLabel(`Select ${firstTwoIds[1]}`).check();
  const bulkBar = page.getByRole("region", { name: "Bulk actions" });
  await bulkBar.waitFor({ state: "visible" });
  await expectText(bulkBar, "2 selected");
  const headerBox = page.locator("thead input[type=checkbox]");
  assert.equal(await headerBox.evaluate((el) => el.indeterminate), true);
  assert.equal(await headerBox.isChecked(), false);

  await bulkBar.getByRole("button", { name: "Cancel" }).click();
  await expectHidden(bulkBar, "bulk bar after cancel");
  assert.equal(await page.locator("tbody input[type=checkbox]:checked").count(), 0);

  await page.getByLabel(`Select ${firstTwoIds[0]}`).check();
  await page.getByLabel(`Select ${firstTwoIds[1]}`).check();
  await bulkBar.getByRole("button", { name: "Mark investigating" }).click();
  const investigateToast = page.locator(".toast", { hasText: "Moved to investigating: 2 alerts" });
  await investigateToast.waitFor({ state: "visible" });
  await expectText(investigateToast, "The selected alerts were updated and logged.");
  await expectHidden(bulkBar, "bulk bar after status change");
  for (const id of firstTwoIds) {
    const alert = (await apiJson(page, `/api/alerts/${id}`)).alert;
    assert.equal(alert.status, "investigating", `${id} should be investigating`);
  }
  await waitUntil(async () => {
    const statuses = await rows.evaluateAll((nodes) =>
      nodes.slice(0, 2).map((node) => node.querySelector("td.col-status")?.textContent?.trim()),
    );
    return statuses.every((text) => text === "Investigating");
  }, "first two rows show Investigating");

  await headerBox.check();
  await expectText(bulkBar, "12 selected");
  assert.equal(await page.locator("tbody input[type=checkbox]:checked").count(), 12);
  await bulkBar.getByRole("button", { name: "Resolve", exact: true }).click();
  const resolveToast = page.locator(".toast", { hasText: "Resolved 12 alerts" });
  await resolveToast.waitFor({ state: "visible" });
  await expectHidden(bulkBar, "bulk bar after resolve");
  const facets = (await apiJson(page, "/api/alerts?limit=1")).facets;
  assert.equal(facets.decision, 10, "10 decisions should remain after resolving the newest 12 alerts");
  await waitUntil(async () => {
    const statuses = await page.locator("tbody td.col-status").allInnerTexts();
    return statuses.length === 12 && statuses.every((text) => text.trim() === "Resolved");
  }, "all 12 rows show Resolved");

  await page.locator("tbody input[type=checkbox]").first().check();
  await bulkBar.getByRole("button", { name: "Dismiss" }).click();
  await page.locator(".toast", { hasText: "Dismissed 1 alert" }).waitFor({ state: "visible" });
  const dismissed = (await apiJson(page, "/api/alerts?status=dismissed&limit=50")).items;
  assert.ok(dismissed.some((item) => item.id === firstTwoIds[0]));
});

test("alerts: Run AI triage and Sync Wazuh from the queue toolbar", async ({ page }) => {
  const before = await apiJson(page, "/api/integrations/wazuh");
  assert.equal(before.counts.untriaged, 1);

  await goto(page, "/alerts");
  const triageButton = page.getByRole("button", { name: "Run AI triage (1)" });
  await triageButton.waitFor({ state: "visible" });
  await triageButton.click();
  await page.locator(".toast", { hasText: "Triaged 1 alert" }).waitFor({ state: "visible" });
  await waitUntil(async () => {
    const button = page.getByRole("button", { name: "Run AI triage", exact: true });
    return (await button.count()) === 1 && (await button.isDisabled());
  }, "triage button disabled after triaging everything");
  assert.equal((await apiJson(page, "/api/alerts?limit=1")).facets.untriaged, 0);
  const triaged = (await apiJson(page, "/api/alerts/ALT-7015")).alert;
  assert.equal(triaged.verdict, "true_positive");
  assert.ok(triaged.recommendations.length > 0);

  await page.getByRole("button", { name: "Sync Wazuh" }).click();
  const syncToast = page.locator(".toast", { hasText: "Demo feed synced" });
  await syncToast.waitFor({ state: "visible" });
  await expectText(syncToast, "up to date");
  const after = await apiJson(page, "/api/integrations/wazuh");
  assert.equal(after.syncRuns.length, before.syncRuns.length + 1);
  assert.equal(after.lastSync.status, "success");
});

test("alerts: rows open the workspace by click, keyboard Enter and keyboard Space", async ({ page }) => {
  await goto(page, "/alerts");
  const rows = page.locator("tr.alert-row");
  await rows.first().waitFor();
  const firstId = (await rows.first().locator("a.alert-row__title").getAttribute("href")).split("/").pop();

  await rows.first().locator("td.col-alert").click();
  await waitForRoute(page, `/alerts/${firstId}`);

  await goto(page, "/alerts");
  const secondId = (await rows.nth(1).locator("a.alert-row__title").getAttribute("href")).split("/").pop();
  await rows.nth(1).focus();
  await page.keyboard.press("Enter");
  await waitForRoute(page, `/alerts/${secondId}`);

  await goto(page, "/alerts");
  const thirdId = (await rows.nth(2).locator("a.alert-row__title").getAttribute("href")).split("/").pop();
  await rows.nth(2).focus();
  await page.keyboard.press(" ");
  await waitForRoute(page, `/alerts/${thirdId}`);
});

/* ---------------------------- alert workspace ----------------------------- */

test("alert detail: assessment, evidence jumps, raw JSON, approve and reject", async ({ page }) => {
  await goto(page, "/alerts/ALT-7001");
  await page.getByRole("heading", { level: 1, name: "Successful SSH login after 47 failed attempts" }).waitFor();
  await expectText(page.locator("header.detail-head"), "Rule 5715 · level 12");
  await expectText(page.locator(".assessment__verdict-word"), "True positive");
  assert.equal(await page.getByRole("meter", { name: "Assessment confidence" }).getAttribute("aria-valuenow"), "96");
  assert.equal(await page.locator(".evidence-item").count(), 5);
  const reasons = page.locator(".reason-item");
  assert.equal(await reasons.count(), 3);
  await expectText(page.locator(".assessment__summary"), "root");

  const eref = reasons.first().locator(".eref").first();
  const evidenceId = await eref.innerText();
  await eref.click();
  await waitUntil(
    () => page.locator(`#evidence-${evidenceId}`).evaluate((el) => el.classList.contains("is-focused")),
    `evidence ${evidenceId} highlighted`,
  );

  const rawDetails = page.locator("details.raw-panel");
  assert.equal(await rawDetails.evaluate((el) => el.open), false);
  await rawDetails.locator("summary").click();
  assert.equal(await rawDetails.evaluate((el) => el.open), true);
  const rawJson = await rawDetails.locator("pre.raw-json").innerText();
  assert.ok(rawJson.includes('"rule"') && rawJson.includes("ALT-7001"));

  const pendingChip = page.locator(".actions-panel .count-chip");
  await expectText(pendingChip, "4 awaiting you");

  const blockRow = page.locator("li.action-row", { hasText: "Block 185.220.101.47" });
  await expectText(blockRow, "Low risk");
  await blockRow.getByRole("button", { name: "Approve" }).click();
  const approveToast = page.locator(".toast", { hasText: "Simulated in demo mode" });
  await approveToast.waitFor({ state: "visible" });
  await expectText(approveToast, "no host, account or network changes were made");
  await expectText(blockRow, "Executed");
  await expectText(blockRow, "Maya Chen");
  assert.equal(await blockRow.getByRole("button", { name: "Approve" }).count(), 0);
  await expectText(pendingChip, "3 awaiting you");

  const forensicsRow = page.locator("li.action-row", { hasText: "Capture memory and disk from jumphost-01" });
  await forensicsRow.getByRole("button", { name: "Reject" }).click();
  const rejectToast = page.locator(".toast", { hasText: "Action rejected" });
  await rejectToast.waitFor({ state: "visible" });
  await expectText(rejectToast, "Rejected by the analyst. No action was taken.");
  await expectText(forensicsRow, "Rejected");
  await expectText(pendingChip, "2 awaiting you");

  await page.reload({ waitUntil: "networkidle" });
  await expectText(page.locator("li.action-row", { hasText: "Block 185.220.101.47" }), "Executed");
  await expectText(page.locator("li.action-row", { hasText: "Capture memory and disk from jumphost-01" }), "Rejected");
  await expectText(page.locator(".actions-panel .count-chip"), "2 awaiting you");
});

test("alert detail: high-risk approval requires the confirmation dialog", async ({ page }) => {
  await goto(page, "/alerts/ALT-7001");
  const isolateRow = page.locator("li.action-row", { hasText: "Isolate jumphost-01 from the network" });
  await expectText(isolateRow, "High risk");

  await isolateRow.getByRole("button", { name: "Approve" }).click();
  const dialog = page.locator("dialog.dialog");
  await dialog.waitFor({ state: "visible" });
  await expectText(dialog, "Approve “Isolate jumphost-01 from the network”?");
  await expectText(dialog, "jumphost-01");
  await expectText(dialog, "High risk");
  await expectText(dialog, "Demo mode is active");
  await expectText(dialog, "no host, account or network is changed");

  await page.keyboard.press("Escape");
  await expectHidden(dialog, "dialog after Escape");
  assert.equal(await isolateRow.getByRole("button", { name: "Approve" }).count(), 1);
  assert.equal((await apiJson(page, "/api/alerts/ALT-7001")).alert.pendingActions, 4);

  await isolateRow.getByRole("button", { name: "Approve" }).click();
  await dialog.waitFor({ state: "visible" });
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expectHidden(dialog, "dialog after Cancel");
  assert.equal((await apiJson(page, "/api/alerts/ALT-7001")).alert.pendingActions, 4);

  await isolateRow.getByRole("button", { name: "Approve" }).click();
  await dialog.waitFor({ state: "visible" });
  const confirm = dialog.getByRole("button", { name: "Approve isolate host" });
  await confirm.waitFor({ state: "visible" });
  await confirm.click();
  await expectHidden(dialog, "dialog after confirm");
  await page.locator(".toast", { hasText: "Simulated in demo mode" }).waitFor({ state: "visible" });
  await expectText(isolateRow, "Executed");
  assert.equal((await apiJson(page, "/api/alerts/ALT-7001")).alert.pendingActions, 3);

  // A second high-risk action (clicking the native backdrop cancels) keeps the row pending.
  await goto(page, "/alerts/ALT-7002");
  const secondRow = page.locator("li.action-row", { hasText: "Isolate fin-laptop-14" });
  await secondRow.getByRole("button", { name: "Approve" }).click();
  await dialog.waitFor({ state: "visible" });
  await page.mouse.click(6, 6);
  await expectHidden(dialog, "dialog after backdrop click");
  assert.equal(await secondRow.getByRole("button", { name: "Approve" }).count(), 1);
});

test("alert detail: status update, open investigation and reuse the linked case", async ({ page }) => {
  await goto(page, "/alerts/ALT-7005");
  await page.getByRole("heading", { level: 1, name: "Privileged container started in default namespace" }).waitFor();
  const statusSelect = page.getByLabel("Alert status");
  assert.equal(await statusSelect.inputValue(), "new");
  await statusSelect.selectOption("investigating");
  const statusToast = page.locator(".toast", { hasText: "Status updated" });
  await statusToast.waitFor({ state: "visible" });
  await expectText(statusToast, "ALT-7005 is now investigating");
  await waitUntil(async () => (await statusSelect.inputValue()) === "investigating", "status select settled");
  await page.reload({ waitUntil: "networkidle" });
  assert.equal(await page.getByLabel("Alert status").inputValue(), "investigating");

  assert.equal(await page.locator(".detail-head__actions").getByRole("link", { name: /Open INV-/ }).count(), 0);
  await page.locator(".detail-head__actions").getByRole("button", { name: "Open investigation" }).click();
  await waitForRoute(page, "/investigations/INV-2045");
  const openToast = page.locator(".toast", { hasText: "Opened INV-2045" });
  await openToast.waitFor({ state: "visible" });
  await page.getByRole("heading", { level: 1, name: "Privileged container started in default namespace" }).waitFor();
  await expectText(page.locator(".linked-alerts-panel"), "ALT-7005");
  await expectText(page.locator(".linked-alerts-panel .count-chip"), "1 alert");
  await expectText(page.locator(".case-brief"), "This container breaks the cluster's baseline");
  await expectText(page.locator(".next-steps-panel .count-chip"), "2 steps");
  const created = (await apiJson(page, "/api/investigations/INV-2045")).investigation;
  assert.equal(created.alertCount, 1);
  assert.equal(created.alerts[0].status, "investigating");
  assert.equal(created.owner, "Maya Chen");

  await goto(page, "/alerts/ALT-7005");
  const openCaseLink = page.locator(".detail-head__actions").getByRole("link", { name: /Open INV-2045/ });
  await openCaseLink.waitFor({ state: "visible" });
  await expectText(page.locator(".linked-case"), "INV-2045");
  await expectText(page.locator(".linked-case"), "Privileged container started in default namespace");
  await openCaseLink.click();
  await waitForRoute(page, "/investigations/INV-2045");

  await goto(page, "/alerts/ALT-7001");
  await page.locator(".detail-head__actions").getByRole("link", { name: /Open INV-2041/ }).waitFor({ state: "visible" });
});

test("alert detail: untriaged alert can be triaged in place and re-triaged", async ({ page }) => {
  await goto(page, "/alerts/ALT-7015");
  await expectText(page.locator(".assessment"), "This alert hasn't been triaged yet");
  await expectText(page.locator(".actions-panel"), "Response actions will appear once Sable has triaged this alert.");
  assert.equal(await page.locator(".reason-item").count(), 0);

  await page.getByRole("button", { name: "Run AI triage" }).click();
  const toast = page.locator(".toast", { hasText: "Assessment refreshed" });
  await toast.waitFor({ state: "visible" });
  await expectText(page.locator(".assessment__verdict-word"), "True positive");
  assert.ok((await page.locator(".reason-item").count()) > 0);
  assert.ok((await page.locator("li.action-row").count()) > 0);
  assert.ok(await page.getByRole("button", { name: "Re-run triage" }).isVisible());
  assert.equal((await apiJson(page, "/api/alerts/ALT-7015")).alert.verdict, "true_positive");

  await page.getByRole("button", { name: "Re-run triage" }).click();
  await page.locator(".toast", { hasText: "Assessment refreshed" }).last().waitFor({ state: "visible" });
  await expectText(page.locator(".assessment__verdict-word"), "True positive");
});

test("alert detail: clipboard actions copy artifacts and raw JSON", async ({ page }) => {
  await goto(page, "/alerts/ALT-7001");
  await page.getByRole("button", { name: "Copy 185.220.101.47" }).click();
  await page.locator(".toast", { hasText: "Copied to clipboard" }).waitFor({ state: "visible" });
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), "185.220.101.47");

  const indicator = page.locator(".evidence-item .indicator-chip", { hasText: "185.220.101.47" }).first();
  await indicator.click();
  await page.locator(".toast", { hasText: "Copied to clipboard" }).last().waitFor({ state: "visible" });
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), "185.220.101.47");

  await page.locator("details.raw-panel summary").click();
  const copyJson = page.locator(".raw-panel__copy");
  await copyJson.click();
  await expectText(copyJson, "Copied");
  const clipboard = await page.evaluate(() => navigator.clipboard.readText());
  assert.ok(clipboard.includes('"rule"') && clipboard.includes("ALT-7001"));
});

test("alert detail: Ask Sable opens the copilot focused on the alert", async ({ page }) => {
  await goto(page, "/alerts/ALT-7002");
  await page.getByRole("button", { name: "Ask Sable about this alert" }).click();
  await waitForRoute(page, "/copilot?alert=ALT-7002");
  await expectText(page.locator(".context-chip"), "Focused on ALT-7002");
  const answer = await waitForAssistant(page);
  await expectText(answer, "Encoded PowerShell");
  assert.ok((await page.locator(".msg--user").first().innerText()).includes("Walk me through ALT-7002 and what I should do next."));
  const chip = page.locator(".msg__citations .citation-chip", { hasText: "ALT-7002" }).first();
  await chip.waitFor({ state: "visible" });
  await chip.click();
  await waitForRoute(page, "/alerts/ALT-7002");
});

test("alert detail: unknown alert shows the not-found state", async ({ page, ignoreHttp }) => {
  ignoreHttp(404);
  await goto(page, "/alerts/ALT-0000");
  await expectText(page.locator(".empty"), "Alert not found");
  await expectText(page.locator(".empty"), "We couldn't find ALT-0000");
  await page.getByRole("link", { name: "Back to alert queue" }).click();
  await waitForRoute(page, "/alerts");
});

/* ----------------------------- investigations ----------------------------- */

test("investigations: list filters for Active, Closed and All", async ({ page }) => {
  await goto(page, "/investigations");
  await page.getByRole("heading", { name: "Investigations", level: 1 }).waitFor();
  await expectText(page.locator(".page-head__sub"), "4 active investigations · 1 closed.");
  const rows = page.locator(".investigation-row");
  assert.equal(await rows.count(), 4);
  await expectText(page.locator(".cases-panel"), "INV-2041");

  const group = page.getByRole("group", { name: "Filter investigations" });
  await group.getByRole("button", { name: /Closed/ }).click();
  await waitUntil(async () => (await rows.count()) === 1, "1 closed investigation");
  await expectText(rows.first(), "INV-2040");
  await expectText(rows.first(), "Closed");
  assert.equal(await group.getByRole("button", { name: /Closed/ }).getAttribute("aria-pressed"), "true");

  await group.getByRole("button", { name: /^All/ }).click();
  await waitUntil(async () => (await rows.count()) === 5, "5 investigations in All");
  await group.getByRole("button", { name: /Active/ }).click();
  await waitUntil(async () => (await rows.count()) === 4, "4 active investigations");

  await rows.filter({ hasText: "INV-2041" }).click();
  await waitForRoute(page, "/investigations/INV-2041");
  await page.getByRole("heading", { level: 1, name: "Credential stuffing reached root on jumphost-01" }).waitFor();
});

test("investigation detail: brief, next steps, decisions, linked alerts, timeline and status", async ({ page }) => {
  await goto(page, "/investigations/INV-2041");
  await page.getByRole("heading", { level: 1, name: "Credential stuffing reached root on jumphost-01" }).waitFor();
  await expectText(page.locator(".case-brief"), "jumphost-01");
  assert.ok((await page.locator(".next-step").count()) > 2);
  assert.equal(await page.locator(".linked-alert-row").count(), 4);
  assert.equal(await page.locator(".case-timeline__item").count(), 4);
  assert.ok((await page.locator(".decision-row").count()) > 0);
  await expectText(page.locator(".case-facts"), "Open");
  await expectText(page.locator(".case-facts"), "Maya Chen");
  await expectText(page.locator(".case-facts"), "awaiting approval");

  const timeline = (await apiJson(page, "/api/investigations/INV-2041")).investigation;
  const times = timeline.timeline.map((event) => Date.parse(event.timestamp));
  assert.deepEqual([...times].sort((a, b) => a - b), times, "timeline is chronological");
  const alertIds = timeline.alerts.map((alert) => alert.id).sort();
  assert.deepEqual(alertIds, ["ALT-7001", "ALT-7003", "ALT-7004", "ALT-7036"]);

  await page.locator(".linked-alert-row").filter({ hasText: "ALT-7036" }).click();
  await waitForRoute(page, "/alerts/ALT-7036");
  await goto(page, "/investigations/INV-2041");

  await page.locator(".decision-row").first().getByRole("link", { name: /Review/ }).click();
  await waitUntil(() => /^\/alerts\/ALT-/.test(currentRoute(page)), "decision review opens an alert");
  await goto(page, "/investigations/INV-2041");

  await page.locator(".detail-head__actions").getByRole("link", { name: /Open ALT-/ }).click();
  await waitUntil(() => /^\/alerts\/ALT-/.test(currentRoute(page)), "Open alert header link");
  await goto(page, "/investigations/INV-2041");

  const caseStatus = page.getByLabel("Case status");
  await caseStatus.selectOption("contained");
  const toast = page.locator(".toast", { hasText: "Case status updated" });
  await toast.waitFor({ state: "visible" });
  await expectText(toast, "INV-2041 is now contained");
  await waitUntil(async () => (await caseStatus.inputValue()) === "contained", "case status select settled");
  await expectText(page.locator(".case-facts"), "Contained");
  await page.reload({ waitUntil: "networkidle" });
  assert.equal(await page.getByLabel("Case status").inputValue(), "contained");

  await page.getByLabel("Case status").selectOption("closed");
  await page.locator(".toast", { hasText: "Case status updated" }).last().waitFor({ state: "visible" });
  await waitUntil(async () => (await page.getByLabel("Case status").inputValue()) === "closed", "case closed");
  await expectText(page.locator(".case-facts"), "Closed");

  await goto(page, "/investigations");
  await expectText(page.locator(".page-head__sub"), "3 active investigations · 2 closed.");
  await page.getByRole("group", { name: "Filter investigations" }).getByRole("button", { name: /Closed/ }).click();
  await waitUntil(async () => (await page.locator(".investigation-row").count()) === 2, "2 closed cases listed");
  const closedText = await page.locator(".investigation-list").innerText();
  assert.ok(closedText.includes("INV-2041") && closedText.includes("INV-2040"));
});

test("investigation detail: Ask Sable opens the copilot focused on the case", async ({ page }) => {
  await goto(page, "/investigations/INV-2042");
  await page.getByRole("button", { name: "Ask Sable about this case" }).click();
  await waitForRoute(page, "/copilot?case=INV-2042");
  await expectText(page.locator(".context-chip"), "Focused on INV-2042");
  const answer = await waitForAssistant(page);
  await expectText(answer, "INV-2042");
  await expectText(answer, "Finance workstation PowerShell chain");
  await expectText(answer, "fin-laptop-14");
  const chip = page.locator(".msg__citations .citation-chip", { hasText: "INV-2042" }).first();
  await chip.waitFor({ state: "visible" });
  assert.ok((await page.locator(".msg--user").first().innerText()).includes("Give me the case brief for INV-2042"));
});

test("investigation detail: unknown case shows the not-found state", async ({ page, ignoreHttp }) => {
  ignoreHttp(404);
  await goto(page, "/investigations/INV-0000");
  await expectText(page.locator(".empty"), "Investigation not found");
  await page.getByRole("link", { name: "Back to investigations" }).click();
  await waitForRoute(page, "/investigations");
});

/* --------------------------------- copilot -------------------------------- */

test("copilot: empty state, suggested question, citations and rail facts", async ({ page }) => {
  await goto(page, "/copilot");
  await page.getByRole("heading", { name: "What are we looking into?" }).waitFor();
  assert.equal(await page.locator(".suggestion-card").count(), 4);
  assert.equal(await page.locator(".rail-prompt").count(), 4);
  const rail = await page.locator(".copilot-rail").innerText();
  for (const expected of ["Alerts", "36", "12 of 14", "sable-local-rules-v2", "Synthetic demo", "Last sync"]) {
    assert.ok(rail.includes(expected), `rail missing ${expected}`);
  }
  const send = page.getByRole("button", { name: "Send message" });
  assert.ok(await send.isDisabled());
  assert.ok(await page.getByRole("button", { name: "New chat" }).isDisabled());

  await page.locator(".suggestion-card", { hasText: "What needs my attention right now?" }).click();
  await page.getByText("What needs my attention right now?").first().waitFor({ state: "visible" });
  const answer = await waitForAssistant(page);
  await expectText(answer, "18 alerts are waiting on a decision");
  await expectText(answer, "ALT-7001");
  await expectText(page.locator(".msg--assistant .msg__engine").last(), "Local engine");
  const chips = page.locator(".msg__citations .citation-chip");
  assert.ok((await chips.count()) >= 2);
  await chips.filter({ hasText: "ALT-7001" }).first().click();
  await waitForRoute(page, "/alerts/ALT-7001");
});

test("copilot: composer keyboard behavior, multi-turn follow-ups, rail prompts and New chat", async ({ page }) => {
  await goto(page, "/copilot");
  const composer = page.getByLabel("Message Sable");

  await composer.fill("How healthy is my Wazuh fleet?");
  await composer.press("Shift+Enter");
  await composer.type("Is backup online?");
  assert.match(await composer.inputValue(), /How healthy is my Wazuh fleet\?\n/);
  assert.equal(await page.locator(".msg--user").count(), 0, "Shift+Enter must not send");

  await composer.fill("How healthy is my Wazuh fleet?");
  await composer.press("Enter");
  const first = await waitForAssistant(page);
  await expectText(first, "12 of 14");
  await expectText(first, "legacy-erp-01");
  await expectText(first, "backup-nas-01");
  assert.equal(await composer.inputValue(), "");
  assert.equal(await page.locator(".msg--user").count(), 1);
  assert.equal(await page.locator(".msg--user").first().innerText(), "How healthy is my Wazuh fleet?");

  await composer.fill("Tell me about ALT-7002");
  await composer.press("Enter");
  const second = await waitForAssistant(page, 1);
  await expectText(second, "Encoded PowerShell");
  await expectText(second, "cdn-telemetry.xyz");
  assert.equal(await page.locator(".msg--assistant .msg__content").count(), 2);

  await page.locator(".rail-prompt", { hasText: "Summarize all active investigations" }).click();
  const third = await waitForAssistant(page, 2);
  await expectText(third, "active investigations");
  await expectText(third, "INV-2041");
  assert.equal(await page.locator(".msg--user").count(), 3);

  const newChat = page.getByRole("button", { name: "New chat" });
  await newChat.click();
  await page.getByRole("heading", { name: "What are we looking into?" }).waitFor();
  assert.equal(await page.locator(".msg").count(), 0);
  assert.ok(await newChat.isDisabled());
  assert.equal(await composer.inputValue(), "");
});

test("copilot: context routes (?alert, ?case, ?q) auto-ask and New chat clears focus", async ({ page }) => {
  await goto(page, "/copilot?alert=ALT-7001");
  await expectText(page.locator(".context-chip"), "Focused on ALT-7001");
  let answer = await waitForAssistant(page);
  await expectText(answer, "Successful SSH login after 47 failed attempts");
  await expectText(page.locator(".msg__citations"), "ALT-7001");
  await expectText(page.locator(".msg__citations"), "INV-2041");

  await page.getByRole("button", { name: "New chat" }).click();
  await waitForRoute(page, "/copilot");
  await page.getByRole("heading", { name: "What are we looking into?" }).waitFor();
  await waitUntil(async () => (await page.locator(".context-chip").count()) === 0, "context chip cleared");

  await goto(page, "/copilot?case=INV-2042");
  await expectText(page.locator(".context-chip"), "Focused on INV-2042");
  answer = await waitForAssistant(page);
  await expectText(answer, "INV-2042");
  await expectText(answer, "Finance workstation PowerShell chain");
  await expectText(page.locator(".msg--user").first(), "Give me the case brief for INV-2042 and tell me what to do next.");

  await goto(page, "/copilot?q=What%20are%20the%20open%20investigations%3F");
  answer = await waitForAssistant(page);
  await expectText(answer, "investigations");
  await expectText(page.locator(".msg--user").first(), "What are the open investigations?");

  await goto(page, "/copilot?alert=ALT-9999");
  answer = await waitForAssistant(page);
  await expectText(answer, "can't find");
  await expectText(answer, "ALT-9999");
});

test("copilot: failed request shows an error with Retry, and Retry recovers", async ({ page, ignoreHttp }) => {
  ignoreHttp(500);
  let fail = true;
  await page.route("**/api/copilot/chat", async (route) => {
    if (fail) {
      await route.fulfill({
        status: 500,
        contentType: "application/json",
        body: JSON.stringify({ error: "internal_error", message: "Simulated model outage" }),
      });
    } else {
      await route.continue();
    }
  });

  await goto(page, "/copilot");
  const composer = page.getByLabel("Message Sable");
  await composer.fill("What needs my attention right now?");
  await composer.press("Enter");
  const errorBox = page.locator(".chat-error");
  await errorBox.waitFor({ state: "visible" });
  await expectText(errorBox, "Sable couldn't answer that");
  await expectText(errorBox, "Simulated model outage");
  assert.equal(await page.locator(".msg--user").count(), 1);
  assert.equal(await page.locator(".msg--assistant .msg__content").count(), 0);

  fail = false;
  await errorBox.getByRole("button", { name: "Retry" }).click();
  const answer = await waitForAssistant(page);
  await expectText(answer, "18 alerts are waiting on a decision");
  await expectHidden(errorBox, "error box after retry");
  assert.equal(await page.locator(".msg--user").count(), 1, "retry must not duplicate the user message");
});

test("copilot: unknown conversation id creates a fresh conversation", async ({ page }) => {
  await goto(page, "/copilot");
  const response = await apiSend(page, "POST", "/api/copilot/chat", {
    message: "How healthy is my Wazuh fleet?",
    conversationId: "cnv_missing",
  });
  assert.match(response.conversationId, /^cnv_/);
  assert.notEqual(response.conversationId, "cnv_missing");
  assert.equal(response.message.role, "assistant");
  assert.equal(response.engine, "sable-local-copilot");
  await apiJson(page, `/api/copilot/conversations/${response.conversationId}`);
  await apiJson(page, "/api/copilot/conversations/cnv_missing", 404);
});

/* ---------------------------------- wazuh --------------------------------- */

test("wazuh: demo banner, integration tiles, fleet filters/search and sync history", async ({ page }) => {
  await goto(page, "/wazuh");
  await page.getByRole("heading", { name: "Wazuh integration" }).waitFor();
  const banner = page.locator(".banner--demo");
  await expectText(banner, "You're viewing the synthetic demo feed");
  await expectText(banner, ".env.example");

  const tiles = page.locator(".check-tile");
  assert.equal(await tiles.count(), 4);
  const tileLabels = await tiles.locator(".check-tile__label").allInnerTexts();
  assert.deepEqual(tileLabels, ["Manager API", "Indexer API", "Active response", "AI engine"]);
  for (const state of await tiles.locator(".check-state").allInnerTexts()) {
    assert.equal(state.trim(), "Demo");
  }

  await expectText(page.locator(".fleet-panel .panel__sub"), "12 connected · 2 disconnected · 0 pending");
  const rows = page.locator(".agent-table tbody tr");
  assert.equal(await rows.count(), 14);
  await expectText(page.locator(".history-table tbody"), "Demo feed loaded from the bundled synthetic dataset.");
  await expectText(page.locator(".wazuh-footnote"), "1 alert still needs AI triage.");

  const fleetTabs = page.getByRole("group", { name: "Filter agents by status" });
  await fleetTabs.getByRole("button", { name: /^Connected/ }).click();
  await waitUntil(async () => (await rows.count()) === 12, "12 connected agents");
  await fleetTabs.getByRole("button", { name: /^Disconnected/ }).click();
  await waitUntil(async () => (await rows.count()) === 2, "2 disconnected agents");
  const offlineText = await page.locator(".agent-table tbody").innerText();
  assert.ok(offlineText.includes("backup-nas-01") && offlineText.includes("legacy-erp-01"));
  await fleetTabs.getByRole("button", { name: /^Pending/ }).click();
  await expectText(page.locator(".empty"), "No agents match");
  assert.equal(await rows.count(), 0);
  await page.getByRole("button", { name: "Clear agent filters" }).click();
  await waitUntil(async () => (await rows.count()) === 14, "filters cleared");
  await waitUntil(async () => (await fleetTabs.getByRole("button", { name: /^All/ }).getAttribute("aria-pressed")) === "true", "All tab active");

  const search = page.getByLabel("Search agents");
  await search.fill("k8s");
  await waitUntil(async () => (await rows.count()) === 2, "2 k8s agents");
  const k8sText = await page.locator(".agent-table tbody").innerText();
  assert.ok(k8sText.includes("k8s-node-03") && k8sText.includes("k8s-node-04"));

  await fleetTabs.getByRole("button", { name: /^Disconnected/ }).click();
  await expectText(page.locator(".empty"), "No agents match");
  await page.getByRole("button", { name: "Clear agent filters" }).click();
  await waitUntil(async () => (await rows.count()) === 14 && (await search.inputValue()) === "", "all agents back");

  await fleetTabs.getByRole("button", { name: /^Disconnected/ }).click();
  await search.fill("legacy");
  await waitUntil(async () => (await rows.count()) === 1, "legacy-erp-01 search result");
  await expectText(rows.first(), "legacy-erp-01");
  await page.getByRole("button", { name: "Clear agent search" }).click();
  await waitUntil(async () => (await rows.count()) === 2, "disconnected agents after search clear");

  await search.fill("zzzz-no-host");
  await expectText(page.locator(".empty"), "No agents match");
});

test("wazuh: Sync now records a run, triages the untriaged alert and refreshes the page", async ({ page }) => {
  await goto(page, "/wazuh");
  await page.getByRole("heading", { name: "Wazuh integration" }).waitFor();
  const historyRows = page.locator(".history-table tbody tr");
  assert.equal(await historyRows.count(), 1);

  await page.getByRole("button", { name: "Sync now" }).click();
  const toast = page.locator(".toast", { hasText: "Demo feed synced" });
  await toast.waitFor({ state: "visible" });
  await expectText(toast, "triaged 1 pending alert");
  await waitUntil(async () => (await historyRows.count()) === 2, "second sync run listed");
  await expectText(historyRows.first(), "Success");
  await expectText(historyRows.first(), "Demo");
  await expectText(historyRows.first(), "triaged 1 pending");
  assert.equal(await page.locator(".check-tile").count(), 4);
  assert.ok(await page.getByRole("button", { name: "Sync now" }).isEnabled());

  const status = await apiJson(page, "/api/integrations/wazuh");
  assert.equal(status.counts.untriaged, 0);
  assert.equal(status.syncRuns.length, 2);
  assert.equal(status.syncRuns[0].alertsTriaged, 1);
  assert.equal(status.syncRuns[0].alertsIngested, 0);
});

/* ------------------------- command palette & shell ------------------------ */

test("shell: command palette opens, searches, navigates by keyboard and mouse, and closes", async ({ page }) => {
  await goto(page, "/");
  let dialog = await openPalette(page);
  const input = dialog.locator(".palette__input");
  await waitUntil(async () => (await input.evaluate((el) => el === document.activeElement)), "palette input focused");
  const groups = await dialog.locator(".palette__group-label").allInnerTexts();
  assert.ok(groups.some((label) => /Pages/.test(label)));
  assert.ok(groups.some((label) => /Alerts/.test(label) && /waiting on you/.test(label)));
  const pageLabels = await dialog.locator(".palette__group").first().locator(".palette__label").allInnerTexts();
  for (const label of ["Overview", "Needs a decision", "Alert queue", "Investigations", "Copilot", "Wazuh"]) {
    assert.ok(pageLabels.includes(label), `palette pages missing ${label} (got ${pageLabels.join(", ")})`);
  }
  await dialog.locator(".palette__item", { hasText: "ALT-7001" }).waitFor({ state: "visible" });

  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await waitForRoute(page, "/alerts?view=decision");
  await expectHidden(page.getByRole("dialog", { name: "Search Sable" }), "palette after selecting a page");

  dialog = await openPalette(page);
  await page.keyboard.type("kerberoast");
  await dialog.locator(".palette__group-label", { hasText: "Investigations" }).waitFor({ state: "visible" });
  const resultGroups = await dialog.locator(".palette__group-label").allInnerTexts();
  assert.ok(resultGroups.some((label) => /^Alerts/.test(label)), "search should return alerts");
  assert.ok(resultGroups.some((label) => /^Investigations/.test(label)), "search should return cases");
  const firstResult = dialog.locator(".palette__item").first();
  await firstResult.waitFor({ state: "visible" });
  await firstResult.click();
  await waitUntil(() => /^\/(alerts|investigations)\//.test(currentRoute(page)), "palette search result navigates");

  await goto(page, "/");
  dialog = await openPalette(page);
  await page.keyboard.type("zzzznomatch");
  await expectText(dialog.locator(".palette__state"), "No matches for “zzzznomatch”");
  await page.keyboard.press("Escape");
  await expectHidden(page.getByRole("dialog", { name: "Search Sable" }), "palette after Escape");

  await page.getByRole("button", { name: "Search alerts, cases and pages" }).click();
  dialog = page.getByRole("dialog", { name: "Search Sable" });
  await dialog.waitFor({ state: "visible" });
  await page.keyboard.press("Escape");
  await expectHidden(dialog, "palette closed from topbar open");
  dialog = await openPalette(page);
  await page.mouse.click(8, 860);
  await expectHidden(dialog, "palette closed by backdrop click");

  await page.keyboard.press("Control+k");
  await page.keyboard.press("Control+k");
  await expectHidden(page.getByRole("dialog", { name: "Search Sable" }), "palette closed by Ctrl+K toggle");
});

test("shell: sidebar navigation, active states, page titles, skip link and browser history", async ({ page }) => {
  const title = page.locator(".topbar__title");
  const expectTitle = (text) => waitUntil(async () => (await title.innerText()) === text, `topbar title ${text}`);
  await goto(page, "/");
  await expectTitle("Overview");
  const sidebar = page.locator(".sidebar");
  await sidebar.getByRole("link", { name: /Alert queue/ }).click();
  await waitForRoute(page, "/alerts");
  await expectTitle("Alert queue");
  await waitUntil(
    async () => (await sidebar.getByRole("link", { name: /Alert queue/ }).getAttribute("aria-current")) === "page",
    "Alert queue nav link active",
  );
  await sidebar.getByRole("link", { name: "Investigations" }).click();
  await waitForRoute(page, "/investigations");
  await expectTitle("Investigations");
  await sidebar.getByRole("link", { name: /Copilot/ }).click();
  await waitForRoute(page, "/copilot");
  await expectTitle("Copilot");
  await sidebar.getByRole("link", { name: /Wazuh/ }).click();
  await waitForRoute(page, "/wazuh");
  await expectTitle("Wazuh integration");
  await sidebar.locator(".brand").click();
  await waitForRoute(page, "/");
  await expectTitle("Overview");

  await sidebar.getByRole("link", { name: /Alert queue/ }).click();
  await waitForRoute(page, "/alerts");
  await expectTitle("Alert queue");
  await page.goBack();
  await waitForRoute(page, "/");
  await expectTitle("Overview");
  await page.goForward();
  await waitForRoute(page, "/alerts");
  await expectTitle("Alert queue");

  await page.goto(`${BASE}/`, { waitUntil: "networkidle" });
  await page.keyboard.press("Tab");
  const focused = await page.evaluate(() => document.activeElement?.textContent?.trim());
  assert.equal(focused, "Skip to main content");
  const skip = page.locator(".skip-link");
  assert.ok(await skip.isVisible());
  await page.keyboard.press("Enter");
  await waitUntil(async () => page.url().endsWith("#main-content"), "skip link updates the hash");
  assert.equal(await page.evaluate(() => document.activeElement?.id), "main-content");

  await page.locator(".topbar__sync").click();
  await page.locator(".toast", { hasText: "Demo feed synced" }).waitFor({ state: "visible" });
});

test("shell: toast can be dismissed manually", async ({ page }) => {
  await goto(page, "/");
  await page.locator(".topbar__sync").click();
  const toast = page.locator(".toast").first();
  await toast.waitFor({ state: "visible" });
  await toast.getByRole("button", { name: "Dismiss notification" }).click();
  await expectHidden(toast, "toast after manual dismiss");
});

test("shell: unknown routes show the custom not-found page", async ({ page }) => {
  await goto(page, "/this/route/does/not/exist");
  await expectText(page.locator(".notfound"), "This page isn't on the watch floor");
  await waitUntil(async () => (await page.locator(".topbar__title").innerText()) === "Sable", "topbar title Sable");
  await page.getByRole("link", { name: "Back to overview" }).click();
  await waitForRoute(page, "/");
  await page.getByRole("heading", { level: 1, name: /Maya\.$/ }).waitFor();
});

/* ------------------------------- responsive ------------------------------- */

async function drawerIsOpen(page, expected) {
  const sidebar = page.locator(".sidebar");
  await waitUntil(async () => {
    const open = await sidebar.evaluate((el) => el.classList.contains("is-open"));
    const box = await sidebar.boundingBox();
    const onScreen = Boolean(box && box.x + box.width > 1);
    return expected ? open && onScreen : !open && !onScreen;
  }, `navigation drawer ${expected ? "open" : "closed"}`);
}

test("mobile: no horizontal overflow on every page and the drawer navigation works", async ({ page }) => {
  const routes = [
    ["/", "Waiting on you"],
    ["/alerts", "Alert queue"],
    ["/alerts/ALT-7001", "Sable's assessment"],
    ["/alerts/ALT-7015", "This alert hasn't been triaged yet"],
    ["/investigations", "Investigations"],
    ["/investigations/INV-2041", "Sable's case brief"],
    ["/copilot", "What are we looking into?"],
    ["/wazuh", "Agent fleet"],
    ["/missing", "This page isn't on the watch floor"],
  ];
  for (const [route, text] of routes) {
    await goto(page, route);
    await expectText(page.locator("body"), text);
    const dims = await page.evaluate(() => ({
      scrollW: document.documentElement.scrollWidth,
      clientW: document.documentElement.clientWidth,
    }));
    assert.ok(
      dims.scrollW <= dims.clientW + 1,
      `${route} overflows horizontally on mobile: ${dims.scrollW}px > ${dims.clientW}px`,
    );
    await drawerIsOpen(page, false);
  }

  await goto(page, "/alerts");
  const rows = page.locator("tr.alert-row");
  assert.equal(await rows.count(), 12);
  // The table scrolls inside its panel instead of widening the document.
  const tableScroll = await page.locator(".table-scroll").evaluate((el) => ({
    clientW: el.clientWidth,
    scrollW: el.scrollWidth,
  }));
  assert.ok(tableScroll.scrollW > tableScroll.clientW, "alert table should scroll horizontally inside its container");
  await page.locator(".table-scroll").evaluate((el) => {
    el.scrollLeft = 200;
  });
  assert.ok((await page.locator(".table-scroll").evaluate((el) => el.scrollLeft)) > 0);

  await page.getByRole("button", { name: "Open navigation" }).click();
  await drawerIsOpen(page, true);
  await page.mouse.click(380, 420);
  await drawerIsOpen(page, false);

  await page.getByRole("button", { name: "Open navigation" }).click();
  await drawerIsOpen(page, true);
  await page.keyboard.press("Escape");
  await drawerIsOpen(page, false);

  await page.getByRole("button", { name: "Open navigation" }).click();
  await drawerIsOpen(page, true);
  await page.locator(".sidebar").getByRole("link", { name: /Copilot/ }).click();
  await waitForRoute(page, "/copilot");
  await drawerIsOpen(page, false);

  await goto(page, "/alerts/ALT-7001");
  const dims = await page.evaluate(() => ({
    scrollW: document.documentElement.scrollWidth,
    clientW: document.documentElement.clientWidth,
    buttons: [...document.querySelectorAll(".action-row__buttons button")].every((el) => {
      const rect = el.getBoundingClientRect();
      return rect.width > 0 && rect.right <= document.documentElement.clientWidth + 1;
    }),
  }));
  assert.ok(dims.scrollW <= dims.clientW + 1, "mobile alert detail has no page overflow");
  assert.ok(dims.buttons, "action buttons fit inside the mobile viewport");
}, { mobile: true });

test("mobile: alert not-found page still fits the viewport", async ({ page, ignoreHttp }) => {
  ignoreHttp(404);
  await goto(page, "/alerts/ALT-0000");
  await expectText(page.locator(".empty"), "Alert not found");
  const dims = await page.evaluate(() => ({
    scrollW: document.documentElement.scrollWidth,
    clientW: document.documentElement.clientWidth,
  }));
  assert.ok(dims.scrollW <= dims.clientW + 1, `not-found overflows: ${dims.scrollW}px`);
}, { mobile: true });

test("auth: visitors must sign in, wrong passwords fail, login keeps the deep link and Sign out ends the session", async ({ page, ignoreHttp }) => {
  ignoreHttp(401);
  await page.goto(`${BASE}/alerts`, { waitUntil: "networkidle" });
  await waitForRoute(page, "/login");
  await expectText(page.locator(".login-card"), "Sign in to Sable");
  assert.equal(await page.locator("h1").count(), 1);
  assert.equal(await page.locator("main").count(), 1);
  assert.equal(await page.locator(".login-card").getByLabel("Username").count(), 1);
  assert.equal(await page.locator(".login-card").getByLabel("Password").count(), 1);

  await page.locator(".login-card").getByLabel("Username").fill(E2E_USER);
  await page.locator(".login-card").getByLabel("Password").fill("definitely-wrong-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expectText(page.locator(".login-error"), "Incorrect username or password.");
  assert.equal(currentRoute(page), "/login");

  await page.locator(".login-card").getByLabel("Password").fill(E2E_PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await waitForRoute(page, "/alerts");
  await expectText(page.locator(".topbar__title"), "Alert queue");
  await expectText(page.locator(".sidebar"), "Maya Chen");

  await page.locator(".sidebar").getByRole("button", { name: "Sign out" }).click();
  await waitForRoute(page, "/login");
  await expectText(page.locator(".login-card"), "Sign in to Sable");

  // The old session cookie is gone: protected pages bounce back to login.
  await goto(page, "/wazuh");
  await waitForRoute(page, "/login");

  // Signing back in lands on the requested page.
  await page.locator(".login-card").getByLabel("Username").fill(E2E_USER);
  await page.locator(".login-card").getByLabel("Password").fill(E2E_PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await waitForRoute(page, "/wazuh");
  await expectText(page.locator(".topbar__title"), "Wazuh integration");
}, { anonymous: true });

test("accessibility: every page has one h1, one main landmark and labelled controls", async ({ page, ignoreHttp }) => {
  ignoreHttp(404);
  const routes = [
    "/",
    "/alerts",
    "/alerts/ALT-7001",
    "/alerts/ALT-7015",
    "/alerts/ALT-0000",
    "/investigations",
    "/investigations/INV-2041",
    "/investigations/INV-0000",
    "/copilot",
    "/wazuh",
    "/missing-route",
  ];
  for (const route of routes) {
    await goto(page, route);
    await page.waitForTimeout(150);
    const audit = await page.evaluate(() => {
      const h1s = [...document.querySelectorAll("h1")].map((el) => el.textContent?.trim());
      const toName = (el) => (el.getAttribute("aria-label") || el.getAttribute("title") || el.textContent || el.getAttribute("placeholder") || "").trim();
      const controls = [...document.querySelectorAll("button, a[href], input, select, textarea")];
      const unnamed = controls
        .filter((el) => !toName(el) && !el.getAttribute("aria-labelledby") && !(el.id && document.querySelector(`label[for="${el.id}"]`)))
        .map((el) => el.outerHTML.slice(0, 90));
      const ids = [...document.querySelectorAll("[id]")].map((el) => el.id);
      const duplicateIds = [...new Set(ids.filter((id, index) => ids.indexOf(id) !== index))];
      const imagesWithoutAlt = [...document.querySelectorAll("img")].filter((img) => !img.hasAttribute("alt")).length;
      return {
        h1s,
        main: document.querySelectorAll("main").length,
        unnamed,
        duplicateIds,
        imagesWithoutAlt,
        lang: document.documentElement.lang,
      };
    });
    assert.equal(audit.h1s.length, 1, `${route} should have exactly one h1 (got ${JSON.stringify(audit.h1s)})`);
    assert.ok(audit.h1s[0].length > 2, `${route} h1 should not be empty`);
    assert.equal(audit.main, 1, `${route} should have one main landmark`);
    assert.deepEqual(audit.unnamed, [], `${route} has controls without accessible names`);
    assert.deepEqual(audit.duplicateIds, [], `${route} has duplicate ids`);
    assert.equal(audit.imagesWithoutAlt, 0, `${route} has images without alt text`);
    assert.equal(audit.lang, "en");
  }
});

test("reduced motion: page and controls collapse animation durations", async ({ page }) => {
  await goto(page, "/");
  await page.getByRole("heading", { level: 1, name: /Maya\.$/ }).waitFor();
  const durations = await page.evaluate(() => {
    const pageEl = document.querySelector(".page");
    const button = document.querySelector(".btn");
    const parse = (value) => Math.max(...value.split(",").map((part) => parseFloat(part) || 0));
    return {
      page: parse(getComputedStyle(pageEl).animationDuration),
      button: parse(getComputedStyle(button).transitionDuration),
      scrollBehavior: getComputedStyle(document.documentElement).scrollBehavior,
    };
  });
  assert.ok(durations.page < 0.01, `page animation should be ~0s, got ${durations.page}s`);
  assert.ok(durations.button < 0.01, `button transition should be ~0s, got ${durations.button}s`);
  assert.equal(durations.scrollBehavior, "auto");
}, { reducedMotion: true });

/* ------------------------------- API checks ------------------------------- */

test("api: validation, bounds, error shapes and SPA fallback", async ({ page, ignoreHttp }) => {
  ignoreHttp(400);
  ignoreHttp(404);
  ignoreHttp(409);
  ignoreHttp(413);

  const health = await apiJson(page, "/api/health");
  assert.equal(health.ok, true);
  assert.equal(health.mode, "demo");
  assert.equal(health.ai.live, false);

  const me = await apiJson(page, "/api/me");
  assert.deepEqual(me, { username: "maya", name: "Maya Chen", initials: "MC", role: "Tier 2 SOC Analyst" });

  assert.equal((await apiJson(page, "/api/dashboard?range=bogus")).range, "24h");
  assert.equal((await apiJson(page, "/api/dashboard?range=7d")).tape.length, 7);

  const clamped = await apiJson(page, "/api/alerts?limit=99999&offset=-50");
  assert.equal(clamped.limit, 200);
  assert.equal(clamped.offset, 0);
  assert.equal(clamped.items.length, 36);
  assert.equal(clamped.facets.all, 36);
  const single = await apiJson(page, "/api/alerts?limit=-5&view=bogus&sort=bogus");
  assert.equal(single.limit, 1);
  assert.equal(single.items.length, 1);
  assert.equal(single.items[0].id, "ALT-7004");

  const missingAlert = await page.request.get(`${BASE}/api/alerts/ALT-0000`);
  assert.equal(missingAlert.status(), 404);
  const missingAlertBody = await missingAlert.json();
  assert.equal(typeof missingAlertBody.error, "string");
  assert.match(missingAlertBody.message, /ALT-0000/);

  const badStatus = await apiSend(page, "PATCH", "/api/alerts/ALT-7001", { status: "nope" }, 400);
  assert.equal(badStatus.error, "request_error");
  const emptyPatch = (await apiSend(page, "PATCH", "/api/alerts/ALT-7001", {})).alert;
  assert.equal(emptyPatch.status, "new");
  const assign = (await apiSend(page, "PATCH", "/api/alerts/ALT-7001", { status: "escalated", assignee: "Sam Rivera" })).alert;
  assert.equal(assign.status, "escalated");
  assert.equal(assign.assignee, "Sam Rivera");
  await apiSend(page, "PATCH", "/api/alerts/ALT-0000", { status: "resolved" }, 404);

  const triageMissing = await page.request.post(`${BASE}/api/alerts/ALT-0000/triage`);
  assert.equal(triageMissing.status(), 404);
  const triage = (await apiSend(page, "POST", "/api/alerts/ALT-7015/triage")).alert;
  assert.equal(triage.verdict, "true_positive");
  const retriage = await apiSend(page, "POST", "/api/alerts/ALT-7015/triage");
  assert.equal(retriage.engine, "sable-local-rules-v2");

  await apiSend(page, "POST", "/api/alerts/ALT-7001/recommendations/rec-7001-1/decision", {}, 400);
  await apiSend(page, "POST", "/api/alerts/ALT-0000/recommendations/rec-7001-1/decision", { decision: "approve" }, 404);
  await apiSend(page, "POST", "/api/alerts/ALT-7001/recommendations/nope/decision", { decision: "approve" }, 404);
  const decided = await apiSend(page, "POST", "/api/alerts/ALT-7001/recommendations/rec-7001-1/decision", {
    decision: "approve",
    actor: "Night Shift Bot",
  });
  // The approver comes from the signed-in user, so a spoofed body actor is ignored.
  assert.equal(decided.recommendation.decidedBy, "Maya Chen");
  assert.equal(decided.recommendation.status, "executed");
  await apiSend(page, "POST", "/api/alerts/ALT-7001/recommendations/rec-7001-1/decision", { decision: "reject" }, 409);
  const rejected = await apiSend(page, "POST", "/api/alerts/ALT-7001/recommendations/rec-7001-2/decision", { decision: "reject" });
  assert.equal(rejected.recommendation.status, "rejected");

  await apiSend(page, "POST", "/api/investigations", {}, 400);
  await apiSend(page, "POST", "/api/investigations", { alertId: "ALT-0000" }, 404);
  const created = await apiSend(page, "POST", "/api/investigations", { alertId: "ALT-7005", title: "Custom case title", owner: "Sam Rivera" }, 201);
  assert.equal(created.created, true);
  assert.equal(created.investigation.title, "Custom case title");
  assert.equal(created.investigation.owner, "Sam Rivera");
  const duplicate = await apiSend(page, "POST", "/api/investigations", { alertId: "ALT-7005" });
  assert.equal(duplicate.created, false);
  assert.equal(duplicate.investigation.id, created.investigation.id);
  await apiSend(page, "PATCH", "/api/investigations/INV-0000", { status: "closed" }, 404);
  await apiSend(page, "PATCH", "/api/investigations/INV-2041", { status: "bogus" }, 400);
  const patched = await apiSend(page, "PATCH", "/api/investigations/INV-2041", { status: "monitoring", owner: "Sam Rivera" });
  assert.equal(patched.investigation.status, "monitoring");
  assert.equal(patched.investigation.owner, "Sam Rivera");
  const activeOnly = await apiJson(page, "/api/investigations?filter=active");
  assert.ok(activeOnly.items.every((item) => item.status !== "closed"));
  const allCases = await apiJson(page, "/api/investigations");
  assert.equal(allCases.items.length, 6);

  await apiSend(page, "POST", "/api/copilot/chat", { message: "   " }, 400);
  await apiSend(page, "POST", "/api/copilot/chat", { message: "x".repeat(2001) }, 400);
  const chat = await apiSend(page, "POST", "/api/copilot/chat", { message: "Hello" });
  assert.equal(chat.message.role, "assistant");
  const stored = await apiJson(page, `/api/copilot/conversations/${chat.conversationId}`);
  assert.equal(stored.messages.length, 2);
  await apiJson(page, "/api/copilot/conversations/cnv_missing", 404);

  const offline = await apiJson(page, "/api/integrations/wazuh/agents?status=disconnected");
  assert.equal(offline.items.length, 2);
  assert.equal(offline.counts.all, 14);
  const none = await apiJson(page, "/api/integrations/wazuh/agents?status=bogus");
  assert.equal(none.items.length, 0);
  const agentSearch = await apiJson(page, "/api/integrations/wazuh/agents?q=K8S");
  assert.equal(agentSearch.items.length, 2);
  const wazuh = await apiJson(page, "/api/integrations/wazuh");
  assert.equal(wazuh.counts.alerts, 36);
  assert.equal(wazuh.syncLookbackHours, 24);
  assert.equal(wazuh.syncLimit, 25);
  const leaks = JSON.stringify(wazuh);
  assert.ok(!/password|api[_-]?key|token/i.test(leaks), "status payload must not leak secrets");

  const blankSearch = await apiJson(page, "/api/search?q=");
  assert.deepEqual(blankSearch.alerts, []);
  const search = await apiJson(page, "/api/search?q=kerberoast");
  assert.ok(search.alerts.length > 0);
  assert.ok(search.investigations.length > 0);

  const unknownApi = await page.request.get(`${BASE}/api/definitely-not-a-route`);
  assert.equal(unknownApi.status(), 404);
  assert.equal((await unknownApi.json()).error, "not_found");

  const apiCookie = (await page.context().cookies()).map((item) => `${item.name}=${item.value}`).join("; ");
  const malformed = await fetch(`${BASE}/api/copilot/chat`, {
    method: "POST",
    headers: { "content-type": "application/json", cookie: apiCookie },
    body: '{"message": ',
  });
  assert.equal(malformed.status, 400);
  assert.equal((await malformed.json()).error, "bad_request");

  const oversized = await fetch(`${BASE}/api/copilot/chat`, {
    method: "POST",
    headers: { "content-type": "application/json", cookie: apiCookie },
    body: JSON.stringify({ message: "x".repeat(300_000) }),
  });
  assert.equal(oversized.status, 413);

  const spa = await page.request.get(`${BASE}/alerts/ALT-7001`);
  assert.equal(spa.status(), 200);
  assert.match(spa.headers()["content-type"], /text\/html/);
  assert.ok((await spa.text()).includes('<div id="root"></div>'));
});

/* =================================== RUN ================================== */

const only = process.argv.find((arg) => arg.startsWith("--grep="))?.slice("--grep=".length);
const selected = only
  ? tests.filter((item) => `${item.name} ${item.fn.toString()}`.toLowerCase().includes(only.toLowerCase()))
  : tests;
if (selected.length === 0) {
  console.error(`No tests matched --grep=${only}`);
  process.exit(1);
}

await waitForServer();
await ensureTestAccount();
const browser = await chromium.launch();
const results = [];

for (const item of selected) {
  resetDatabase();
  const context = await browser.newContext({
    viewport: item.mobile ? { width: 390, height: 844 } : { width: 1440, height: 900 },
    hasTouch: Boolean(item.mobile),
    locale: "en-US",
    timezoneId: "Asia/Kolkata",
    reducedMotion: item.reducedMotion ? "reduce" : "no-preference",
    permissions: ["clipboard-read", "clipboard-write"],
  });
  if (item.anonymous !== true) await loginContext(context);
  const page = await context.newPage();
  const problems = { console: [], pageerror: [], failed: [], http: [] };
  const ignoredHttp = new Set();
  const ignoreHttp = (status) => ignoredHttp.add(Number(status));

  page.on("console", (message) => {
    if (message.type() !== "error") return;
    const text = message.text();
    // Browser resource errors are already tracked with status + URL via the response listener.
    if (/^Failed to load resource: the server responded with a status of \d+/.test(text)) return;
    if (/^Failed to load resource: net::ERR_ABORTED/.test(text)) return;
    problems.console.push(text);
  });
  page.on("pageerror", (error) => problems.pageerror.push(error.message));
  page.on("response", (response) => {
    const status = response.status();
    if (status >= 400 && !ignoredHttp.has(status)) {
      problems.http.push(`HTTP ${status} ${response.url()}`);
    }
  });
  page.on("requestfailed", (request) => {
    const error = request.failure()?.errorText ?? "unknown";
    if (error === "net::ERR_ABORTED") return;
    problems.failed.push(`${request.method()} ${request.url()} (${error})`);
  });

  const started = Date.now();
  try {
    await item.fn({ page, context, browser, ignoreHttp, baseUrl: BASE });
    const remaining = [
      ...problems.pageerror.map((value) => `pageerror: ${value}`),
      ...problems.console.map((value) => `console: ${value}`),
      ...problems.failed.map((value) => `requestfailed: ${value}`),
      ...problems.http.map((value) => value),
    ];
    if (remaining.length > 0) {
      throw new Error(`Browser reported problems:\n  - ${remaining.join("\n  - ")}`);
    }
    results.push({ item, ok: true, ms: Date.now() - started });
    console.log(`  PASS  ${item.name} (${Date.now() - started}ms)`);
  } catch (error) {
    results.push({ item, ok: false, ms: Date.now() - started, error });
    console.log(`  FAIL  ${item.name} (${Date.now() - started}ms)`);
    console.log(
      String(error?.stack || error)
        .split("\n")
        .slice(0, 15)
        .map((line) => `        ${line}`)
        .join("\n"),
    );
    try {
      fs.mkdirSync(path.join(TMP, "e2e-failures"), { recursive: true });
      const slug = item.name.replace(/[^a-z0-9]+/gi, "-").slice(0, 60);
      await page.screenshot({ path: path.join(TMP, "e2e-failures", `${slug}.png`), fullPage: false });
      fs.writeFileSync(
        path.join(TMP, "e2e-failures", `${slug}.txt`),
        `URL: ${page.url()}\n\n${String(error?.stack || error)}\n\nPage text:\n${await page.locator("body").innerText().catch(() => "")}\n`,
      );
    } catch {
      // diagnostics are best-effort
    }
  } finally {
    await context.close();
  }
}

await browser.close();
server.kill();
for (const suffix of ["", "-wal", "-shm"]) {
  try {
    fs.rmSync(`${DB_PATH}${suffix}`, { force: true });
  } catch {
    // ignore cleanup failures on Windows locks
  }
}

const failed = results.filter((result) => !result.ok);
console.log(`\n${results.length - failed.length} passed, ${failed.length} failed, ${results.length} total`);
if (failed.length > 0) {
  console.log("\nFailed:");
  for (const result of failed) console.log(`  - ${result.item.name}`);
  process.exitCode = 1;
}
