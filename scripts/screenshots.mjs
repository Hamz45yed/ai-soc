/**
 * Captures the README screenshots in docs/screenshots.
 *
 * Usage:
 *   npm run build && npm start      # in one terminal (http://localhost:8787)
 *   npm run screenshots             # in another
 *
 * Requirements: `npx playwright install chromium` once.
 */
import { chromium } from "playwright";
import fs from "node:fs";
import path from "node:path";

const BASE = process.env.BASE_URL || "http://127.0.0.1:8787";
const OUT = path.resolve("docs/screenshots");
fs.mkdirSync(OUT, { recursive: true });

const browser = await chromium.launch();
const problems = [];

async function openPage(viewport) {
  const context = await browser.newContext({
    viewport,
    deviceScaleFactor: 1,
    locale: "en-US",
    timezoneId: "Asia/Kolkata",
  });
  const page = await context.newPage();
  page.on("console", (message) => {
    if (message.type() === "error") problems.push(`console: ${message.text()}`);
  });
  page.on("pageerror", (error) => problems.push(`pageerror: ${error.message}`));
  return { context, page };
}

async function capture(page, name, url, readyText) {
  await page.goto(`${BASE}${url}`, { waitUntil: "networkidle" });
  if (readyText) await page.getByText(readyText, { exact: false }).first().waitFor({ state: "visible", timeout: 15000 });
  await page.waitForTimeout(900);
  await page.screenshot({
    path: path.join(OUT, `${name}.png`),
    animations: "disabled",
  });
  console.log(`captured ${name}.png <- ${url}`);
}

/* Desktop captures */
for (const [name, url, viewport, ready] of [
  ["overview", "/", { width: 1440, height: 900 }, "Waiting on you"],
  ["alerts", "/alerts", { width: 1440, height: 900 }, "Alert queue"],
  ["alert-detail", "/alerts/ALT-7001", { width: 1440, height: 1000 }, "Why Sable thinks so"],
  ["investigations", "/investigations", { width: 1440, height: 900 }, "Investigations"],
  ["wazuh", "/wazuh", { width: 1440, height: 1000 }, "Agent fleet"],
]) {
  const { context, page } = await openPage(viewport);
  await capture(page, name, url, ready);
  await context.close();
}

/* Copilot with a real answer and citations */
{
  const { context, page } = await openPage({ width: 1440, height: 900 });
  await page.goto(`${BASE}/copilot`, { waitUntil: "networkidle" });
  await page.getByRole("button", { name: /What needs my attention right now\?/ }).first().click();
  await page.waitForSelector(".msg--assistant .msg__content", { timeout: 15000 });
  await page.waitForSelector(".msg__citations .citation-chip", { timeout: 15000 });
  await page.waitForTimeout(600);
  await page.screenshot({ path: path.join(OUT, "copilot.png"), animations: "disabled" });
  console.log("captured copilot.png <- /copilot (answered)");
  await context.close();
}

/* Mobile overview */
{
  const { context, page } = await openPage({ width: 390, height: 844 });
  await capture(page, "mobile-overview", "/", "Waiting on you");
  await context.close();
}

await browser.close();

if (problems.length) {
  console.error(`\nBrowser reported problems:\n${problems.join("\n")}`);
  process.exitCode = 1;
} else {
  console.log("\nNo browser console or page errors.");
}
