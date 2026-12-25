/**
 * Runs every sample in wazuh/rules/tests/samples.json through wazuh-logtest.
 * Usage (on a Wazuh manager lab host): node wazuh/rules/tests/run-logtest.mjs
 * Exits non-zero if any rule fails to match its positive sample or matches its negative sample.
 */
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const manifest = JSON.parse(fs.readFileSync(path.join(here, "samples.json"), "utf8"));
const LOGTEST = process.env.WAZUH_LOGTEST || "/var/ossec/bin/wazuh-logtest";
const runner = process.env.WAZUH_LOGTEST_RUNNER || "sudo";

function runLogtest(logs) {
  const result = spawnSync(runner, [LOGTEST], {
    input: logs.join("\n") + "\n",
    encoding: "utf8",
    timeout: 30_000,
  });
  if (result.error) throw result.error;
  return `${result.stdout ?? ""}\n${result.stderr ?? ""}`;
}

function emits(output, ruleId) {
  return new RegExp(`id:\\s*'${ruleId}'`).test(output);
}

let failed = 0;
for (const [ruleId, sample] of Object.entries(manifest.rules)) {
  const posLogs = sample.match.map((key) => manifest.logs[key]);
  const negLogs = sample.no_match.map((key) => manifest.logs[key]);
  if (posLogs.some((line) => !line) || negLogs.some((line) => !line)) {
    console.error(`FAIL ${ruleId}: missing sample log`);
    failed += 1;
    continue;
  }
  const posOut = runLogtest(posLogs);
  const posOk = emits(posOut, ruleId);
  const negOut = runLogtest(negLogs);
  const negOk = !emits(negOut, ruleId);
  if (posOk && negOk) {
    console.log(`PASS ${ruleId}: positive matched, negative did not`);
  } else {
    failed += 1;
    console.error(`FAIL ${ruleId}: positive=${posOk ? "ok" : "NO MATCH"}, negative=${negOk ? "ok" : "FALSE MATCH"}`);
    if (!posOk) console.error(posOut.split("\n").slice(-25).join("\n"));
    if (!negOk) console.error(negOut.split("\n").slice(-25).join("\n"));
  }
}
console.log(`\n${Object.keys(manifest.rules).length - failed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
