/**
 * Runs every sample in wazuh/rules/tests/samples.json through wazuh-logtest.
 *
 * Linux rules (sshd/sudo decoders) are fully exercised. Windows EventChannel
 * JSON cannot be decoded by wazuh-logtest (the eventchannel decoder is only
 * invoked for real agent events), so rules marked UNTESTED in samples.json are
 * reported as UNTESTED instead of PASS/FAIL. See wazuh/README.md.
 */
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const manifestPath = process.env.WAZUH_SAMPLES || path.join(here, "samples.json");
const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
const LOGTEST = process.env.WAZUH_LOGTEST || "/var/ossec/bin/wazuh-logtest";
const runner = process.env.WAZUH_LOGTEST_RUNNER || "sudo";

function runLogtest(logs) {
  const result = spawnSync(runner, [LOGTEST], {
    input: logs.join("\n") + "\n",
    encoding: "utf8",
    timeout: 30_000,
    env: { ...process.env, WAZUH_LOCAL: "1" },
  });
  if (result.error) throw result.error;
  return `${result.stdout ?? ""}\n${result.stderr ?? ""}`;
}

function emits(output, ruleId) {
  return new RegExp(`id:\\s*'${ruleId}'`).test(output);
}

let failed = 0;
let passed = 0;
let untested = 0;
for (const [ruleId, sample] of Object.entries(manifest.rules)) {
  if (sample.status === "UNTESTED") {
    untested += 1;
    console.log(`UNTESTED ${ruleId}: ${sample.reason ?? "cannot be exercised with wazuh-logtest"}`);
    continue;
  }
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
    passed += 1;
    console.log(`PASS ${ruleId}: positive matched, negative did not`);
  } else {
    failed += 1;
    console.error(`FAIL ${ruleId}: positive=${posOk ? "ok" : "NO MATCH"}, negative=${negOk ? "ok" : "FALSE MATCH"}`);
    if (!posOk) console.error(posOut.split("\n").slice(-25).join("\n"));
    if (!negOk) console.error(negOut.split("\n").slice(-25).join("\n"));
  }
}
console.log(`\n${passed} passed, ${failed} failed, ${untested} untested`);
process.exit(failed ? 1 : 0);
