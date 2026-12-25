import dotenv from "dotenv";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildApp } from "./app.js";
import { createAiEngine } from "./ai/engine.js";
import { openDatabase, Store } from "./db.js";
import { resolveWazuhConfig } from "./wazuh/config.js";
import { startAutoSync } from "./wazuh/scheduler.js";
import { syncWazuh } from "./wazuh/sync.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(here, "..", "..", "..");

for (const candidate of [
  path.join(projectRoot, ".env"),
  path.join(projectRoot, "apps", "api", ".env"),
  path.join(process.cwd(), ".env"),
]) {
  if (fs.existsSync(candidate)) {
    dotenv.config({ path: candidate, override: false, quiet: true });
  }
}

const env = process.env;
const port = Number(env.PORT ?? 8787) || 8787;
const host = env.HOST ?? "0.0.0.0";

const db = openDatabase(env.DATABASE_PATH);
const store = new Store(db);
const ai = createAiEngine(env);
const app = await buildApp({ env, db, ai, logger: env.NODE_ENV === "production" });
const wazuh = resolveWazuhConfig(env);
let autoSync: ReturnType<typeof startAutoSync> | null = null;

try {
  await app.listen({ port, host });
  console.log("");
  console.log("  Sable API is running");
  console.log(`  Local:   http://localhost:${port}`);
  console.log(`  Wazuh:   ${wazuh.live ? "live adapter" : "demo feed (synthetic data)"}`);
  const setupCode = (app as unknown as { sableSetupCode?: string | null }).sableSetupCode;
  if (setupCode) {
    console.log(`  First-run setup code: ${setupCode}`);
    console.log("  Enter this one-time code on the login page to create the first admin account.");
  }
  if (wazuh.live && wazuh.syncIntervalSeconds > 0) {
    autoSync = startAutoSync({
      intervalMs: wazuh.syncIntervalSeconds * 1000,
      initialDelayMs: 3000,
      run: async () => {
        const result = await syncWazuh(store, ai, wazuh);
        console.log(`  [auto-sync] ${result.message}`);
      },
      onError: (error) => console.error("[auto-sync] failed:", error instanceof Error ? error.message : error),
    });
    console.log(`  Auto-sync: every ${wazuh.syncIntervalSeconds}s`);
  }
  console.log(`  Health:  http://localhost:${port}/api/health`);
  console.log("");
} catch (error) {
  console.error("Failed to start Sable API:", error);
  process.exit(1);
}

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, async () => {
    console.log(`\nReceived ${signal}, shutting down…`);
    autoSync?.stop();
    await app.close();
    db.close();
    process.exit(0);
  });
}
