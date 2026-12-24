import dotenv from "dotenv";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildApp } from "./app.js";
import { resolveWazuhConfig } from "./wazuh/config.js";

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

const app = await buildApp({ env, logger: env.NODE_ENV === "production" });
const wazuh = resolveWazuhConfig(env);

try {
  await app.listen({ port, host });
  console.log("");
  console.log("  Sable API is running");
  console.log(`  Local:   http://localhost:${port}`);
  console.log(`  Wazuh:   ${wazuh.live ? "live adapter" : "demo feed (synthetic data)"}`);
  console.log(`  Health:  http://localhost:${port}/api/health`);
  console.log("");
} catch (error) {
  console.error("Failed to start Sable API:", error);
  process.exit(1);
}

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, async () => {
    console.log(`\nReceived ${signal}, shutting down…`);
    await app.close();
    process.exit(0);
  });
}
