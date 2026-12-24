import dotenv from "dotenv";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { openDatabase, Store } from "./db.js";
import { resetAndSeed } from "./seed.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(here, "..", "..", "..");
for (const candidate of [path.join(projectRoot, ".env"), path.join(process.cwd(), ".env")]) {
  if (fs.existsSync(candidate)) dotenv.config({ path: candidate, override: false, quiet: true });
}

const db = openDatabase(process.env.DATABASE_PATH);
resetAndSeed(db);
const store = new Store(db);
const alerts = store.listAlerts({ limit: 1 });
const agents = store.listAgents();
const cases = store.listInvestigations(true);
console.log(`Seeded Sable demo data: ${alerts.facets.all} alerts, ${cases.length} investigations, ${agents.length} agents.`);
db.close();
