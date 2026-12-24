import type { DB } from "./db.js";
import { Store } from "./db.js";
import { buildSeedData } from "./seed-data.js";

export function isDatabaseEmpty(db: DB): boolean {
  const row = db.prepare("SELECT COUNT(*) AS count FROM alerts").get() as { count: number };
  return row.count === 0;
}

/** Wipe all domain tables (not the schema) and load the synthetic demo feed. */
export function resetAndSeed(db: DB, now: Date = new Date()): void {
  db.exec("DELETE FROM messages; DELETE FROM conversations; DELETE FROM sync_runs; DELETE FROM alerts; DELETE FROM investigations; DELETE FROM agents;");
  seedDatabase(db, now);
}

export function seedDatabase(db: DB, now: Date = new Date()): void {
  const store = new Store(db);
  const data = buildSeedData(now);
  const base = now.getTime();
  const isoAgo = (minutes: number) => new Date(base - minutes * 60_000).toISOString();

  store.transaction(() => {
    for (const agent of data.agents) store.upsertAgent(agent);
    for (const investigation of data.investigations) {
      store.insertInvestigation({
        ...investigation,
        createdAt: investigation.createdAt,
        updatedAt: investigation.updatedAt,
      });
    }
    for (const alert of data.alerts) store.insertAlert(alert);
    db.prepare(
      `INSERT INTO sync_runs (started_at, finished_at, mode, status, alerts_ingested, agents_synced, alerts_triaged, duration_ms, message)
       VALUES (?, ?, 'demo', 'success', ?, ?, ?, ?, ?)`,
    ).run(
      isoAgo(3),
      isoAgo(2),
      data.alerts.length,
      data.agents.length,
      data.alerts.filter((alert) => alert.verdict !== "untriaged").length,
      942,
      "Demo feed loaded from the bundled synthetic dataset.",
    );
  });
}

export function ensureSeeded(db: DB): boolean {
  if (!isDatabaseEmpty(db)) return false;
  seedDatabase(db);
  return true;
}
