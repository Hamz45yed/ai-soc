import type { AlertDetail, SyncResponse, WazuhAgent } from "@sable/shared";
import type { AiEngine } from "../ai/engine.js";
import type { Store } from "../db.js";
import { WazuhIndexerClient, WazuhManagerClient } from "./client.js";
import type { WazuhConfig } from "./config.js";
import { alertIdForDoc, parseIndexerHit, parseManagerAgent } from "./parse.js";
import { refreshDemoPresence } from "./presence.js";

async function runPool<T>(items: T[], concurrency: number, worker: (item: T) => Promise<void>): Promise<void> {
  let cursor = 0;
  const runners = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (cursor < items.length) {
      const index = cursor++;
      await worker(items[index]);
    }
  });
  await Promise.all(runners);
}

async function triageAlerts(store: Store, ai: AiEngine, alerts: AlertDetail[]): Promise<number> {
  let triaged = 0;
  await runPool(alerts, 3, async (alert) => {
    const assessment = await ai.triage(alert);
    if (store.getAlertRow(alert.id)) {
      store.saveAssessment(alert.id, assessment);
      triaged += 1;
    }
  });
  return triaged;
}

/**
 * Pull alerts/agents from Wazuh (live) or process pending items in the bundled
 * synthetic feed (demo). Every run is recorded in sync_runs.
 */
export async function syncWazuh(
  store: Store,
  ai: AiEngine,
  config: WazuhConfig,
  now: Date = new Date(),
): Promise<SyncResponse> {
  const started = Date.now();
  const runId = store.startSyncRun(config.live ? "live" : "demo");

  try {
    if (!config.live) {
      refreshDemoPresence(store, now);
      const pending = store
        .listAlerts({ view: "untriaged", limit: 50, sort: "oldest" })
        .items.map((item) => store.getAlert(item.id))
        .filter((item): item is AlertDetail => Boolean(item));
      const triaged = await triageAlerts(store, ai, pending);
      const message =
        triaged > 0
          ? `Demo feed: triaged ${triaged} pending ${triaged === 1 ? "alert" : "alerts"}. No live Wazuh manager is connected.`
          : "Demo feed is up to date — no new alerts to ingest. No live Wazuh manager is connected.";
      const durationMs = Date.now() - started;
      store.finishSyncRun(runId, {
        status: "success",
        alertsIngested: 0,
        agentsSynced: 0,
        alertsTriaged: triaged,
        message,
      });
      return { mode: "demo", alertsIngested: 0, agentsSynced: 0, alertsTriaged: triaged, message, durationMs };
    }

    if (!config.indexer.configured) {
      throw new Error("Live mode requires WAZUH_INDEXER_URL, WAZUH_INDEXER_USER and WAZUH_INDEXER_PASSWORD.");
    }

    let agentsSynced = 0;
    const knownAgents = new Map(store.listAgents().map((agent) => [agent.name, agent]));

    if (config.manager.configured) {
      const manager = new WazuhManagerClient(config);
      const rows = await manager.getAgents();
      for (const row of rows) {
        const agent = parseManagerAgent(row, now.toISOString());
        store.upsertAgent(agent);
        knownAgents.set(agent.name, agent);
        agentsSynced += 1;
      }
    }

    const indexer = new WazuhIndexerClient(config);
    const since = new Date(now.getTime() - config.lookbackHours * 3_600_000);
    const until = now;
    const pageSize = config.syncLimit;
    const seenDocKeys = new Set<string>();
    const newAlerts: AlertDetail[] = [];

    // The Indexer returns oldest first and we walk every page. Using a fixed
    // upper timestamp plus dedupe means new alerts arriving mid-sync are picked
    // up next run and nothing older is skipped because of a per-run cap.
    for (let from = 0; ; ) {
      const page = await indexer.searchAlertsPage(since, until, from, pageSize);
      if (page.hits.length === 0) break;

      for (const hit of page.hits) {
        const docKey = hit._id || alertIdForDoc(hit);
        if (seenDocKeys.has(docKey)) continue;
        seenDocKeys.add(docKey);
        if (hit._id && store.alertExistsByDocId(hit._id)) continue;
        const alert = parseIndexerHit(hit, now.toISOString());

        if (store.getAlertRow(alert.id)) {
          let suffix = 1;
          while (store.getAlertRow(`${alert.id}-${suffix}`)) suffix += 1;
          alert.id = `${alert.id}-${suffix}`;
          // Recommendation IDs are derived from the alert ID; rebuild them.
          alert.recommendations = alert.recommendations.map((rec, index) => ({
            ...rec,
            id: `rec-${alert.id}-auto-${index + 1}`,
          }));
        }

        if (!knownAgents.has(alert.agentName)) {
          const placeholder: WazuhAgent = {
            id: alert.agentId,
            name: alert.agentName,
            ip: alert.agentIp,
            os: { name: "Unknown", version: "", platform: "unknown" },
            version: "unknown",
            status: "connected",
            groups: [],
            lastSeen: now.toISOString(),
            nodeName: "unknown",
            registeredAt: now.toISOString(),
          };
          store.upsertAgent(placeholder);
          knownAgents.set(placeholder.name, placeholder);
        }

        store.insertAlert(alert, hit._id || alertIdForDoc(hit));
        newAlerts.push(alert);
      }

      from += page.hits.length;
      if (page.total > 0 && from >= page.total) break;
      if (page.hits.length < pageSize) break;
    }

    const alertsTriaged = await triageAlerts(store, ai, newAlerts);

    const managerNote = config.manager.configured
      ? ""
      : " Manager API is not configured, so agents were not synced.";
    const message = `Synced ${agentsSynced} agents and ingested ${newAlerts.length} new ${newAlerts.length === 1 ? "alert" : "alerts"} (${alertsTriaged} triaged).${managerNote}`;
    const durationMs = Date.now() - started;
    store.finishSyncRun(runId, {
      status: "success",
      alertsIngested: newAlerts.length,
      agentsSynced,
      alertsTriaged,
      message,
    });
    return {
      mode: "live",
      alertsIngested: newAlerts.length,
      agentsSynced,
      alertsTriaged,
      message,
      durationMs,
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : "Wazuh sync failed";
    store.finishSyncRun(runId, {
      status: "error",
      alertsIngested: 0,
      agentsSynced: 0,
      alertsTriaged: 0,
      message: message.slice(0, 500),
    });
    throw error;
  }
}

export { triageAlerts };
