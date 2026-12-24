import type { IntegrationCheck, WazuhStatusResponse } from "@sable/shared";
import type { AiEngine } from "../ai/engine.js";
import type { Store } from "../db.js";
import { WazuhIndexerClient, WazuhManagerClient } from "./client.js";
import { safeOrigin, type WazuhConfig } from "./config.js";
import { refreshDemoPresence } from "./presence.js";

export async function buildWazuhStatus(
  store: Store,
  ai: AiEngine,
  config: WazuhConfig,
  now: Date = new Date(),
): Promise<WazuhStatusResponse> {
  const mode: "demo" | "live" = config.live ? "live" : "demo";
  if (!config.live) refreshDemoPresence(store, now);

  let manager: IntegrationCheck;
  let indexer: IntegrationCheck;
  let activeResponse: IntegrationCheck;

  if (!config.live) {
    manager = {
      state: "demo",
      label: "Manager API",
      detail: "Not connected. Sable is serving the bundled synthetic feed.",
      endpoint: null,
    };
    indexer = {
      state: "demo",
      label: "Indexer API",
      detail: "Not connected. Alerts come from the synthetic demo dataset.",
      endpoint: null,
    };
    activeResponse = {
      state: "demo",
      label: "Active response",
      detail: "Approved actions are simulated. No host, account or network changes are made.",
      endpoint: null,
    };
  } else {
    const managerOrigin = safeOrigin(config.manager.url);
    const indexerOrigin = safeOrigin(config.indexer.url);

    if (!config.manager.configured) {
      manager = {
        state: "not_configured",
        label: "Manager API",
        detail: "Set WAZUH_API_URL, WAZUH_API_USER and WAZUH_API_PASSWORD to sync agents and run active response.",
        endpoint: managerOrigin,
      };
    } else {
      manager = await (async (): Promise<IntegrationCheck> => {
        try {
          const client = new WazuhManagerClient(config);
          await client.authenticate(3000);
          const info = await client.getInfo(3000);
          return {
            state: "connected",
            label: "Manager API",
            detail: `Wazuh ${info.version} · authenticated as ${config.manager.user}`,
            endpoint: managerOrigin,
          };
        } catch (error) {
          return {
            state: "error",
            label: "Manager API",
            detail: error instanceof Error ? error.message : "Manager API request failed",
            endpoint: managerOrigin,
          };
        }
      })();
    }

    if (!config.indexer.configured) {
      indexer = {
        state: "not_configured",
        label: "Indexer API",
        detail: "Set WAZUH_INDEXER_URL, WAZUH_INDEXER_USER and WAZUH_INDEXER_PASSWORD to ingest alerts.",
        endpoint: indexerOrigin,
      };
    } else {
      const probe = await new WazuhIndexerClient(config).probe(3500);
      indexer = probe.reachable
        ? { state: "connected", label: "Indexer API", detail: `${probe.detail} · signed in as ${config.indexer.user}`, endpoint: indexerOrigin }
        : { state: "error", label: "Indexer API", detail: probe.detail, endpoint: indexerOrigin };
    }

    activeResponse = config.activeResponse.blockCommand
      ? {
          state: manager.state === "connected" ? "connected" : manager.state === "error" ? "error" : "not_configured",
          label: "Active response",
          detail: `block_ip → ${config.activeResponse.blockCommand} (IPv4 only) · isolate_host → ${config.activeResponse.isolateCommand ?? "manual (no command configured)"} · timeout ${config.activeResponse.timeoutSeconds}s`,
          endpoint: managerOrigin,
        }
      : {
          state: "not_configured",
          label: "Active response",
          detail: "WAZUH_AR_BLOCK_COMMAND is empty. Approved actions stay manual.",
          endpoint: managerOrigin,
        };
  }

  const count = (sql: string, params: unknown[] = []): number =>
    (store.db.prepare(sql).get(...params) as { count: number }).count;

  const counts = {
    alerts: count("SELECT COUNT(*) AS count FROM alerts"),
    alertsLast24h: count("SELECT COUNT(*) AS count FROM alerts WHERE timestamp >= ?", [
      new Date(now.getTime() - 86_400_000).toISOString(),
    ]),
    untriaged: count("SELECT COUNT(*) AS count FROM alerts WHERE verdict = 'untriaged'"),
    agentsConnected: count("SELECT COUNT(*) AS count FROM agents WHERE status = 'connected'"),
    agentsDisconnected: count("SELECT COUNT(*) AS count FROM agents WHERE status = 'disconnected'"),
    agentsPending: count("SELECT COUNT(*) AS count FROM agents WHERE status = 'pending'"),
  };

  const syncRuns = store.listSyncRuns(10);

  return {
    mode,
    manager,
    indexer,
    activeResponse,
    ai: {
      engine: ai.status.engine,
      provider: ai.status.live ? ai.status.provider : "Local rule engine",
      model: ai.status.model,
      live: ai.status.live,
    },
    counts,
    lastSync: syncRuns[0] ?? null,
    syncRuns,
    syncLookbackHours: config.lookbackHours,
    syncLimit: config.syncLimit,
  };
}
