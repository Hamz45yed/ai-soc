export interface WazuhConfig {
  /** Whether the adapter will talk to a real deployment or use the demo feed. */
  live: boolean;
  requestedMode: "auto" | "demo" | "live";
  indexer: {
    url: string | null;
    user: string | null;
    password: string | null;
    configured: boolean;
  };
  manager: {
    url: string | null;
    user: string | null;
    password: string | null;
    configured: boolean;
  };
  tlsRejectUnauthorized: boolean;
  lookbackHours: number;
  syncLimit: number;
  syncIntervalSeconds: number;
  activeResponse: {
    blockCommand: string | null;
    windowsBlockCommand: string | null;
    isolateCommand: string | null;
    timeoutSeconds: number;
  };
}

function str(value: string | undefined): string | null {
  const trimmed = (value ?? "").trim();
  return trimmed.length ? trimmed : null;
}

function cleanUrl(value: string | undefined): string | null {
  const raw = str(value);
  if (!raw) return null;
  return raw.replace(/\/+$/, "");
}

export function resolveWazuhConfig(env: Record<string, string | undefined> = process.env): WazuhConfig {
  const requested = (env.WAZUH_MODE ?? "auto").toLowerCase();
  const requestedMode = requested === "live" || requested === "demo" ? requested : "auto";

  const indexerUrl = cleanUrl(env.WAZUH_INDEXER_URL);
  const indexerUser = str(env.WAZUH_INDEXER_USER);
  const indexerPassword = str(env.WAZUH_INDEXER_PASSWORD);
  const managerUrl = cleanUrl(env.WAZUH_API_URL);
  const managerUser = str(env.WAZUH_API_USER);
  const managerPassword = str(env.WAZUH_API_PASSWORD);

  const indexerConfigured = Boolean(indexerUrl && indexerUser && indexerPassword);
  const managerConfigured = Boolean(managerUrl && managerUser && managerPassword);

  const live =
    requestedMode === "live"
      ? true
      : requestedMode === "demo"
        ? false
        : indexerConfigured;

  return {
    live,
    requestedMode,
    indexer: { url: indexerUrl, user: indexerUser, password: indexerPassword, configured: indexerConfigured },
    manager: { url: managerUrl, user: managerUser, password: managerPassword, configured: managerConfigured },
    tlsRejectUnauthorized: (env.WAZUH_TLS_REJECT_UNAUTHORIZED ?? "true").toLowerCase() !== "false",
    lookbackHours: Math.max(1, Math.min(Number(env.WAZUH_SYNC_LOOKBACK_HOURS ?? 24) || 24, 168)),
    syncLimit: Math.max(1, Math.min(Number(env.WAZUH_SYNC_LIMIT ?? 25) || 25, 200)),
    syncIntervalSeconds: (() => {
      const raw = env.WAZUH_SYNC_INTERVAL_SECONDS;
      if (raw === undefined || raw.trim() === "") return 300;
      const n = Number(raw);
      if (!Number.isFinite(n)) return 300;
      if (n <= 0) return 0;
      return Math.max(30, Math.min(Math.round(n), 86_400));
    })(),
    activeResponse: {
      blockCommand: (env.WAZUH_AR_BLOCK_COMMAND ?? "firewall-drop0").trim() || null,
      windowsBlockCommand: (env.WAZUH_AR_WINDOWS_BLOCK_COMMAND ?? "netsh0").trim() || null,
      isolateCommand: str(env.WAZUH_AR_ISOLATE_COMMAND),
      timeoutSeconds: Math.max(30, Number(env.WAZUH_AR_TIMEOUT_SECONDS ?? 600) || 600),
    },
  };
}

/** Origin-only URL safe to display in the UI (never includes credentials). */
export function safeOrigin(url: string | null): string | null {
  if (!url) return null;
  try {
    return new URL(url).origin;
  } catch {
    return null;
  }
}
