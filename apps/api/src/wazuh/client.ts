import { Agent, fetch as undiciFetch, type Dispatcher } from "undici";
import type { WazuhConfig } from "./config.js";

export interface IndexerHit {
  _index: string;
  _id: string;
  _source: Record<string, unknown>;
}

function makeDispatcher(config: WazuhConfig): Dispatcher | undefined {
  if (config.tlsRejectUnauthorized) return undefined;
  return new Agent({ connect: { rejectUnauthorized: false } });
}

async function readBody(response: { text: () => Promise<string> }): Promise<string> {
  try {
    return await response.text();
  } catch {
    return "";
  }
}

function describeHttpError(status: number, statusText: string, body: string): string {
  const trimmed = body.replace(/\s+/g, " ").trim().slice(0, 260);
  return `HTTP ${status} ${statusText}${trimmed ? ` — ${trimmed}` : ""}`;
}

/* ------------------------------------------------------------------ */
/* Indexer (OpenSearch-compatible)                                     */
/* ------------------------------------------------------------------ */

export class WazuhIndexerClient {
  private readonly dispatcher?: Dispatcher;

  constructor(private readonly config: WazuhConfig) {
    this.dispatcher = makeDispatcher(config);
  }

  private authHeader(): string {
    const { user, password } = this.config.indexer;
    return `Basic ${Buffer.from(`${user ?? ""}:${password ?? ""}`).toString("base64")}`;
  }

  /**
   * Fetch one ascending page of alerts. Callers page from=0 upward until
   * from >= total so a sync never silently drops alerts beyond the page size.
   */
  async searchAlertsPage(
    since: Date,
    until: Date,
    from: number,
    size: number,
    timeoutMs = 20_000,
  ): Promise<{ hits: IndexerHit[]; total: number }> {
    const { url } = this.config.indexer;
    if (!url) throw new Error("WAZUH_INDEXER_URL is not set");
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await undiciFetch(`${url}/wazuh-alerts-*/_search`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          Authorization: this.authHeader(),
        },
        body: JSON.stringify({
          from,
          size,
          track_total_hits: true,
          query: {
            bool: {
              filter: [
                { range: { "@timestamp": { gte: since.toISOString(), lte: until.toISOString() } } },
              ],
            },
          },
          sort: [{ "@timestamp": "asc" }],
        }),
        dispatcher: this.dispatcher,
        signal: controller.signal,
      });
      const body = await readBody(response);
      if (!response.ok) {
        throw new Error(describeHttpError(response.status, response.statusText, body));
      }
      const parsed = JSON.parse(body) as {
        hits?: {
          total?: number | { value?: number };
          hits?: Array<{ _index?: string; _id?: string; _source?: Record<string, unknown> }>;
        };
      };
      const totalRaw = parsed.hits?.total;
      const total = typeof totalRaw === "number" ? totalRaw : totalRaw?.value ?? 0;
      const hits = (parsed.hits?.hits ?? []).map((hit) => ({
        _index: hit._index ?? "wazuh-alerts",
        _id: hit._id ?? "",
        _source: hit._source ?? {},
      }));
      return { hits, total };
    } catch (error) {
      if (error instanceof Error && error.name === "AbortError") {
        throw new Error(`Indexer request timed out after ${timeoutMs} ms`);
      }
      throw error;
    } finally {
      clearTimeout(timer);
    }
  }

  async probe(timeoutMs = 3500): Promise<{ reachable: boolean; detail: string }> {
    const { url } = this.config.indexer;
    if (!url) return { reachable: false, detail: "WAZUH_INDEXER_URL is not set" };
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await undiciFetch(`${url}/`, {
        method: "GET",
        headers: { Accept: "application/json", Authorization: this.authHeader() },
        dispatcher: this.dispatcher,
        signal: controller.signal,
      });
      const body = await readBody(response);
      if (!response.ok) {
        return { reachable: false, detail: describeHttpError(response.status, response.statusText, body) };
      }
      let version = "";
      try {
        const parsed = JSON.parse(body) as { version?: { number?: string; distribution?: string } };
        version = parsed.version?.number ? `OpenSearch ${parsed.version.number}` : "";
      } catch {
        // non-JSON health responses are still reachable
      }
      return { reachable: true, detail: version || "Indexer API reachable" };
    } catch (error) {
      if (error instanceof Error && error.name === "AbortError") {
        return { reachable: false, detail: `Timed out after ${timeoutMs} ms` };
      }
      return { reachable: false, detail: error instanceof Error ? error.message : "Request failed" };
    } finally {
      clearTimeout(timer);
    }
  }
}

/* ------------------------------------------------------------------ */
/* Manager API (JWT)                                                   */
/* ------------------------------------------------------------------ */

export interface ManagerAgentRow {
  id: string | number;
  name?: string;
  ip?: string;
  os?: { name?: string; version?: string; platform?: string };
  version?: string;
  status?: string;
  group?: string[];
  lastKeepAlive?: string;
  node_name?: string;
  dateAdd?: string;
}

export class WazuhManagerClient {
  private readonly dispatcher?: Dispatcher;
  private token: string | null = null;
  private tokenAt = 0;
  private readonly tokenTtlMs = 8 * 60_000;

  constructor(private readonly config: WazuhConfig) {
    this.dispatcher = makeDispatcher(config);
  }

  private basicAuth(): string {
    const { user, password } = this.config.manager;
    return `Basic ${Buffer.from(`${user ?? ""}:${password ?? ""}`).toString("base64")}`;
  }

  async authenticate(timeoutMs = 8000): Promise<string> {
    const { url } = this.config.manager;
    if (!url) throw new Error("WAZUH_API_URL is not set");
    if (this.token && Date.now() - this.tokenAt < this.tokenTtlMs) return this.token;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await undiciFetch(`${url}/security/user/authenticate`, {
        method: "POST",
        headers: { Accept: "application/json", Authorization: this.basicAuth() },
        dispatcher: this.dispatcher,
        signal: controller.signal,
      });
      const body = await readBody(response);
      if (!response.ok) {
        throw new Error(`Authentication failed: ${describeHttpError(response.status, response.statusText, body)}`);
      }
      let token = "";
      try {
        const parsed = JSON.parse(body) as { data?: { token?: string }; token?: string };
        token = parsed.data?.token ?? parsed.token ?? "";
      } catch {
        token = body.trim();
      }
      if (!token) throw new Error("Authentication succeeded but no token was returned");
      this.token = token;
      this.tokenAt = Date.now();
      return token;
    } catch (error) {
      if (error instanceof Error && error.name === "AbortError") {
        throw new Error(`Manager authentication timed out after ${timeoutMs} ms`);
      }
      throw error;
    } finally {
      clearTimeout(timer);
    }
  }

  private async request<T>(path: string, init: { method?: string; body?: unknown } = {}, timeoutMs = 12_000, retry = true): Promise<T> {
    const { url } = this.config.manager;
    if (!url) throw new Error("WAZUH_API_URL is not set");
    const token = await this.authenticate(timeoutMs);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await undiciFetch(`${url}${path}`, {
        method: init.method ?? "GET",
        headers: {
          Accept: "application/json",
          Authorization: `Bearer ${token}`,
          ...(init.body !== undefined ? { "Content-Type": "application/json" } : {}),
        },
        ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
        dispatcher: this.dispatcher,
        signal: controller.signal,
      });
      const body = await readBody(response);
      if (response.status === 401 && retry) {
        this.token = null;
        return this.request<T>(path, init, timeoutMs, false);
      }
      if (!response.ok) {
        throw new Error(describeHttpError(response.status, response.statusText, body));
      }
      if (!body.trim()) return {} as T;
      return JSON.parse(body) as T;
    } catch (error) {
      if (error instanceof Error && error.name === "AbortError") {
        throw new Error(`Manager request timed out after ${timeoutMs} ms`);
      }
      throw error;
    } finally {
      clearTimeout(timer);
    }
  }

  async getInfo(timeoutMs = 5000): Promise<{ version: string }> {
    const response = await this.request<{ data?: { version?: string; affected_items?: Array<{ version?: string }> } }>(
      "/manager/info",
      {},
      timeoutMs,
    );
    return { version: response.data?.version ?? response.data?.affected_items?.[0]?.version ?? "unknown" };
  }

  async getAgents(timeoutMs = 12_000): Promise<ManagerAgentRow[]> {
    const select = "id,name,ip,os.name,os.version,os.platform,version,status,group,lastKeepAlive,node_name,dateAdd";
    try {
      const response = await this.request<{ data?: { affected_items?: ManagerAgentRow[] } }>(
        `/agents?limit=500&select=${encodeURIComponent(select)}`,
        {},
        timeoutMs,
      );
      return response.data?.affected_items ?? [];
    } catch {
      // Older managers can reject some select fields; fall back to the unfiltered listing.
      const response = await this.request<{ data?: { affected_items?: ManagerAgentRow[] } }>(
        "/agents?limit=500",
        {},
        timeoutMs,
      );
      return response.data?.affected_items ?? [];
    }
  }

  /**
   * Trigger a configured Wazuh active response.
   *
   * IP blocks carry the target in `alert.data.srcip` (what Wazuh's stock
   * firewall-drop and Windows netsh scripts read) instead of `arguments`.
   * Any `failed_items` returned by the Manager API is treated as a failure so
   * the recommendation is not recorded as executed.
   */
  async activeResponse(
    agentId: string,
    command: string,
    options: { srcip?: string; arguments?: string[] } = {},
    timeoutMs = 10_000,
  ): Promise<{ message: string; raw: unknown }> {
    // Wazuh 4.9.x accepts command, alert and arguments here; `custom` is
    // rejected by the Manager API as an invalid field.
    const body: Record<string, unknown> = { command };
    if (options.srcip) body.alert = { data: { srcip: options.srcip } };
    if (options.arguments?.length) body.arguments = options.arguments;

    const response = await this.request<{
      data?: {
        affected_items?: unknown[];
        total_affected_items?: number;
        failed_items?: Array<{ id?: string; error?: { message?: string } | string }>;
        total_failed_items?: number;
      };
      message?: string;
      error?: number;
    }>(`/active-response?agents_list=${encodeURIComponent(agentId)}`, { method: "PUT", body }, timeoutMs);

    const data = response.data ?? {};
    const affected = data.total_affected_items ?? data.affected_items?.length ?? 0;
    const failedItems = data.failed_items ?? [];
    const failed = data.total_failed_items ?? failedItems.length;
    if (typeof response.error === "number" && response.error !== 0) {
      throw new Error(response.message ?? `Wazuh active response error ${response.error}`);
    }
    if (failed > 0 || affected === 0) {
      const detail = failedItems
        .map((item) => {
          const message = typeof item.error === "string" ? item.error : item.error?.message;
          return [item.id, message].filter(Boolean).join(": ");
        })
        .filter(Boolean)
        .join("; ");
      throw new Error(
        `Wazuh active response did not reach agent ${agentId} (${failed} failed, ${affected} affected)${detail ? ` — ${detail}` : ""}`,
      );
    }
    return {
      message: response.message ?? `Active response '${command}' accepted for agent ${agentId} (${affected} affected)`,
      raw: response,
    };
  }
}
