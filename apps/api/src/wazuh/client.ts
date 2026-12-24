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

  async searchAlerts(since: Date, limit: number, timeoutMs = 20_000): Promise<IndexerHit[]> {
    const { url } = this.config.indexer;
    if (!url) throw new Error("WAZUH_INDEXER_URL is not set");
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await undiciFetch(
        `${url}/wazuh-alerts-*/_search?size=${limit}&sort=@timestamp:desc`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json",
            Authorization: this.authHeader(),
          },
          body: JSON.stringify({
            query: {
              bool: {
                filter: [
                  { range: { "@timestamp": { gte: since.toISOString(), lte: new Date().toISOString() } } },
                ],
              },
            },
            sort: [{ "@timestamp": "desc" }],
          }),
          dispatcher: this.dispatcher,
          signal: controller.signal,
        },
      );
      const body = await readBody(response);
      if (!response.ok) {
        throw new Error(describeHttpError(response.status, response.statusText, body));
      }
      const parsed = JSON.parse(body) as {
        hits?: { hits?: Array<{ _index?: string; _id?: string; _source?: Record<string, unknown> }> };
      };
      return (parsed.hits?.hits ?? []).map((hit) => ({
        _index: hit._index ?? "wazuh-alerts",
        _id: hit._id ?? "",
        _source: hit._source ?? {},
      }));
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

  async activeResponse(
    agentId: string,
    command: string,
    args: string[],
    timeoutMs = 10_000,
  ): Promise<{ message: string; raw: unknown }> {
    const response = await this.request<{ data?: { affected_items?: unknown[]; total_affected_items?: number }; message?: string }>(
      `/active-response?agents_list=${encodeURIComponent(agentId)}`,
      {
        method: "PUT",
        body: { command, arguments: args, custom: false },
      },
      timeoutMs,
    );
    const affected = response.data?.total_affected_items ?? response.data?.affected_items?.length ?? 0;
    return {
      message: response.message ?? `Active response '${command}' accepted for agent ${agentId} (${affected} affected)`,
      raw: response,
    };
  }
}
