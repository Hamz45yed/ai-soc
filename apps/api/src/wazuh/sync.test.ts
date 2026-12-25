import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { buildApp } from "../app.js";
import { createAiEngine } from "../ai/engine.js";
import { openDatabase } from "../db.js";

interface IndexerCall {
  from: number;
  size: number;
  sort: unknown;
  filter: unknown[];
}

async function startFakeWazuh() {
  const indexerCalls: IndexerCall[] = [];
  const baseTime = Date.parse("2026-12-24T18:00:00.000Z");
  const docs = Array.from({ length: 5 }, (_, index) => ({
    _id: `doc-${index}`,
    _source: {
      "@timestamp": new Date(baseTime + index * 60_000).toISOString(),
      rule: {
        id: index === 0 ? "100110" : "5715",
        level: index === 0 ? 12 : 6,
        description: `Synthetic sync alert ${index}`,
        groups: ["syslog", "sshd", "authentication_success"],
      },
      agent: { id: "001", name: "jumphost-01", ip: "10.20.1.5" },
      data: { srcip: `203.0.113.${10 + index}`, user: "svc_deploy", attempts: 12 },
      decoder: { name: "sshd" },
      location: "/var/log/auth.log",
      full_log: `Accepted password for svc_deploy from 203.0.113.${10 + index}`,
    },
  }));

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const url = req.url ?? "";
      res.setHeader("content-type", "application/json");
      if (req.method === "POST" && url === "/security/user/authenticate") {
        res.end(JSON.stringify({ data: { token: "test-jwt" } }));
        return;
      }
      if (req.method === "GET" && url.startsWith("/agents")) {
        res.end(
          JSON.stringify({
            data: {
              affected_items: [
                {
                  id: "001",
                  name: "jumphost-01",
                  ip: "10.20.1.5",
                  os: { name: "Ubuntu", version: "22.04", platform: "ubuntu" },
                  version: "v4.9.2",
                  status: "active",
                  group: ["default"],
                  lastKeepAlive: new Date().toISOString(),
                  node_name: "node-01",
                  dateAdd: "2026-01-01T00:00:00Z",
                },
              ],
            },
          }),
        );
        return;
      }
      if (req.method === "POST" && url === "/wazuh-alerts-*/_search") {
        const body = JSON.parse(raw || "{}") as {
          from?: number;
          size?: number;
          sort?: unknown;
          query?: { bool?: { filter?: unknown[] } };
        };
        indexerCalls.push({
          from: body.from ?? 0,
          size: body.size ?? 0,
          sort: body.sort,
          filter: body.query?.bool?.filter ?? [],
        });
        const from = body.from ?? 0;
        const size = body.size ?? 25;
        const hits = docs.slice(from, from + size);
        res.end(JSON.stringify({ hits: { total: { value: docs.length }, hits } }));
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ message: "not found" }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  return {
    url: `http://127.0.0.1:${port}`,
    indexerCalls,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

describe("Wazuh live sync", () => {
  let fake: Awaited<ReturnType<typeof startFakeWazuh>>;
  let app: Awaited<ReturnType<typeof buildApp>>;
  let db: ReturnType<typeof openDatabase>;

  afterEach(async () => {
    if (app) await app.close();
    if (db) db.close();
    if (fake) await fake.close();
  });

  it("pages through every new alert and does not ingest duplicates on the next run", async () => {
    fake = await startFakeWazuh();
    db = openDatabase(":memory:");
    const env = {
      AI_PROVIDER: "local",
      WAZUH_MODE: "live",
      WAZUH_INDEXER_URL: fake.url,
      WAZUH_INDEXER_USER: "indexer",
      WAZUH_INDEXER_PASSWORD: "secret",
      WAZUH_API_URL: fake.url,
      WAZUH_API_USER: "api",
      WAZUH_API_PASSWORD: "secret",
      WAZUH_SYNC_LIMIT: "2",
      WAZUH_SYNC_LOOKBACK_HOURS: "24",
    };
    app = await buildApp({
      db,
      env,
      ai: createAiEngine({ AI_PROVIDER: "local" }),
      seed: false,
      serveStatic: false,
    });
    await app.ready();
    const setupCode = (app as unknown as { sableSetupCode?: string | null }).sableSetupCode;
    const setup = await app.inject({
      method: "POST",
      url: "/api/auth/setup",
      payload: { name: "Maya Chen", username: "maya", password: "Sable-Test-Password-1", setupCode },
    });
    const cookie = String(setup.headers["set-cookie"]).split(";")[0];

    const first = await app.inject({
      method: "POST",
      url: "/api/integrations/wazuh/sync",
      headers: { cookie },
    });
    expect(first.statusCode).toBe(200);
    const firstBody = first.json();
    expect(firstBody).toMatchObject({ mode: "live", alertsIngested: 5, agentsSynced: 1, alertsTriaged: 5 });
    expect(fake.indexerCalls.map((call) => call.from)).toEqual([0, 2, 4]);
    expect(fake.indexerCalls.every((call) => call.size === 2)).toBe(true);
    expect(fake.indexerCalls[0].sort).toEqual([{ "@timestamp": "asc" }]);
    const range = (fake.indexerCalls[0].filter[0] as { range?: { "@timestamp"?: { gte?: string; lte?: string } } }).range?.["@timestamp"];
    expect(range?.gte).toBeTruthy();
    expect(range?.lte).toBeTruthy();

    const list = (await app.inject({ method: "GET", url: "/api/alerts?limit=50&sort=oldest", headers: { cookie } })).json();
    expect(list.total).toBe(5);
    expect(list.items.every((item: { verdict: string }) => item.verdict !== "untriaged")).toBe(true);
    expect(list.items.map((item: { id: string }) => item.id)).toHaveLength(5);
    const sortedTimes = list.items.map((item: { timestamp: string }) => Date.parse(item.timestamp));
    expect([...sortedTimes].sort((a, b) => a - b)).toEqual(sortedTimes);

    fake.indexerCalls.length = 0;
    const second = await app.inject({
      method: "POST",
      url: "/api/integrations/wazuh/sync",
      headers: { cookie },
    });
    expect(second.statusCode).toBe(200);
    expect(second.json()).toMatchObject({ alertsIngested: 0, alertsTriaged: 0 });
    expect(fake.indexerCalls.map((call) => call.from)).toEqual([0, 2, 4]);
    const after = (await app.inject({ method: "GET", url: "/api/alerts?limit=50", headers: { cookie } })).json();
    expect(after.total).toBe(5);
  });
});
