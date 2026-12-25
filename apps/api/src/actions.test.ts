import http from "node:http";
import type { AddressInfo } from "node:net";
import type { AlertDetail, Recommendation } from "@sable/shared";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { decideRecommendation } from "./actions.js";
import { openDatabase, Store, type DB } from "./db.js";
import { buildProtectionConfig } from "./protection.js";
import { seedDatabase } from "./seed.js";
import { resolveWazuhConfig, type WazuhConfig } from "./wazuh/config.js";

interface CapturedRequest {
  method: string;
  url: string;
  body: Record<string, unknown>;
}

type ActiveResponseReply = { status?: number; body: unknown; delayMs?: number };

async function startFakeManager(activeResponse: (body: Record<string, unknown>) => ActiveResponseReply) {
  const requests: CapturedRequest[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
      requests.push({ method: req.method ?? "", url: req.url ?? "", body });
      res.setHeader("content-type", "application/json");
      if (req.method === "POST" && req.url === "/security/user/authenticate") {
        res.end(JSON.stringify({ data: { token: "test-jwt" } }));
        return;
      }
      if (req.method === "PUT" && (req.url ?? "").startsWith("/active-response")) {
        const reply = activeResponse(body);
        const send = () => {
          res.statusCode = reply.status ?? 200;
          res.end(JSON.stringify(reply.body));
        };
        if (reply.delayMs) setTimeout(send, reply.delayMs);
        else send();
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
    requests,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

function liveConfig(url: string, overrides: Record<string, string> = {}): WazuhConfig {
  return resolveWazuhConfig({
    WAZUH_MODE: "live",
    WAZUH_API_URL: url,
    WAZUH_API_USER: "wazuh",
    WAZUH_API_PASSWORD: "wazuh",
    ...overrides,
  });
}

describe("response actions and active response safety", () => {
  let db: DB;
  let store: Store;
  let manager: Awaited<ReturnType<typeof startFakeManager>>;

  beforeEach(() => {
    db = openDatabase(":memory:");
    seedDatabase(db);
    store = new Store(db);
  });

  afterEach(async () => {
    if (manager) await manager.close();
    db.close();
  });

  it("sends an IPv4 block target in alert.data.srcip, not arguments, for a Linux agent", async () => {
    manager = await startFakeManager(() => ({
      body: {
        data: { affected_items: ["001"], total_affected_items: 1, failed_items: [], total_failed_items: 0 },
        message: "Active response initiated",
      },
    }));
    const config = liveConfig(manager.url);
    const result = await decideRecommendation({
      store,
      config,
      alertId: "ALT-7001",
      recId: "rec-7001-1",
      decision: "approve",
      actor: "Alex Rivera",
      protection: buildProtectionConfig({}, { skipSystem: true }),
    });
    expect(result.recommendation.status).toBe("executed");
    expect(result.recommendation.decidedBy).toBe("Alex Rivera");
    expect(result.recommendation.result).toContain("Wazuh active response dispatched to jumphost-01");

    const puts = manager.requests.filter((request) => request.method === "PUT");
    expect(puts).toHaveLength(1);
    expect(puts[0].url).toBe("/active-response?agents_list=001");
    expect(puts[0].body).toEqual({
      command: "firewall-drop",
      custom: false,
      alert: { data: { srcip: "185.220.101.47" } },
    });
    expect(puts[0].body.arguments).toBeUndefined();
    expect(puts[0].body).not.toHaveProperty("arguments");
  });

  it("uses the Windows stock active-response command and still sends alert.data.srcip", async () => {
    manager = await startFakeManager(() => ({
      body: { data: { total_affected_items: 1, affected_items: ["005"], failed_items: [], total_failed_items: 0 } },
    }));
    const base = store.getAlert("ALT-7001")!;
    const alert: AlertDetail = {
      ...base,
      id: "ALT-8000",
      title: "Windows block test",
      description: "test",
      agentId: "005",
      agentName: "fin-laptop-14",
      agentIp: "10.40.12.114",
      recommendations: [
        { id: "rec-8000-1", kind: "block_ip", title: "Block 203.0.113.5", description: "test", target: "203.0.113.5", risk: "low", status: "pending" },
      ],
      reasoning: [],
      evidence: [],
      caseId: null,
      source: "wazuh",
      raw: {},
    };
    store.insertAlert(alert);

    const result = await decideRecommendation({
      store,
      config: liveConfig(manager.url),
      alertId: "ALT-8000",
      recId: "rec-8000-1",
      decision: "approve",
      actor: "Alex Rivera",
      protection: buildProtectionConfig({}, { skipSystem: true }),
    });
    expect(result.recommendation.status).toBe("executed");
    const put = manager.requests.find((request) => request.method === "PUT")!;
    expect(put.body).toEqual({
      command: "netsh",
      custom: false,
      alert: { data: { srcip: "203.0.113.5" } },
    });
  });

  it("does not dispatch to a disconnected agent and marks the recommendation failed", async () => {
    manager = await startFakeManager(() => ({
      body: { data: { total_affected_items: 1, affected_items: ["012"], failed_items: [], total_failed_items: 0 } },
    }));
    const base = store.getAlert("ALT-7001")!;
    store.insertAlert({
      ...base,
      id: "ALT-8001",
      title: "Disconnected agent test",
      description: "test",
      agentId: "012",
      agentName: "legacy-erp-01",
      agentIp: "10.20.30.8",
      recommendations: [
        { id: "rec-8001-1", kind: "block_ip", title: "Block 203.0.113.6", description: "test", target: "203.0.113.6", risk: "low", status: "pending" },
      ],
      reasoning: [],
      evidence: [],
      caseId: null,
      raw: {},
    });
    const result = await decideRecommendation({
      store,
      config: liveConfig(manager.url),
      alertId: "ALT-8001",
      recId: "rec-8001-1",
      decision: "approve",
      actor: "Alex Rivera",
      protection: buildProtectionConfig({}, { skipSystem: true }),
    });
    expect(result.recommendation.status).toBe("failed");
    expect(result.recommendation.result).toContain("legacy-erp-01");
    expect(result.recommendation.result).toMatch(/disconnected/i);
    expect(manager.requests.filter((request) => request.method === "PUT")).toHaveLength(0);
  });

  it("records failed_items returned by the Wazuh Manager API as a failed action", async () => {
    manager = await startFakeManager(() => ({
      body: {
        data: {
          affected_items: [],
          total_affected_items: 0,
          failed_items: [{ id: "001", error: { message: "Agent is not active" } }],
          total_failed_items: 1,
        },
      },
    }));
    const result = await decideRecommendation({
      store,
      config: liveConfig(manager.url),
      alertId: "ALT-7001",
      recId: "rec-7001-1",
      decision: "approve",
      actor: "Alex Rivera",
      protection: buildProtectionConfig({}, { skipSystem: true }),
    });
    expect(result.recommendation.status).toBe("failed");
    expect(result.recommendation.result).toContain("Agent is not active");
    expect(result.recommendation.result).toContain("1 failed");
    expect(store.getAlert("ALT-7001")!.pendingActions).toBe(3);
  });

  it("refuses to block an address on the never-block list and leaves the action pending", async () => {
    manager = await startFakeManager(() => ({ body: { data: { total_affected_items: 1, affected_items: ["001"] } } }));
    const env = {
      SABLE_ADMIN_IPS: "203.0.113.10",
      SABLE_NEVER_BLOCK_IPS: "198.51.100.0/24",
      SABLE_GATEWAY_IPS: "185.220.101.0/24",
    };
    await expect(
      decideRecommendation({
        store,
        config: liveConfig(manager.url, env),
        alertId: "ALT-7001",
        recId: "rec-7001-1",
        decision: "approve",
        actor: "Alex Rivera",
        protection: buildProtectionConfig(env, { skipSystem: true }),
      }),
    ).rejects.toMatchObject({ statusCode: 409 });
    const alert = store.getAlert("ALT-7001")!;
    expect(alert.recommendations.find((rec) => rec.id === "rec-7001-1")!.status).toBe("pending");
    expect(alert.recommendations.find((rec) => rec.id === "rec-7001-1")!.decidedBy).toBeUndefined();
    expect(manager.requests.filter((request) => request.method === "PUT")).toHaveLength(0);
  });

  it("runs an approved action only once when two approvals arrive at the same time", async () => {
    manager = await startFakeManager(() => ({
      delayMs: 120,
      body: { data: { affected_items: ["001"], total_affected_items: 1, failed_items: [], total_failed_items: 0 } },
    }));
    const config = liveConfig(manager.url);
    const protection = buildProtectionConfig({}, { skipSystem: true });
    const attempt = () =>
      decideRecommendation({
        store,
        config,
        alertId: "ALT-7001",
        recId: "rec-7001-1",
        decision: "approve",
        actor: "Alex Rivera",
        protection,
      });
    const results = await Promise.allSettled([attempt(), attempt()]);
    const fulfilled = results.filter((result) => result.status === "fulfilled");
    const rejected = results.filter((result) => result.status === "rejected");
    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(1);
    const reason = (rejected[0] as PromiseRejectedResult).reason as { statusCode?: number; message?: string };
    expect(reason.statusCode).toBe(409);
    expect(manager.requests.filter((request) => request.method === "PUT")).toHaveLength(1);
    expect(store.getAlert("ALT-7001")!.recommendations.find((rec) => rec.id === "rec-7001-1")!.status).toBe("executed");
  });

  it("re-triage keeps decided and pending actions and never drops a new action whose ID collides", () => {
    store.updateRecommendation("ALT-7001", "rec-7001-1", {
      status: "executed",
      result: "Simulated in demo mode",
      decidedBy: "Alex Rivera",
      decidedAt: new Date().toISOString(),
    });
    const existingBefore = store.getAlert("ALT-7001")!.recommendations;
    expect(existingBefore.map((rec) => rec.id)).toEqual(["rec-7001-1", "rec-7001-2", "rec-7001-3", "rec-7001-4"]);

    const fresh: Recommendation[] = [
      // Same semantic action as the decided block: must not be resurrected.
      { id: "rec-ALT-7001-auto-deadbeef01", kind: "block_ip", title: "Block 185.220.101.47", description: "dup", target: "185.220.101.47", risk: "low", status: "pending" },
      // Reuses the decided ID but is a brand-new action: must be kept with a unique ID.
      { id: "rec-7001-1", kind: "revoke_sessions", title: "Revoke active sessions", description: "new action", target: "svc_deploy", risk: "medium", status: "pending" },
      // Brand-new action with a fresh ID.
      { id: "rec-ALT-7001-auto-feedface02", kind: "collect_forensics", title: "Export PowerShell transcripts", description: "new action 2", target: "jumphost-01", risk: "low", status: "pending" },
    ];
    const updated = store.saveAssessment("ALT-7001", {
      verdict: "suspicious",
      confidence: 70,
      summary: "Re-triaged summary",
      reasoning: [],
      recommendations: fresh,
    })!;
    const ids = updated.recommendations.map((rec) => rec.id);
    expect(updated.recommendations).toHaveLength(6);
    expect(ids).toEqual(expect.arrayContaining(["rec-7001-1", "rec-7001-2", "rec-7001-3", "rec-7001-4", "rec-7001-1-1", "rec-ALT-7001-auto-feedface02"]));
    expect(updated.recommendations.find((rec) => rec.id === "rec-7001-1")).toMatchObject({ kind: "block_ip", status: "executed", decidedBy: "Alex Rivera" });
    expect(updated.recommendations.find((rec) => rec.id === "rec-7001-1-1")).toMatchObject({ kind: "revoke_sessions", status: "pending" });
    expect(updated.recommendations.filter((rec) => rec.kind === "block_ip")).toHaveLength(1);
    // Existing pending decisions were not dropped by the re-triage.
    expect(updated.recommendations.find((rec) => rec.id === "rec-7001-2")!.status).toBe("pending");
    expect(updated.recommendations.find((rec) => rec.id === "rec-7001-4")!.status).toBe("pending");
  });
});
