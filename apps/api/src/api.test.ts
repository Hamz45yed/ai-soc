import type { FastifyInstance } from "fastify";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { buildApp } from "./app.js";
import { createAiEngine } from "./ai/engine.js";
import { openDatabase, Store, type DB } from "./db.js";
import { seedDatabase } from "./seed.js";

describe("Sable API", () => {
  let app: FastifyInstance;
  let db: DB;
  let store: Store;
  let cookie: string;
  type InjectOptions = Parameters<FastifyInstance["inject"]>[0];
  const as = (opts: InjectOptions) =>
    app.inject({ ...opts, headers: { ...(opts.headers ?? {}), cookie } });

  beforeEach(async () => {
    db = openDatabase(":memory:");
    seedDatabase(db);
    store = new Store(db);
    app = await buildApp({
      db,
      env: { AI_PROVIDER: "local", WAZUH_MODE: "demo" },
      ai: createAiEngine({ AI_PROVIDER: "local" }),
      seed: false,
      serveStatic: false,
    });
    await app.ready();
    const setupCode = (app as unknown as { sableSetupCode?: string | null }).sableSetupCode;
    expect(setupCode).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{2}$/);
    const setup = await app.inject({
      method: "POST",
      url: "/api/auth/setup",
      payload: { name: "Maya Chen", username: "maya", password: "Sable-Test-Password-1", setupCode },
    });
    expect(setup.statusCode).toBe(201);
    cookie = String(setup.headers["set-cookie"]).split(";")[0];
  });

  afterEach(async () => {
    await app.close();
    db.close();
  });

  it("reports health in demo mode with the local engine", async () => {
    const response = await as({ method: "GET", url: "/api/health" });
    expect(response.statusCode).toBe(200);
    const body = response.json();
    expect(body.ok).toBe(true);
    expect(body.mode).toBe("demo");
    expect(body.ai.engine).toBe("local");
    expect(body.ai.live).toBe(false);
  });

  it("builds dashboard ranges from the seeded alerts and cases", async () => {
    const response = await as({ method: "GET", url: "/api/dashboard?range=24h" });
    expect(response.statusCode).toBe(200);
    const body = response.json();
    expect(body.range).toBe("24h");
    expect(body.tape).toHaveLength(24);
    expect(body.kpis.totalAlerts).toBe(36);
    expect(body.kpis.needsDecision).toBe(18);
    expect(body.kpis.activeInvestigations).toBe(4);
    expect(body.kpis.fleetConnected).toBe(12);
    expect(body.kpis.fleetTotal).toBe(14);
    expect(body.verdicts).toMatchObject({
      true_positive: 12,
      suspicious: 14,
      false_positive: 4,
      benign: 5,
      untriaged: 1,
    });
    expect(body.attention).toHaveLength(5);
    expect(body.attention[0].id).toBe("ALT-7001");
    expect(body.shiftBrief.caseId).toBe("INV-2041");
    expect(body.tape.reduce((sum: number, bucket: { total: number }) => sum + bucket.total, 0)).toBe(17);

    const week = (await as({ method: "GET", url: "/api/dashboard?range=7d" })).json();
    expect(week.range).toBe("7d");
    expect(week.tape).toHaveLength(7);
    // The 7-day tape starts at local midnight six days ago, so the expected
    // count depends on the time of day the test runs.
    const weekStart = Date.parse(week.tape[0].start);
    const weekEnd = Date.parse(week.tape[6].end);
    const seededInWeek = store
      .listAlerts({ limit: 200, sort: "newest" })
      .items.filter((item) => {
        const t = Date.parse(item.timestamp);
        return t >= weekStart && t < weekEnd;
      }).length;
    expect(week.tape.reduce((sum: number, bucket: { total: number }) => sum + bucket.total, 0)).toBe(seededInWeek);
  });

  it("filters and searches alerts, and returns full detail", async () => {
    const decision = (await as({ method: "GET", url: "/api/alerts?view=decision&limit=50" })).json();
    expect(decision.total).toBe(18);
    expect(decision.items.every((item: { status: string }) => ["new", "escalated"].includes(item.status))).toBe(true);
    expect(decision.facets).toMatchObject({ all: 36, decision: 18, untriaged: 1 });

    const critical = (await as({ method: "GET", url: "/api/alerts?severity=critical" })).json();
    expect(critical.total).toBe(2);
    expect(critical.items.map((item: { id: string }) => item.id).sort()).toEqual(["ALT-7001", "ALT-7020"]);

    const search = (await as({ method: "GET", url: "/api/alerts?q=jumphost&limit=50" })).json();
    expect(search.items.map((item: { id: string }) => item.id)).toEqual(
      expect.arrayContaining(["ALT-7001", "ALT-7003", "ALT-7004", "ALT-7036"]),
    );

    const detail = (await as({ method: "GET", url: "/api/alerts/ALT-7001" })).json().alert;
    expect(detail.verdict).toBe("true_positive");
    expect(detail.evidence).toHaveLength(5);
    expect(detail.recommendations).toHaveLength(4);
    expect(detail.reasoning[0].evidenceIds.length).toBeGreaterThan(0);

    const missing = await as({ method: "GET", url: "/api/alerts/ALT-0000" });
    expect(missing.statusCode).toBe(404);
  });

  it("updates alert status and keeps facets in sync", async () => {
    const response = await as({
      method: "PATCH",
      url: "/api/alerts/ALT-7005",
      payload: { status: "investigating" },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json().alert.status).toBe("investigating");

    const after = (await as({ method: "GET", url: "/api/alerts?limit=1" })).json();
    expect(after.facets.decision).toBe(17);

    const invalid = await as({
      method: "PATCH",
      url: "/api/alerts/ALT-7005",
      payload: { status: "made_up" },
    });
    expect(invalid.statusCode).toBe(400);
  });

  it("triages an untriaged alert with the local engine", async () => {
    const before = (await as({ method: "GET", url: "/api/alerts/ALT-7015" })).json().alert;
    expect(before.verdict).toBe("untriaged");
    expect(before.recommendations).toHaveLength(0);

    const response = await as({ method: "POST", url: "/api/alerts/ALT-7015/triage" });
    expect(response.statusCode).toBe(200);
    const body = response.json();
    expect(body.engine).toBe("sable-local-rules-v2");
    expect(body.alert.verdict).toBe("true_positive");
    expect(body.alert.confidence).toBeGreaterThanOrEqual(80);
    expect(body.alert.recommendations.length).toBeGreaterThan(0);
    expect(body.alert.summary).toContain("shell");

    const facets = (await as({ method: "GET", url: "/api/alerts?limit=1" })).json().facets;
    expect(facets.untriaged).toBe(0);
  });

  it("approves and rejects recommendations with human-in-the-loop logging in demo mode", async () => {
    const approve = await as({
      method: "POST",
      url: "/api/alerts/ALT-7001/recommendations/rec-7001-1/decision",
      payload: { decision: "approve" },
    });
    expect(approve.statusCode).toBe(200);
    const body = approve.json();
    expect(body.recommendation.status).toBe("executed");
    expect(body.recommendation.result).toContain("Simulated in demo mode");
    expect(body.recommendation.decidedBy).toBe("Maya Chen");
    expect(body.alert.pendingActions).toBe(3);

    const reject = await as({
      method: "POST",
      url: "/api/alerts/ALT-7001/recommendations/rec-7001-3/decision",
      payload: { decision: "reject" },
    });
    expect(reject.statusCode).toBe(200);
    expect(reject.json().recommendation.status).toBe("rejected");

    const duplicate = await as({
      method: "POST",
      url: "/api/alerts/ALT-7001/recommendations/rec-7001-1/decision",
      payload: { decision: "approve" },
    });
    expect(duplicate.statusCode).toBe(409);

    const manual = await as({
      method: "POST",
      url: "/api/alerts/ALT-7001/recommendations/rec-7001-4/decision",
      payload: { decision: "approve" },
    });
    expect(manual.json().recommendation.status).toBe("approved");
  });

  it("opens an investigation from an alert and attaches it", async () => {
    const created = await as({
      method: "POST",
      url: "/api/investigations",
      payload: { alertId: "ALT-7005" },
    });
    expect(created.statusCode).toBe(201);
    const body = created.json();
    expect(body.created).toBe(true);
    expect(body.investigation.id).toBe("INV-2045");
    expect(body.investigation.status).toBe("open");
    expect(body.investigation.alerts.map((alert: { id: string }) => alert.id)).toContain("ALT-7005");
    expect(body.investigation.nextSteps.length).toBeGreaterThan(0);

    const alert = (await as({ method: "GET", url: "/api/alerts/ALT-7005" })).json().alert;
    expect(alert.caseId).toBe("INV-2045");
    expect(alert.status).toBe("investigating");

    const again = await as({ method: "POST", url: "/api/investigations", payload: { alertId: "ALT-7005" } });
    expect(again.statusCode).toBe(200);
    expect(again.json().created).toBe(false);

    const patch = await as({
      method: "PATCH",
      url: "/api/investigations/INV-2045",
      payload: { status: "monitoring" },
    });
    expect(patch.statusCode).toBe(200);
    expect(patch.json().investigation.status).toBe("monitoring");

    const missing = await as({ method: "POST", url: "/api/investigations", payload: { alertId: "ALT-0000" } });
    expect(missing.statusCode).toBe(404);
  });

  it("returns a seeded investigation with alerts and a chronological timeline", async () => {
    const response = await as({ method: "GET", url: "/api/investigations/INV-2041" });
    expect(response.statusCode).toBe(200);
    const investigation = response.json().investigation;
    expect(investigation.alertCount).toBe(4);
    expect(investigation.aiBrief).toContain("jumphost-01");
    expect(investigation.nextSteps.length).toBeGreaterThan(2);
    const times = investigation.timeline.map((event: { timestamp: string }) => Date.parse(event.timestamp));
    expect([...times].sort((a, b) => a - b)).toEqual(times);

    const closed = (await as({ method: "GET", url: "/api/investigations?filter=active" })).json();
    expect(closed.items).toHaveLength(4);
    expect(closed.items.every((item: { status: string }) => item.status !== "closed")).toBe(true);
  });

  it("answers copilot questions from live workspace data with citations and persistence", async () => {
    const attention = await as({
      method: "POST",
      url: "/api/copilot/chat",
      payload: { message: "What needs my attention right now?" },
    });
    expect(attention.statusCode).toBe(200);
    const first = attention.json();
    expect(first.conversationId).toMatch(/^cnv_/);
    expect(first.message.content).toContain("18 alerts are waiting on a decision");
    expect(first.message.content).toContain("ALT-7001");
    expect(first.message.citations.map((c: { id: string }) => c.id)).toContain("ALT-7001");
    expect(first.engine).toBe("sable-local-copilot");

    const followUp = await as({
      method: "POST",
      url: "/api/copilot/chat",
      payload: { message: "Tell me more about that alert", conversationId: first.conversationId, contextAlertId: "ALT-7001" },
    });
    expect(followUp.statusCode).toBe(200);
    expect(followUp.json().conversationId).toBe(first.conversationId);
    expect(followUp.json().message.content).toContain("compromised");
    expect(followUp.json().message.content).toContain("Block 185.220.101.47");

    const stored = (await as({ method: "GET", url: `/api/copilot/conversations/${first.conversationId}` })).json();
    expect(stored.messages).toHaveLength(4);
    expect(stored.messages.map((m: { role: string }) => m.role)).toEqual(["user", "assistant", "user", "assistant"]);
  });

  it("answers fleet, case and specific alert questions in the local copilot", async () => {
    const fleet = (
      await as({ method: "POST", url: "/api/copilot/chat", payload: { message: "How healthy is my Wazuh fleet?" } })
    ).json();
    expect(fleet.message.content).toContain("12 of 14");
    expect(fleet.message.content).toContain("legacy-erp-01");
    expect(fleet.message.content).toContain("backup-nas-01");

    const finance = (
      await as({ method: "POST", url: "/api/copilot/chat", payload: { message: "Summarize the finance workstation case" } })
    ).json();
    expect(finance.message.content).toContain("INV-2042");
    expect(finance.message.citations.some((c: { id: string }) => c.id === "INV-2042")).toBe(true);

    const alert = (
      await as({ method: "POST", url: "/api/copilot/chat", payload: { message: "Walk me through ALT-7002" } })
    ).json();
    expect(alert.message.content).toContain("Encoded PowerShell");
    expect(alert.message.content).toContain("cdn-telemetry.xyz");

    const empty = await as({ method: "POST", url: "/api/copilot/chat", payload: { message: "   " } });
    expect(empty.statusCode).toBe(400);
  });

  it("syncs the demo feed, triages pending alerts and reports Wazuh status", async () => {
    const status = (await as({ method: "GET", url: "/api/integrations/wazuh" })).json();
    expect(status.mode).toBe("demo");
    expect(status.manager.state).toBe("demo");
    expect(status.counts).toMatchObject({
      alerts: 36,
      agentsConnected: 12,
      agentsDisconnected: 2,
      untriaged: 1,
    });
    expect(status.ai.live).toBe(false);

    const first = await as({ method: "POST", url: "/api/integrations/wazuh/sync" });
    expect(first.statusCode).toBe(200);
    expect(first.json()).toMatchObject({ mode: "demo", alertsIngested: 0, alertsTriaged: 1 });

    const second = (await as({ method: "POST", url: "/api/integrations/wazuh/sync" })).json();
    expect(second.alertsTriaged).toBe(0);
    expect(second.message).toContain("up to date");

    const after = (await as({ method: "GET", url: "/api/integrations/wazuh" })).json();
    expect(after.counts.untriaged).toBe(0);
    expect(after.syncRuns.length).toBeGreaterThanOrEqual(3);
    expect(after.lastSync.status).toBe("success");

    const offline = (await as({ method: "GET", url: "/api/integrations/wazuh/agents?status=disconnected" })).json();
    expect(offline.items.map((agent: { name: string }) => agent.name).sort()).toEqual(["backup-nas-01", "legacy-erp-01"]);

    const searched = (await as({ method: "GET", url: "/api/integrations/wazuh/agents?q=k8s" })).json();
    expect(searched.items.length).toBe(2);
  });

  it("supports global search across alerts and investigations", async () => {
    const response = (await as({ method: "GET", url: "/api/search?q=kerberoast" })).json();
    expect(response.alerts.length).toBeGreaterThan(0);
    expect(response.investigations.length).toBeGreaterThan(0);
    const blank = (await as({ method: "GET", url: "/api/search?q=" })).json();
    expect(blank.alerts).toHaveLength(0);
    expect(blank.investigations).toHaveLength(0);
  });

  it("returns a structured 404 for unknown API routes", async () => {
    const response = await as({ method: "GET", url: "/api/nope" });
    expect(response.statusCode).toBe(404);
    expect(response.json().error).toBe("not_found");
  });

  it("limits repeated failed logins after the configured attempts and unlocks after the lockout", async () => {
    const db2 = openDatabase(":memory:");
    seedDatabase(db2);
    const app2 = await buildApp({
      db: db2,
      env: {
        AI_PROVIDER: "local",
        WAZUH_MODE: "demo",
        SABLE_LOGIN_MAX_ATTEMPTS: "3",
        SABLE_LOGIN_LOCKOUT_SECONDS: "1",
      },
      ai: createAiEngine({ AI_PROVIDER: "local" }),
      seed: false,
      serveStatic: false,
    });
    await app2.ready();
    try {
      const setupCode = (app2 as unknown as { sableSetupCode?: string | null }).sableSetupCode;
      const setup = await app2.inject({
        method: "POST",
        url: "/api/auth/setup",
        payload: { name: "Alex Rivera", username: "alex", password: "Strong-Password-1", setupCode },
      });
      expect(setup.statusCode).toBe(201);

      const wrong = () =>
        app2.inject({
          method: "POST",
          url: "/api/auth/login",
          payload: { username: "alex", password: "wrong-password" },
        });
      expect((await wrong()).statusCode).toBe(401);
      expect((await wrong()).statusCode).toBe(401);
      const locked = await wrong();
      expect(locked.statusCode).toBe(429);
      expect(locked.headers["retry-after"]).toBeDefined();
      expect(locked.json().message).toContain("Too many failed login attempts");

      const duringLockout = await app2.inject({
        method: "POST",
        url: "/api/auth/login",
        payload: { username: "alex", password: "Strong-Password-1" },
      });
      expect(duringLockout.statusCode).toBe(429);

      await new Promise((resolve) => setTimeout(resolve, 1100));
      const unlocked = await app2.inject({
        method: "POST",
        url: "/api/auth/login",
        payload: { username: "ALEX", password: "Strong-Password-1" },
      });
      expect(unlocked.statusCode).toBe(200);
    } finally {
      await app2.close();
      db2.close();
    }
  });

  it("requires login after setup and takes the approver from the signed-in user", async () => {
    const db2 = openDatabase(":memory:");
    seedDatabase(db2);
    const app2 = await buildApp({
      db: db2,
      env: { AI_PROVIDER: "local", WAZUH_MODE: "demo" },
      ai: createAiEngine({ AI_PROVIDER: "local" }),
      seed: false,
      serveStatic: false,
    });
    await app2.ready();
    try {
      // Unauthenticated API calls are rejected, but health and auth status stay open.
      expect((await app2.inject({ method: "GET", url: "/api/alerts" })).statusCode).toBe(401);
      expect((await app2.inject({ method: "GET", url: "/api/health" })).statusCode).toBe(200);
      const initial = (await app2.inject({ method: "GET", url: "/api/auth/status" })).json();
      expect(initial).toEqual({ setupRequired: true, authenticated: false, user: null });
      const setupCode = (app2 as unknown as { sableSetupCode?: string | null }).sableSetupCode;
      expect(setupCode).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{2}$/);

      const weak = await app2.inject({
        method: "POST",
        url: "/api/auth/setup",
        payload: { name: "Alex Rivera", username: "alex", password: "short", setupCode },
      });
      expect(weak.statusCode).toBe(400);

      const noCode = await app2.inject({
        method: "POST",
        url: "/api/auth/setup",
        payload: { name: "Alex Rivera", username: "alex", password: "Strong-Password-1" },
      });
      expect(noCode.statusCode).toBe(400);
      const badCode = await app2.inject({
        method: "POST",
        url: "/api/auth/setup",
        payload: { name: "Alex Rivera", username: "alex", password: "Strong-Password-1", setupCode: "AAAA-BBBB-CC" },
      });
      expect(badCode.statusCode).toBe(401);
      expect(badCode.json().message).toBe("Invalid setup code.");

      const setup = await app2.inject({
        method: "POST",
        url: "/api/auth/setup",
        payload: { name: "Alex Rivera", username: "alex", password: "Strong-Password-1", setupCode },
      });
      expect(setup.statusCode).toBe(201);
      expect(setup.json().user).toMatchObject({ username: "alex", name: "Alex Rivera", initials: "AR" });
      const setCookie = String(setup.headers["set-cookie"]);
      expect(setCookie).toContain("sable_session=");
      expect(setCookie).toContain("HttpOnly");
      expect(setCookie).toContain("SameSite=Lax");
      const sessionCookie = setCookie.split(";")[0];

      const second = await app2.inject({
        method: "POST",
        url: "/api/auth/setup",
        payload: { name: "Someone Else", username: "other", password: "Another-Password-1", setupCode },
      });
      expect(second.statusCode).toBe(409);

      const me = await app2.inject({ method: "GET", url: "/api/me", headers: { cookie: sessionCookie } });
      expect(me.statusCode).toBe(200);
      expect(me.json()).toMatchObject({ username: "alex", name: "Alex Rivera", role: "Tier 2 SOC Analyst" });

      // The request body cannot spoof the approver; the session user is recorded.
      const decision = await app2.inject({
        method: "POST",
        url: "/api/alerts/ALT-7001/recommendations/rec-7001-1/decision",
        headers: { cookie: sessionCookie },
        payload: { decision: "approve", actor: "Spoofed Admin" },
      });
      expect(decision.statusCode).toBe(200);
      expect(decision.json().recommendation.decidedBy).toBe("Alex Rivera");

      const logout = await app2.inject({ method: "POST", url: "/api/auth/logout", headers: { cookie: sessionCookie } });
      expect(logout.statusCode).toBe(200);
      expect(String(logout.headers["set-cookie"])).toContain("Max-Age=0");
      expect((await app2.inject({ method: "GET", url: "/api/alerts", headers: { cookie: sessionCookie } })).statusCode).toBe(401);

      const badLogin = await app2.inject({
        method: "POST",
        url: "/api/auth/login",
        payload: { username: "alex", password: "wrong-password" },
      });
      expect(badLogin.statusCode).toBe(401);
      expect(badLogin.json().error).toBe("request_error");

      const login = await app2.inject({
        method: "POST",
        url: "/api/auth/login",
        payload: { username: "ALEX", password: "Strong-Password-1" },
      });
      expect(login.statusCode).toBe(200);
      const loginCookie = String(login.headers["set-cookie"]).split(";")[0];
      expect((await app2.inject({ method: "GET", url: "/api/alerts", headers: { cookie: loginCookie } })).statusCode).toBe(200);
    } finally {
      await app2.close();
      db2.close();
    }
  });
});
