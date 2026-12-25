import cors from "@fastify/cors";
import fastifyStatic from "@fastify/static";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import type {
  AlertStatus,
  ChatResponse,
  InvestigationStatus,
  SearchResponse,
  WazuhAgent,
} from "@sable/shared";
import { decideRecommendation } from "./actions.js";
import {
  clearSessionCookie,
  createSession,
  DEFAULT_ROLE,
  generateSetupCode,
  hashPassword,
  hashSetupCode,
  parseCookies,
  resolveSessionUser,
  revokeSession,
  SESSION_COOKIE,
  sessionCookie,
  toMe,
  verifyPassword,
  verifySetupCode,
} from "./auth.js";
import { LoginThrottle, resolveLoginThrottleOptions } from "./loginThrottle.js";
import { createAiEngine, type AiEngine } from "./ai/engine.js";
import { generateCopilotReply } from "./copilot.js";
import { buildDashboard } from "./dashboard.js";
import { openDatabase, Store, type DB } from "./db.js";
import { HttpError } from "./errors.js";
import { ensureSeeded } from "./seed.js";
import { buildProtectionConfig } from "./protection.js";
import { resolveWazuhConfig, type WazuhConfig } from "./wazuh/config.js";
import { buildWazuhStatus } from "./wazuh/status.js";
import { syncWazuh } from "./wazuh/sync.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const defaultWebDist = path.resolve(here, "..", "..", "web", "dist");

export interface BuildAppOptions {
  db?: DB;
  env?: Record<string, string | undefined>;
  ai?: AiEngine;
  seed?: boolean;
  serveStatic?: boolean;
  webDist?: string;
  logger?: boolean;
}

function parseInput<T>(schema: z.ZodType<T>, input: unknown): T {
  const result = schema.safeParse(input);
  if (!result.success) {
    const detail = result.error.issues
      .map((issue) => `${issue.path.join(".") || "input"}: ${issue.message}`)
      .join("; ");
    throw new HttpError(400, detail);
  }
  return result.data;
}

const ALERT_VIEWS = ["all", "decision", "true_positive", "suspicious", "false_positive", "benign", "untriaged"];
const ALERT_SORTS = ["newest", "oldest", "severity", "confidence"];

const AlertPatchSchema = z.object({
  status: z.enum(["new", "investigating", "escalated", "resolved", "dismissed"]).optional(),
  assignee: z.string().trim().max(120).nullable().optional(),
});

const DecisionSchema = z.object({
  decision: z.enum(["approve", "reject"]),
});

const SetupSchema = z.object({
  name: z.string().trim().min(1).max(80),
  username: z
    .string()
    .trim()
    .min(3)
    .max(40)
    .regex(/^[A-Za-z0-9._-]+$/, "Username may only contain letters, numbers, dots, dashes and underscores"),
  password: z.string().min(8).max(200),
  setupCode: z.string().trim().min(1).max(64),
});

const LoginSchema = z.object({
  username: z.string().trim().min(1).max(80),
  password: z.string().min(1).max(200),
});

const NewInvestigationSchema = z.object({
  alertId: z.string().trim().min(1).max(80),
  title: z.string().trim().min(3).max(160).optional(),
  owner: z.string().trim().min(1).max(120).optional(),
});

const InvestigationPatchSchema = z.object({
  status: z.enum(["open", "monitoring", "contained", "closed"]).optional(),
  owner: z.string().trim().min(1).max(120).optional(),
});

const ChatSchema = z.object({
  message: z.string().trim().min(1).max(2000),
  conversationId: z.string().trim().max(80).optional().nullable(),
  contextAlertId: z.string().trim().max(80).optional().nullable(),
  contextInvestigationId: z.string().trim().max(80).optional().nullable(),
});

function listParam(value: unknown): string[] | undefined {
  if (typeof value !== "string" || !value.trim()) return undefined;
  return value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function wantsClosedInvestigations(filter?: string): boolean {
  if (!filter) return true;
  return filter !== "active";
}

function buildNewCaseBrief(alert: NonNullable<ReturnType<Store["getAlert"]>>): {
  nextSteps: string[];
  aiBrief: string;
  verdict: "true_positive" | "suspicious" | "false_positive" | "benign";
  confidence: number;
} {
  const pending = alert.recommendations.filter((rec) => rec.status === "pending").slice(0, 4);
  const nextSteps = pending.length
    ? pending.map((rec) => `${rec.title} (${rec.target}).`)
    : [
        "Confirm with the system owner whether the activity is expected.",
        "Preserve the evidence referenced in the assessment before it rolls out of retention.",
        "Decide whether the alert can be closed or needs further correlation.",
      ];
  const verdict = alert.verdict === "untriaged" ? "suspicious" : alert.verdict;
  const confidence = alert.confidence ?? 50;
  const reasoning = alert.reasoning.length
    ? `\n\n${alert.reasoning.map((item) => `- ${item.text}`).join("\n")}`
    : "";
  const aiBrief = `${alert.summary ?? `${alert.description}\n\nThis alert has not been triaged yet, so the case starts from the raw Wazuh evidence.`}${reasoning}`;
  return { nextSteps, aiBrief, verdict, confidence };
}

export async function buildApp(options: BuildAppOptions = {}): Promise<FastifyInstance> {
  const env = options.env ?? process.env;
  const db = options.db ?? openDatabase(env.DATABASE_PATH);
  if (options.seed !== false) ensureSeeded(db);
  const store = new Store(db);
  const ai = options.ai ?? createAiEngine(env);
  const wazuhConfig: WazuhConfig = resolveWazuhConfig(env);
  const protection = buildProtectionConfig(env);
  const mode: "demo" | "live" = wazuhConfig.live ? "live" : "demo";
  const sessionTtlHours = Math.min(Math.max(Number(env.SABLE_SESSION_TTL_HOURS ?? 168) || 168, 1), 720);
  const secureCookies = (env.SABLE_COOKIE_SECURE ?? "false").trim().toLowerCase() === "true";

  const app = Fastify({
    logger: options.logger ?? false,
    bodyLimit: 256 * 1024,
  });

  // First-run setup code: generated once while no account exists, printed only
  // to the server console, and required to create the first admin account.
  let setupCodeHash: string | null = null;
  let setupCodeConsumed = true;
  let setupCodeForConsole: string | null = null;
  if (store.countUsers() === 0) {
    setupCodeForConsole = generateSetupCode();
    setupCodeHash = hashSetupCode(setupCodeForConsole);
    setupCodeConsumed = false;
  }
  (app as unknown as { sableSetupCode?: string | null }).sableSetupCode = setupCodeForConsole;
  const loginThrottle = new LoginThrottle(resolveLoginThrottleOptions(env));

  // Everything under /api requires a signed-in user except health and the auth
  // endpoints themselves. Static files and the SPA shell stay public so the
  // login screen can load.
  const publicApi = new Set([
    "/api/health",
    "/api/auth/status",
    "/api/auth/login",
    "/api/auth/setup",
    "/api/auth/logout",
  ]);
  app.addHook("onRequest", async (request, reply) => {
    const cookies = parseCookies(request.headers.cookie);
    request.user = resolveSessionUser(store, cookies[SESSION_COOKIE]);
    const pathName = request.url.split("?")[0];
    if (pathName.startsWith("/api/") && !publicApi.has(pathName) && !request.user) {
      return reply.code(401).send({ error: "unauthorized", message: "Sign in to continue." });
    }
  });

  const corsOrigin = env.CORS_ORIGIN?.trim();
  if (corsOrigin) {
    const origins = corsOrigin.split(",").map((item) => item.trim()).filter(Boolean);
    await app.register(cors, { origin: origins.includes("*") ? true : origins });
  }

  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof HttpError) {
      return reply.code(error.statusCode).send({ error: "request_error", message: error.message });
    }
    const statusCode = typeof (error as { statusCode?: number }).statusCode === "number"
      ? (error as { statusCode: number }).statusCode
      : 500;
    if (statusCode >= 400 && statusCode < 500) {
      return reply.code(statusCode).send({ error: "bad_request", message: (error as Error).message });
    }
    app.log.error(error);
    return reply.code(500).send({ error: "internal_error", message: "Something went wrong on the server." });
  });

  /* ------------------------------- auth ------------------------------- */

  app.get("/api/auth/status", async (request) => ({
    setupRequired: store.countUsers() === 0,
    authenticated: Boolean(request.user),
    user: request.user,
  }));

  app.post("/api/auth/setup", async (request, reply) => {
    const body = parseInput(SetupSchema, request.body ?? {});
    if (store.countUsers() > 0) {
      throw new HttpError(409, "Setup has already been completed. Sign in instead.");
    }
    const throttleKey = `setup|${request.ip}`;
    const throttleState = loginThrottle.check(throttleKey);
    if (throttleState.limited) {
      reply.header("Retry-After", String(throttleState.retryAfterSeconds));
      throw new HttpError(
        429,
        `Too many failed setup attempts. Try again in ${throttleState.retryAfterSeconds} seconds.`,
      );
    }
    if (!setupCodeHash || setupCodeConsumed) {
      throw new HttpError(409, "Setup is not available. Restart Sable to generate a new setup code.");
    }
    if (!verifySetupCode(body.setupCode, setupCodeHash)) {
      const afterFailure = loginThrottle.recordFailure(throttleKey);
      if (afterFailure.limited) {
        reply.header("Retry-After", String(afterFailure.retryAfterSeconds));
        throw new HttpError(
          429,
          `Too many failed setup attempts. Try again in ${afterFailure.retryAfterSeconds} seconds.`,
        );
      }
      throw new HttpError(401, "Invalid setup code.");
    }
    const user = store.createUser({
      username: body.username,
      displayName: body.name,
      role: DEFAULT_ROLE,
      passwordHash: hashPassword(body.password),
    });
    setupCodeConsumed = true;
    setupCodeHash = null;
    loginThrottle.reset(throttleKey);
    const session = createSession(store, user.id, sessionTtlHours);
    reply.header("set-cookie", sessionCookie(session.token, session.maxAgeSeconds, secureCookies));
    return reply.code(201).send({ user: toMe(user) });
  });

  app.post("/api/auth/login", async (request, reply) => {
    const body = parseInput(LoginSchema, request.body ?? {});
    const throttleKey = `login|${request.ip}|${body.username.toLowerCase()}`;
    const throttleState = loginThrottle.check(throttleKey);
    if (throttleState.limited) {
      reply.header("Retry-After", String(throttleState.retryAfterSeconds));
      throw new HttpError(
        429,
        `Too many failed login attempts. Try again in ${throttleState.retryAfterSeconds} seconds.`,
      );
    }
    const row = store.getUserByUsername(body.username);
    if (!row || !verifyPassword(body.password, row.passwordHash)) {
      const afterFailure = loginThrottle.recordFailure(throttleKey);
      if (afterFailure.limited) {
        reply.header("Retry-After", String(afterFailure.retryAfterSeconds));
        throw new HttpError(
          429,
          `Too many failed login attempts. Try again in ${afterFailure.retryAfterSeconds} seconds.`,
        );
      }
      throw new HttpError(401, "Incorrect username or password.");
    }
    loginThrottle.reset(throttleKey);
    const session = createSession(store, row.id, sessionTtlHours);
    reply.header("set-cookie", sessionCookie(session.token, session.maxAgeSeconds, secureCookies));
    return { user: toMe(row) };
  });

  app.post("/api/auth/logout", async (request, reply) => {
    const cookies = parseCookies(request.headers.cookie);
    revokeSession(store, cookies[SESSION_COOKIE]);
    reply.header("set-cookie", clearSessionCookie(secureCookies));
    return { ok: true };
  });

  app.get("/api/me", async (request) => request.user);

  /* ------------------------------ health ------------------------------ */

  app.get("/api/health", async () => ({
    ok: true,
    mode,
    ai: ai.status,
    time: new Date().toISOString(),
  }));

  /* ----------------------------- dashboard ---------------------------- */

  app.get("/api/dashboard", async (request) => {
    const query = request.query as { range?: string };
    const range = query.range === "7d" ? "7d" : "24h";
    return buildDashboard(store, range);
  });

  /* ------------------------------- alerts ----------------------------- */

  app.get("/api/alerts", async (request) => {
    const query = request.query as Record<string, string | undefined>;
    const view = query.view && ALERT_VIEWS.includes(query.view) ? query.view : "all";
    const sort = query.sort && ALERT_SORTS.includes(query.sort) ? query.sort : "newest";
    const limit = Number.isFinite(Number(query.limit)) ? Number(query.limit) : 12;
    const offset = Number.isFinite(Number(query.offset)) ? Math.max(0, Number(query.offset)) : 0;
    return store.listAlerts({
      view,
      sort,
      limit,
      offset,
      severity: listParam(query.severity),
      status: listParam(query.status),
      verdict: listParam(query.verdict),
      q: query.q,
    });
  });

  app.get("/api/alerts/:id", async (request) => {
    const { id } = request.params as { id: string };
    const alert = store.getAlert(id);
    if (!alert) throw new HttpError(404, `Alert ${id} was not found`);
    return { alert };
  });

  app.patch("/api/alerts/:id", async (request) => {
    const { id } = request.params as { id: string };
    const body = parseInput(AlertPatchSchema, request.body ?? {});
    if (!store.getAlertRow(id)) throw new HttpError(404, `Alert ${id} was not found`);
    const alert = store.updateAlert(id, body);
    return { alert };
  });

  app.post("/api/alerts/:id/triage", async (request) => {
    const { id } = request.params as { id: string };
    const alert = store.getAlert(id);
    if (!alert) throw new HttpError(404, `Alert ${id} was not found`);
    const assessment = await ai.triage(alert);
    const updated = store.saveAssessment(id, assessment);
    return { alert: updated, engine: assessment.engine ?? ai.status.model };
  });

  app.post("/api/alerts/:id/recommendations/:recId/decision", async (request) => {
    const { id, recId } = request.params as { id: string; recId: string };
    const body = parseInput(DecisionSchema, request.body ?? {});
    return decideRecommendation({
      store,
      config: wazuhConfig,
      alertId: id,
      recId,
      decision: body.decision,
      actor: request.user!.name,
      protection,
    });
  });

  /* --------------------------- investigations ------------------------- */

  app.get("/api/investigations", async (request) => {
    const query = request.query as { filter?: string };
    const items = store.listInvestigations(wantsClosedInvestigations(query.filter));
    return { items };
  });

  app.post("/api/investigations", async (request, reply) => {
    const body = parseInput(NewInvestigationSchema, request.body ?? {});
    const alert = store.getAlert(body.alertId);
    if (!alert) throw new HttpError(404, `Alert ${body.alertId} was not found`);

    if (alert.caseId) {
      const existing = store.getInvestigation(alert.caseId);
      if (existing) return reply.code(200).send({ investigation: existing, created: false });
    }

    const brief = buildNewCaseBrief(alert);
    const now = new Date().toISOString();
    const investigation = store.transaction(() => {
      const id = store.nextInvestigationId();
      store.insertInvestigation({
        id,
        title: body.title || alert.title,
        summary: alert.summary ?? alert.description,
        status: "open",
        severity: alert.severity,
        verdict: brief.verdict,
        confidence: brief.confidence,
        owner: body.owner || request.user!.name,
        mitre: alert.mitre,
        aiBrief: brief.aiBrief,
        nextSteps: brief.nextSteps,
        createdAt: now,
        updatedAt: now,
      });
      store.attachAlertToCase(alert.id, id);
      store.refreshCaseMitre(id);
      return store.getInvestigation(id)!;
    });
    return reply.code(201).send({ investigation, created: true });
  });

  app.get("/api/investigations/:id", async (request) => {
    const { id } = request.params as { id: string };
    const investigation = store.getInvestigation(id);
    if (!investigation) throw new HttpError(404, `Investigation ${id} was not found`);
    return { investigation };
  });

  app.patch("/api/investigations/:id", async (request) => {
    const { id } = request.params as { id: string };
    const body = parseInput(InvestigationPatchSchema, request.body ?? {}) as {
      status?: InvestigationStatus;
      owner?: string;
    };
    const investigation = store.updateInvestigation(id, body);
    if (!investigation) throw new HttpError(404, `Investigation ${id} was not found`);
    return { investigation };
  });

  /* ------------------------------- copilot ---------------------------- */

  app.post("/api/copilot/chat", async (request) => {
    const body = parseInput(ChatSchema, request.body ?? {});
    let conversationId =
      body.conversationId && store.getConversationId(body.conversationId) ? body.conversationId : null;
    if (!conversationId) {
      conversationId = store.createConversation(body.message.slice(0, 80));
    }
    const history = store.listMessages(conversationId);
    store.addMessage({ conversationId, role: "user", content: body.message });

    const reply = await generateCopilotReply({
      store,
      ai,
      mode,
      message: body.message,
      history,
      focusAlertId: body.contextAlertId ?? null,
      focusInvestigationId: body.contextInvestigationId ?? null,
    });
    const assistant = store.addMessage({
      conversationId,
      role: "assistant",
      content: reply.content,
      citations: reply.citations,
      engine: reply.engine,
    });
    const response: ChatResponse = {
      conversationId,
      message: assistant,
      engine: reply.engine,
    };
    return response;
  });

  app.get("/api/copilot/conversations/:id", async (request) => {
    const { id } = request.params as { id: string };
    if (!store.getConversationId(id)) throw new HttpError(404, "Conversation was not found");
    return { conversationId: id, messages: store.listMessages(id) };
  });

  /* ------------------------------- wazuh ------------------------------ */

  app.get("/api/integrations/wazuh", async () => buildWazuhStatus(store, ai, wazuhConfig));

  app.post("/api/integrations/wazuh/sync", async () => {
    try {
      return await syncWazuh(store, ai, wazuhConfig);
    } catch (error) {
      throw new HttpError(502, error instanceof Error ? error.message : "Wazuh sync failed");
    }
  });

  app.get("/api/integrations/wazuh/agents", async (request) => {
    const query = request.query as { q?: string; status?: string };
    const statuses = listParam(query.status);
    const q = (query.q ?? "").trim().toLowerCase();
    const all = store.listAgents();
    const items: WazuhAgent[] = all.filter((agent) => {
      if (statuses && statuses.length && !statuses.includes(agent.status)) return false;
      if (!q) return true;
      return [agent.name, agent.ip, agent.id, agent.version, agent.os.name, agent.os.version, ...agent.groups]
        .join(" ")
        .toLowerCase()
        .includes(q);
    });
    return {
      items,
      counts: {
        all: all.length,
        connected: all.filter((agent) => agent.status === "connected").length,
        disconnected: all.filter((agent) => agent.status === "disconnected").length,
        pending: all.filter((agent) => agent.status === "pending").length,
      },
    };
  });

  /* ------------------------------- search ----------------------------- */

  app.get("/api/search", async (request) => {
    const query = request.query as { q?: string };
    const q = (query.q ?? "").trim();
    const response: SearchResponse = { query: q, alerts: [], investigations: [] };
    if (!q) return response;
    response.alerts = store.listAlerts({ q, limit: 5, sort: "newest" }).items;
    const lower = q.toLowerCase();
    response.investigations = store
      .listInvestigations(true)
      .filter((item) =>
        `${item.id} ${item.title} ${item.summary} ${item.owner}`.toLowerCase().includes(lower),
      )
      .slice(0, 4);
    return response;
  });

  /* --------------------------- static frontend ------------------------ */

  if (options.serveStatic !== false) {
    const webDist = options.webDist ?? defaultWebDist;
    const indexFile = path.join(webDist, "index.html");
    if (fs.existsSync(indexFile)) {
      await app.register(fastifyStatic, { root: webDist, prefix: "/" });
      app.setNotFoundHandler((request: FastifyRequest, reply: FastifyReply) => {
        if (request.url.startsWith("/api/")) {
          return reply.code(404).send({ error: "not_found", message: "API route not found" });
        }
        return reply.type("text/html").send(fs.readFileSync(indexFile, "utf8"));
      });
    } else {
      app.setNotFoundHandler((_request, reply) =>
        reply.code(404).send({ error: "not_found", message: "Route not found" }),
      );
    }
  } else {
    app.setNotFoundHandler((_request, reply) =>
      reply.code(404).send({ error: "not_found", message: "Route not found" }),
    );
  }

  return app;
}

export type { AlertStatus };
