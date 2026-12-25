import Database from "better-sqlite3";
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type {
  AgentStatus,
  AiAssessment,
  AiReasoning,
  AiVerdict,
  AlertDetail,
  AlertFacets,
  AlertListResponse,
  AlertStatus,
  AlertSummary,
  ChatMessage,
  CopilotCitation,
  EvidenceItem,
  InvestigationDetail,
  InvestigationStatus,
  InvestigationSummary,
  MitreTag,
  Recommendation,
  Severity,
  SyncRun,
  WazuhAgent,
} from "@sable/shared";

export type DB = Database.Database;

export interface UserRecord {
  id: string;
  username: string;
  displayName: string;
  role: string;
  passwordHash: string;
  createdAt: string;
}

const here = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_DB_PATH = path.resolve(here, "..", "data", "sable.db");

const SCHEMA = `
CREATE TABLE IF NOT EXISTS alerts (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  severity TEXT NOT NULL,
  verdict TEXT NOT NULL DEFAULT 'untriaged',
  confidence INTEGER,
  summary TEXT,
  reasoning TEXT NOT NULL DEFAULT '[]',
  recommendations TEXT NOT NULL DEFAULT '[]',
  evidence TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'new',
  agent_id TEXT NOT NULL,
  agent_name TEXT NOT NULL,
  agent_ip TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  rule_level INTEGER NOT NULL,
  rule_groups TEXT NOT NULL DEFAULT '[]',
  mitre TEXT NOT NULL DEFAULT '[]',
  timestamp TEXT NOT NULL,
  assignee TEXT,
  case_id TEXT,
  source TEXT NOT NULL DEFAULT 'demo',
  raw TEXT NOT NULL DEFAULT '{}',
  wazuh_doc_id TEXT UNIQUE,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_verdict ON alerts(verdict);
CREATE INDEX IF NOT EXISTS idx_alerts_case ON alerts(case_id);

CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  ip TEXT NOT NULL,
  os TEXT NOT NULL DEFAULT '{}',
  version TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'disconnected',
  groups TEXT NOT NULL DEFAULT '[]',
  last_seen TEXT,
  node_name TEXT NOT NULL DEFAULT 'node-01',
  registered_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS investigations (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  severity TEXT NOT NULL,
  verdict TEXT NOT NULL,
  confidence INTEGER NOT NULL DEFAULT 0,
  owner TEXT NOT NULL,
  mitre TEXT NOT NULL DEFAULT '[]',
  ai_brief TEXT NOT NULL DEFAULT '',
  next_steps TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  mode TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'running',
  alerts_ingested INTEGER NOT NULL DEFAULT 0,
  agents_synced INTEGER NOT NULL DEFAULT 0,
  alerts_triaged INTEGER NOT NULL DEFAULT 0,
  duration_ms INTEGER,
  message TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS conversations (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL DEFAULT 'New conversation',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY,
  conversation_id TEXT NOT NULL,
  role TEXT NOT NULL,
  content TEXT NOT NULL,
  citations TEXT NOT NULL DEFAULT '[]',
  engine TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_messages_conversation ON messages(conversation_id, created_at);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  display_name TEXT NOT NULL,
  role TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
`;

export function openDatabase(dbPath: string = process.env.DATABASE_PATH || DEFAULT_DB_PATH): DB {
  if (dbPath !== ":memory:") {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }
  const db = new Database(dbPath);
  if (dbPath !== ":memory:") {
    db.pragma("journal_mode = WAL");
  }
  db.pragma("foreign_keys = ON");
  db.exec(SCHEMA);
  return db;
}

/* ------------------------------------------------------------------ */
/* Row mapping                                                         */
/* ------------------------------------------------------------------ */

function parseJson<T>(value: unknown, fallback: T): T {
  if (typeof value !== "string" || value.length === 0) return fallback;
  try {
    return JSON.parse(value) as T;
  } catch {
    return fallback;
  }
}

function rowToSummary(row: any): AlertSummary {
  const recommendations = parseJson<Recommendation[]>(row.recommendations, []);
  const evidence = parseJson<EvidenceItem[]>(row.evidence, []);
  return {
    id: row.id,
    title: row.title,
    description: row.description,
    severity: row.severity as Severity,
    verdict: row.verdict as AiVerdict,
    confidence: row.confidence ?? null,
    status: row.status as AlertStatus,
    agentId: row.agent_id,
    agentName: row.agent_name,
    agentIp: row.agent_ip,
    ruleId: row.rule_id,
    ruleLevel: row.rule_level,
    ruleGroups: parseJson<string[]>(row.rule_groups, []),
    mitre: parseJson<MitreTag[]>(row.mitre, []),
    timestamp: row.timestamp,
    assignee: row.assignee ?? null,
    caseId: row.case_id ?? null,
    source: row.source === "wazuh" ? "wazuh" : "demo",
    pendingActions: recommendations.filter((r) => r.status === "pending").length,
    evidenceCount: evidence.length,
  };
}

function rowToDetail(row: any): AlertDetail {
  return {
    ...rowToSummary(row),
    summary: row.summary ?? null,
    reasoning: parseJson<AiReasoning[]>(row.reasoning, []),
    evidence: parseJson<EvidenceItem[]>(row.evidence, []),
    recommendations: parseJson<Recommendation[]>(row.recommendations, []),
    raw: parseJson<Record<string, unknown>>(row.raw, {}),
    updatedAt: row.updated_at,
  };
}

function rowToAgent(row: any): WazuhAgent {
  return {
    id: row.id,
    name: row.name,
    ip: row.ip,
    os: parseJson(row.os, { name: "Unknown", version: "", platform: "unknown" }),
    version: row.version,
    status: row.status as AgentStatus,
    groups: parseJson<string[]>(row.groups, []),
    lastSeen: row.last_seen ?? null,
    nodeName: row.node_name,
    registeredAt: row.registered_at,
  };
}

function rowToInvestigationSummary(row: any, alertCount: number): InvestigationSummary {
  return {
    id: row.id,
    title: row.title,
    summary: row.summary,
    status: row.status as InvestigationStatus,
    severity: row.severity as Severity,
    verdict: row.verdict as Exclude<AiVerdict, "untriaged">,
    confidence: row.confidence,
    owner: row.owner,
    alertCount,
    mitre: parseJson<MitreTag[]>(row.mitre, []),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function rowToChatMessage(row: any): ChatMessage {
  return {
    id: row.id,
    role: row.role,
    content: row.content,
    citations: parseJson<CopilotCitation[]>(row.citations, []),
    engine: row.engine ?? undefined,
    createdAt: row.created_at,
  };
}

/* ------------------------------------------------------------------ */
/* Store                                                               */
/* ------------------------------------------------------------------ */

export interface AlertFilter {
  view?: string;
  severity?: string[];
  status?: string[];
  verdict?: string[];
  q?: string;
  sort?: string;
  limit?: number;
  offset?: number;
}

const SORT_SQL: Record<string, string> = {
  newest: "timestamp DESC",
  oldest: "timestamp ASC",
  severity:
    "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END ASC, timestamp DESC",
  confidence: "confidence IS NULL, confidence DESC, timestamp DESC",
};

export class Store {
  constructor(public readonly db: DB) {}

  transaction<T>(fn: () => T): T {
    return this.db.transaction(fn)();
  }

  /* ---------------------------- alerts ---------------------------- */

  insertAlert(alert: AlertDetail, wazuhDocId: string | null = null): void {
    this.db
      .prepare(
        `INSERT INTO alerts (
          id, title, description, severity, verdict, confidence, summary, reasoning,
          recommendations, evidence, status, agent_id, agent_name, agent_ip, rule_id,
          rule_level, rule_groups, mitre, timestamp, assignee, case_id, source, raw,
          wazuh_doc_id, created_at, updated_at
        ) VALUES (
          @id, @title, @description, @severity, @verdict, @confidence, @summary, @reasoning,
          @recommendations, @evidence, @status, @agent_id, @agent_name, @agent_ip, @rule_id,
          @rule_level, @rule_groups, @mitre, @timestamp, @assignee, @case_id, @source, @raw,
          @wazuh_doc_id, @created_at, @updated_at
        )`,
      )
      .run({
        id: alert.id,
        title: alert.title,
        description: alert.description,
        severity: alert.severity,
        verdict: alert.verdict,
        confidence: alert.confidence,
        summary: alert.summary,
        reasoning: JSON.stringify(alert.reasoning),
        recommendations: JSON.stringify(alert.recommendations),
        evidence: JSON.stringify(alert.evidence),
        status: alert.status,
        agent_id: alert.agentId,
        agent_name: alert.agentName,
        agent_ip: alert.agentIp,
        rule_id: alert.ruleId,
        rule_level: alert.ruleLevel,
        rule_groups: JSON.stringify(alert.ruleGroups),
        mitre: JSON.stringify(alert.mitre),
        timestamp: alert.timestamp,
        assignee: alert.assignee,
        case_id: alert.caseId,
        source: alert.source,
        raw: JSON.stringify(alert.raw),
        wazuh_doc_id: wazuhDocId,
        created_at: alert.timestamp,
        updated_at: alert.updatedAt,
      });
  }

  alertExistsByDocId(docId: string): boolean {
    const row = this.db.prepare("SELECT 1 AS found FROM alerts WHERE wazuh_doc_id = ?").get(docId);
    return Boolean(row);
  }

  getAlertRow(id: string): any | undefined {
    return this.db.prepare("SELECT * FROM alerts WHERE id = ?").get(id);
  }

  getAlert(id: string): AlertDetail | null {
    const row = this.getAlertRow(id);
    return row ? rowToDetail(row) : null;
  }

  getFacets(): AlertFacets {
    const row = this.db
      .prepare(
        `SELECT
          COUNT(*) AS all_count,
          SUM(CASE WHEN status IN ('new','escalated') THEN 1 ELSE 0 END) AS decision,
          SUM(CASE WHEN verdict = 'true_positive' THEN 1 ELSE 0 END) AS true_positive,
          SUM(CASE WHEN verdict = 'suspicious' THEN 1 ELSE 0 END) AS suspicious,
          SUM(CASE WHEN verdict = 'false_positive' THEN 1 ELSE 0 END) AS false_positive,
          SUM(CASE WHEN verdict = 'benign' THEN 1 ELSE 0 END) AS benign,
          SUM(CASE WHEN verdict = 'untriaged' THEN 1 ELSE 0 END) AS untriaged
        FROM alerts`,
      )
      .get() as any;
    return {
      all: row.all_count ?? 0,
      decision: row.decision ?? 0,
      true_positive: row.true_positive ?? 0,
      suspicious: row.suspicious ?? 0,
      false_positive: row.false_positive ?? 0,
      benign: row.benign ?? 0,
      untriaged: row.untriaged ?? 0,
    };
  }

  listAlerts(filter: AlertFilter = {}): AlertListResponse {
    const where: string[] = [];
    const params: Record<string, unknown> = {};

    const view = filter.view ?? "all";
    const verdictViews = ["true_positive", "suspicious", "false_positive", "benign", "untriaged"];
    if (view === "decision") {
      where.push("status IN ('new','escalated')");
    } else if (verdictViews.includes(view)) {
      where.push("verdict = @view_verdict");
      params.view_verdict = view;
    }

    const addIn = (column: string, values: string[] | undefined, prefix: string) => {
      const clean = (values ?? []).filter(Boolean);
      if (clean.length === 0) return;
      const keys = clean.map((value, index) => {
        const key = `${prefix}_${index}`;
        params[key] = value;
        return `@${key}`;
      });
      where.push(`${column} IN (${keys.join(", ")})`);
    };
    addIn("severity", filter.severity, "sev");
    addIn("status", filter.status, "st");
    addIn("verdict", filter.verdict, "vd");

    const q = (filter.q ?? "").trim().toLowerCase();
    if (q) {
      where.push(
        "LOWER(id || ' ' || title || ' ' || description || ' ' || agent_name || ' ' || agent_ip || ' ' || rule_id || ' ' || COALESCE(summary, '')) LIKE @q",
      );
      params.q = `%${q}%`;
    }

    const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";
    const limit = Math.min(Math.max(filter.limit ?? 12, 1), 200);
    const offset = Math.max(filter.offset ?? 0, 0);
    const orderBy = SORT_SQL[filter.sort ?? "newest"] ?? SORT_SQL.newest;

    const total = (
      this.db.prepare(`SELECT COUNT(*) AS count FROM alerts ${whereSql}`).get(params) as any
    ).count;

    const rows = this.db
      .prepare(`SELECT * FROM alerts ${whereSql} ORDER BY ${orderBy} LIMIT @limit OFFSET @offset`)
      .all({ ...params, limit, offset }) as any[];

    return {
      items: rows.map(rowToSummary),
      total,
      limit,
      offset,
      facets: this.getFacets(),
    };
  }

  updateAlert(id: string, patch: { status?: AlertStatus; assignee?: string | null }): AlertDetail | null {
    const row = this.getAlertRow(id);
    if (!row) return null;
    const nextStatus = patch.status ?? row.status;
    const nextAssignee = patch.assignee === undefined ? row.assignee : patch.assignee;
    this.db
      .prepare("UPDATE alerts SET status = ?, assignee = ?, updated_at = ? WHERE id = ?")
      .run(nextStatus, nextAssignee, new Date().toISOString(), id);
    return this.getAlert(id);
  }

  saveAssessment(id: string, assessment: AiAssessment): AlertDetail | null {
    const row = this.getAlertRow(id);
    if (!row) return null;
    const existing = parseJson<Recommendation[]>(row.recommendations, []);

    // Re-triage must never drop work: decided and pending actions stay, and new
    // recommendations are appended unless they describe an action that already
    // exists. IDs are only an identifier — a new action that happens to reuse
    // an old ID gets a unique suffix instead of being silently discarded.
    const actionKey = (rec: Recommendation) =>
      `${rec.kind}|${rec.target.trim().toLowerCase()}|${rec.title.trim().toLowerCase()}`;
    const knownKeys = new Set(existing.map(actionKey));
    const usedIds = new Set(existing.map((rec) => rec.id));
    const added: Recommendation[] = [];
    for (const rec of assessment.recommendations ?? []) {
      const key = actionKey(rec);
      if (knownKeys.has(key)) continue;
      knownKeys.add(key);
      let nextId = rec.id;
      if (usedIds.has(nextId)) {
        let suffix = 1;
        while (usedIds.has(`${rec.id}-${suffix}`)) suffix += 1;
        nextId = `${rec.id}-${suffix}`;
      }
      usedIds.add(nextId);
      added.push({
        ...rec,
        id: nextId,
        status: "pending",
        result: undefined,
        decidedAt: undefined,
        decidedBy: undefined,
      });
    }
    const next = [...existing, ...added];
    this.db
      .prepare(
        `UPDATE alerts SET verdict = ?, confidence = ?, summary = ?, reasoning = ?, recommendations = ?, updated_at = ? WHERE id = ?`,
      )
      .run(
        assessment.verdict,
        Math.round(assessment.confidence),
        assessment.summary,
        JSON.stringify(assessment.reasoning),
        JSON.stringify(next),
        new Date().toISOString(),
        id,
      );
    return this.getAlert(id);
  }

  /**
   * Atomically move a pending recommendation to `executing` before any side
   * effect runs. A second concurrent approval sees `executing` and is rejected.
   */
  claimRecommendation(
    alertId: string,
    recId: string,
    actor: string,
    now: Date = new Date(),
  ): { recommendation: Recommendation; claimed: boolean } | null {
    return this.transaction(() => {
      const row = this.getAlertRow(alertId);
      if (!row) return null;
      const recs = parseJson<Recommendation[]>(row.recommendations, []);
      const index = recs.findIndex((rec) => rec.id === recId);
      if (index === -1) return null;
      if (recs[index].status !== "pending") {
        return { recommendation: recs[index], claimed: false };
      }
      recs[index] = {
        ...recs[index],
        status: "executing",
        decidedAt: now.toISOString(),
        decidedBy: actor,
      };
      this.db
        .prepare("UPDATE alerts SET recommendations = ?, updated_at = ? WHERE id = ?")
        .run(JSON.stringify(recs), now.toISOString(), alertId);
      return { recommendation: recs[index], claimed: true };
    });
  }

  updateRecommendation(
    alertId: string,
    recId: string,
    patch: Partial<Recommendation>,
  ): { recommendation: Recommendation; alert: AlertDetail } | null {
    const row = this.getAlertRow(alertId);
    if (!row) return null;
    const recs = parseJson<Recommendation[]>(row.recommendations, []);
    const index = recs.findIndex((r) => r.id === recId);
    if (index === -1) return null;
    recs[index] = { ...recs[index], ...patch };
    this.db
      .prepare("UPDATE alerts SET recommendations = ?, updated_at = ? WHERE id = ?")
      .run(JSON.stringify(recs), new Date().toISOString(), alertId);
    return { recommendation: recs[index], alert: this.getAlert(alertId)! };
  }

  /* ---------------------------- agents ---------------------------- */

  upsertAgent(agent: WazuhAgent): void {
    this.db
      .prepare(
        `INSERT INTO agents (id, name, ip, os, version, status, groups, last_seen, node_name, registered_at)
         VALUES (@id, @name, @ip, @os, @version, @status, @groups, @last_seen, @node_name, @registered_at)
         ON CONFLICT(id) DO UPDATE SET
           name = excluded.name, ip = excluded.ip, os = excluded.os, version = excluded.version,
           status = excluded.status, groups = excluded.groups, last_seen = excluded.last_seen,
           node_name = excluded.node_name`,
      )
      .run({
        id: agent.id,
        name: agent.name,
        ip: agent.ip,
        os: JSON.stringify(agent.os),
        version: agent.version,
        status: agent.status,
        groups: JSON.stringify(agent.groups),
        last_seen: agent.lastSeen,
        node_name: agent.nodeName,
        registered_at: agent.registeredAt,
      });
  }

  listAgents(): WazuhAgent[] {
    const rows = this.db
      .prepare(
        "SELECT * FROM agents ORDER BY CASE status WHEN 'connected' THEN 0 WHEN 'pending' THEN 1 ELSE 2 END, name ASC",
      )
      .all() as any[];
    return rows.map(rowToAgent);
  }

  /* ------------------------- investigations ----------------------- */

  private alertCountForCase(caseId: string): number {
    return (
      this.db.prepare("SELECT COUNT(*) AS count FROM alerts WHERE case_id = ?").get(caseId) as any
    ).count;
  }

  listInvestigations(includeClosed = true): InvestigationSummary[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM investigations ${includeClosed ? "" : "WHERE status != 'closed'"} ORDER BY updated_at DESC`,
      )
      .all() as any[];
    return rows.map((row) => rowToInvestigationSummary(row, this.alertCountForCase(row.id)));
  }

  getInvestigation(id: string): InvestigationDetail | null {
    const row = this.db.prepare("SELECT * FROM investigations WHERE id = ?").get(id) as any;
    if (!row) return null;
    const alertRows = this.db
      .prepare(
        `SELECT * FROM alerts WHERE case_id = ? ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, timestamp DESC`,
      )
      .all(id) as any[];
    const alerts = alertRows.map(rowToSummary);
    const sorted = [...alerts].sort(
      (a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime(),
    );
    return {
      ...rowToInvestigationSummary(row, alerts.length),
      aiBrief: row.ai_brief,
      nextSteps: parseJson<string[]>(row.next_steps, []),
      alerts,
      timeline: sorted.map((alert) => ({
        id: `${alert.id}-timeline`,
        timestamp: alert.timestamp,
        title: alert.title,
        detail: alert.description,
        severity: alert.severity,
        alertId: alert.id,
        verdict: alert.verdict,
      })),
    };
  }

  insertInvestigation(input: {
    id: string;
    title: string;
    summary: string;
    status: InvestigationStatus;
    severity: Severity;
    verdict: Exclude<AiVerdict, "untriaged">;
    confidence: number;
    owner: string;
    mitre: MitreTag[];
    aiBrief: string;
    nextSteps: string[];
    createdAt?: string;
    updatedAt?: string;
  }): InvestigationDetail {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO investigations (id, title, summary, status, severity, verdict, confidence, owner, mitre, ai_brief, next_steps, created_at, updated_at)
         VALUES (@id, @title, @summary, @status, @severity, @verdict, @confidence, @owner, @mitre, @ai_brief, @next_steps, @created_at, @updated_at)`,
      )
      .run({
        id: input.id,
        title: input.title,
        summary: input.summary,
        status: input.status,
        severity: input.severity,
        verdict: input.verdict,
        confidence: Math.round(input.confidence),
        owner: input.owner,
        mitre: JSON.stringify(input.mitre),
        ai_brief: input.aiBrief,
        next_steps: JSON.stringify(input.nextSteps),
        created_at: input.createdAt ?? now,
        updated_at: input.updatedAt ?? now,
      });
    return this.getInvestigation(input.id)!;
  }

  updateInvestigation(
    id: string,
    patch: { status?: InvestigationStatus; owner?: string; summary?: string; aiBrief?: string; nextSteps?: string[] },
  ): InvestigationDetail | null {
    const row = this.db.prepare("SELECT * FROM investigations WHERE id = ?").get(id) as any;
    if (!row) return null;
    this.db
      .prepare(
        `UPDATE investigations SET status = ?, owner = ?, summary = ?, ai_brief = ?, next_steps = ?, updated_at = ? WHERE id = ?`,
      )
      .run(
        patch.status ?? row.status,
        patch.owner ?? row.owner,
        patch.summary ?? row.summary,
        patch.aiBrief ?? row.ai_brief,
        JSON.stringify(patch.nextSteps ?? parseJson(row.next_steps, [])),
        new Date().toISOString(),
        id,
      );
    return this.getInvestigation(id);
  }

  nextInvestigationId(): string {
    const rows = this.db.prepare("SELECT id FROM investigations").all() as { id: string }[];
    const max = rows.reduce((acc, row) => {
      const match = /(\d+)$/.exec(row.id);
      return match ? Math.max(acc, Number(match[1])) : acc;
    }, 2040);
    return `INV-${max + 1}`;
  }

  attachAlertToCase(alertId: string, caseId: string): void {
    this.db
      .prepare("UPDATE alerts SET case_id = ?, status = CASE WHEN status IN ('new','escalated') THEN 'investigating' ELSE status END, updated_at = ? WHERE id = ?")
      .run(caseId, new Date().toISOString(), alertId);
  }

  refreshCaseMitre(id: string): void {
    const alerts = this.db
      .prepare("SELECT mitre FROM alerts WHERE case_id = ?")
      .all(id) as { mitre: string }[];
    const seen = new Map<string, MitreTag>();
    for (const alert of alerts) {
      for (const tag of parseJson<MitreTag[]>(alert.mitre, [])) {
        seen.set(tag.id, tag);
      }
    }
    this.db
      .prepare("UPDATE investigations SET mitre = ?, updated_at = ? WHERE id = ?")
      .run(JSON.stringify([...seen.values()]), new Date().toISOString(), id);
  }

  /* --------------------------- sync runs -------------------------- */

  startSyncRun(mode: "demo" | "live"): number {
    const result = this.db
      .prepare("INSERT INTO sync_runs (started_at, mode, status, message) VALUES (?, ?, 'running', 'Sync in progress')")
      .run(new Date().toISOString(), mode);
    return Number(result.lastInsertRowid);
  }

  finishSyncRun(
    id: number,
    patch: {
      status: "success" | "error";
      alertsIngested: number;
      agentsSynced: number;
      alertsTriaged: number;
      message: string;
    },
  ): void {
    const row = this.db.prepare("SELECT started_at FROM sync_runs WHERE id = ?").get(id) as
      | { started_at: string }
      | undefined;
    const durationMs = row ? Math.max(0, Date.now() - Date.parse(row.started_at)) : null;
    this.db
      .prepare(
        `UPDATE sync_runs SET finished_at = ?, status = ?, alerts_ingested = ?, agents_synced = ?, alerts_triaged = ?, message = ?, duration_ms = ? WHERE id = ?`,
      )
      .run(
        new Date().toISOString(),
        patch.status,
        patch.alertsIngested,
        patch.agentsSynced,
        patch.alertsTriaged,
        patch.message,
        durationMs,
        id,
      );
  }

  listSyncRuns(limit = 10): SyncRun[] {
    const rows = this.db
      .prepare("SELECT * FROM sync_runs ORDER BY started_at DESC, id DESC LIMIT ?")
      .all(limit) as any[];
    return rows.map((row) => ({
      id: row.id,
      startedAt: row.started_at,
      finishedAt: row.finished_at ?? null,
      mode: row.mode,
      status: row.status,
      alertsIngested: row.alerts_ingested,
      agentsSynced: row.agents_synced,
      alertsTriaged: row.alerts_triaged,
      durationMs: row.duration_ms ?? null,
      message: row.message,
    }));
  }

  /* -------------------------- conversations ----------------------- */

  createConversation(title?: string): string {
    const id = `cnv_${randomUUID().slice(0, 8)}`;
    this.db
      .prepare("INSERT INTO conversations (id, title, created_at) VALUES (?, ?, ?)")
      .run(id, title ?? "New conversation", new Date().toISOString());
    return id;
  }

  getConversationId(id: string): string | null {
    const row = this.db.prepare("SELECT id FROM conversations WHERE id = ?").get(id) as any;
    return row?.id ?? null;
  }

  setConversationTitle(id: string, title: string): void {
    this.db.prepare("UPDATE conversations SET title = ? WHERE id = ?").run(title, id);
  }

  addMessage(input: {
    conversationId: string;
    role: "user" | "assistant";
    content: string;
    citations?: CopilotCitation[];
    engine?: string;
  }): ChatMessage {
    const message: ChatMessage = {
      id: `msg_${randomUUID().slice(0, 10)}`,
      role: input.role,
      content: input.content,
      citations: input.citations ?? [],
      engine: input.engine,
      createdAt: new Date().toISOString(),
    };
    this.db
      .prepare(
        "INSERT INTO messages (id, conversation_id, role, content, citations, engine, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
      )
      .run(
        message.id,
        input.conversationId,
        message.role,
        message.content,
        JSON.stringify(message.citations),
        message.engine ?? null,
        message.createdAt,
      );
    return message;
  }

  listMessages(conversationId: string): ChatMessage[] {
    const rows = this.db
      .prepare("SELECT * FROM messages WHERE conversation_id = ? ORDER BY created_at ASC, rowid ASC")
      .all(conversationId) as any[];
    return rows.map(rowToChatMessage);
  }

  /* ------------------------- users and sessions -------------------- */

  countUsers(): number {
    return (this.db.prepare("SELECT COUNT(*) AS count FROM users").get() as { count: number }).count;
  }

  createUser(input: { username: string; displayName: string; role: string; passwordHash: string }): UserRecord {
    const user: UserRecord = {
      id: `usr_${randomUUID().slice(0, 12)}`,
      username: input.username,
      displayName: input.displayName,
      role: input.role,
      passwordHash: input.passwordHash,
      createdAt: new Date().toISOString(),
    };
    this.db
      .prepare(
        "INSERT INTO users (id, username, display_name, role, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)",
      )
      .run(user.id, user.username, user.displayName, user.role, user.passwordHash, user.createdAt);
    return user;
  }

  private rowToUser(row: any): UserRecord {
    return {
      id: row.id,
      username: row.username,
      displayName: row.display_name,
      role: row.role,
      passwordHash: row.password_hash,
      createdAt: row.created_at,
    };
  }

  getUserByUsername(username: string): UserRecord | null {
    const row = this.db.prepare("SELECT * FROM users WHERE username = ? COLLATE NOCASE").get(username) as any;
    return row ? this.rowToUser(row) : null;
  }

  getUserById(id: string): UserRecord | null {
    const row = this.db.prepare("SELECT * FROM users WHERE id = ?").get(id) as any;
    return row ? this.rowToUser(row) : null;
  }

  createSession(tokenHash: string, userId: string, expiresAt: string): void {
    this.db
      .prepare("INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)")
      .run(tokenHash, userId, new Date().toISOString(), expiresAt);
  }

  getSession(tokenHash: string): { userId: string; expiresAt: string } | null {
    const row = this.db
      .prepare("SELECT user_id, expires_at FROM sessions WHERE token_hash = ?")
      .get(tokenHash) as { user_id: string; expires_at: string } | undefined;
    return row ? { userId: row.user_id, expiresAt: row.expires_at } : null;
  }

  deleteSession(tokenHash: string): void {
    this.db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(tokenHash);
  }

  deleteExpiredSessions(nowIso: string): void {
    this.db.prepare("DELETE FROM sessions WHERE expires_at <= ?").run(nowIso);
  }
}
