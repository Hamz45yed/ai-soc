import type {
  AiVerdict,
  AlertDetail,
  AlertSummary,
  InvestigationDetail,
  InvestigationSummary,
  WazuhAgent,
} from "@sable/shared";
import type { Store } from "../db.js";

export interface AlertBrief {
  id: string;
  title: string;
  agentName: string;
  severity: string;
  verdict: AiVerdict;
  confidence: number | null;
  status: string;
  ruleId: string;
  tactic: string | null;
  summary: string | null;
  caseId: string | null;
  timestamp: string;
}

export interface OfflineAgent {
  id: string;
  name: string;
  ip: string;
  lastSeen: string | null;
  version: string;
}

export interface CopilotContext {
  generatedAt: string;
  mode: "demo" | "live";
  focusAlert: AlertDetail | null;
  focusInvestigation: InvestigationDetail | null;
  totals: {
    alerts: number;
    needsDecision: number;
    activeInvestigations: number;
    criticalOpen: number;
    untriaged: number;
    agentsConnected: number;
    agentsTotal: number;
    agentsPending: number;
    offlineAgents: OfflineAgent[];
  };
  verdicts: Record<AiVerdict, number>;
  queue: AlertSummary[];
  investigations: InvestigationSummary[];
  agents: WazuhAgent[];
  alertBriefs: AlertBrief[];
}

const SEVERITY_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };

export function sortByPriority<T extends { severity: string; confidence: number | null }>(items: T[]): T[] {
  return [...items].sort((a, b) => {
    const sev = (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9);
    if (sev !== 0) return sev;
    return (b.confidence ?? -1) - (a.confidence ?? -1);
  });
}

export function buildCopilotContext(
  store: Store,
  options: { mode: "demo" | "live"; focusAlertId?: string | null; focusInvestigationId?: string | null },
): CopilotContext {
  const all = store.listAlerts({ limit: 200, sort: "newest" });
  const allItems = all.items;
  const agents = store.listAgents();
  const investigations = store.listInvestigations(true);

  const verdicts: Record<AiVerdict, number> = {
    true_positive: 0,
    suspicious: 0,
    false_positive: 0,
    benign: 0,
    untriaged: 0,
  };
  for (const alert of allItems) verdicts[alert.verdict] += 1;

  const activeInvestigations = investigations.filter((item) => item.status !== "closed");
  const queue = sortByPriority(allItems.filter((alert) => alert.status === "new" || alert.status === "escalated"));
  const criticalOpen = allItems.filter(
    (alert) =>
      alert.severity === "critical" &&
      (alert.status === "new" || alert.status === "investigating" || alert.status === "escalated"),
  ).length;

  const briefRows = store.db
    .prepare(
      `SELECT id, title, agent_name, severity, verdict, confidence, status, rule_id, mitre, summary, case_id, timestamp
       FROM alerts ORDER BY timestamp DESC`,
    )
    .all() as any[];
  const alertBriefs: AlertBrief[] = briefRows.map((row) => {
    let tactic: string | null = null;
    try {
      const parsed = JSON.parse(row.mitre || "[]") as Array<{ tactic?: string }>;
      tactic = parsed[0]?.tactic ?? null;
    } catch {
      tactic = null;
    }
    return {
      id: row.id,
      title: row.title,
      agentName: row.agent_name,
      severity: row.severity,
      verdict: row.verdict,
      confidence: row.confidence ?? null,
      status: row.status,
      ruleId: row.rule_id,
      tactic,
      summary: row.summary ?? null,
      caseId: row.case_id ?? null,
      timestamp: row.timestamp,
    };
  });

  const connected = agents.filter((agent) => agent.status === "connected").length;
  const pending = agents.filter((agent) => agent.status === "pending").length;
  const offlineAgents = agents
    .filter((agent) => agent.status !== "connected")
    .map((agent) => ({
      id: agent.id,
      name: agent.name,
      ip: agent.ip,
      lastSeen: agent.lastSeen,
      version: agent.version,
    }));

  const focusAlert = options.focusAlertId ? store.getAlert(options.focusAlertId) : null;
  const focusInvestigation = options.focusInvestigationId
    ? store.getInvestigation(options.focusInvestigationId)
    : null;

  return {
    generatedAt: new Date().toISOString(),
    mode: options.mode,
    focusAlert,
    focusInvestigation,
    totals: {
      alerts: allItems.length,
      needsDecision: queue.length,
      activeInvestigations: activeInvestigations.length,
      criticalOpen,
      untriaged: verdicts.untriaged,
      agentsConnected: connected,
      agentsTotal: agents.length,
      agentsPending: pending,
      offlineAgents,
    },
    verdicts,
    queue,
    investigations,
    agents,
    alertBriefs,
  };
}

/** A leaner view for the remote model prompt (avoids sending full evidence for every alert). */
export function contextForModel(context: CopilotContext): Record<string, unknown> {
  return {
    generatedAt: context.generatedAt,
    mode: context.mode,
    totals: context.totals,
    verdicts: context.verdicts,
    queue: context.queue.slice(0, 10).map((alert) => ({
      id: alert.id,
      title: alert.title,
      agent: alert.agentName,
      severity: alert.severity,
      verdict: alert.verdict,
      confidence: alert.confidence,
      status: alert.status,
      pendingActions: alert.pendingActions,
      caseId: alert.caseId,
      timestamp: alert.timestamp,
    })),
    alertBriefs: context.alertBriefs,
    investigations: context.investigations.map((item) => ({
      id: item.id,
      title: item.title,
      summary: item.summary,
      status: item.status,
      severity: item.severity,
      verdict: item.verdict,
      confidence: item.confidence,
      owner: item.owner,
      alertCount: item.alertCount,
      updatedAt: item.updatedAt,
    })),
    agents: context.agents.map((agent) => ({
      id: agent.id,
      name: agent.name,
      ip: agent.ip,
      status: agent.status,
      version: agent.version,
      lastSeen: agent.lastSeen,
    })),
    focusAlert: context.focusAlert,
    focusInvestigation: context.focusInvestigation,
  };
}
