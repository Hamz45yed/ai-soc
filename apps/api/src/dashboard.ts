import type {
  AiVerdict,
  AlertSummary,
  DashboardRange,
  DashboardResponse,
  Severity,
  TapeBucket,
  TacticCount,
  WazuhAgent,
} from "@sable/shared";
import { sortByPriority } from "./ai/context.js";
import type { Store } from "./db.js";

function sumBySeverity(items: AlertSummary[]): Record<Severity, number> {
  const out: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const item of items) out[item.severity] += 1;
  return out;
}

function shortWeekday(date: Date): string {
  return date.toLocaleDateString("en-US", { weekday: "short" });
}

function buildHourlyTape(alerts: AlertSummary[], now: Date): TapeBucket[] {
  const base = new Date(now);
  base.setMinutes(0, 0, 0);
  const start = base.getTime() - 23 * 3_600_000;
  const buckets: TapeBucket[] = [];

  for (let i = 0; i < 24; i += 1) {
    const from = new Date(start + i * 3_600_000);
    const to = new Date(start + (i + 1) * 3_600_000);
    const items = alerts.filter((alert) => {
      const t = Date.parse(alert.timestamp);
      return t >= from.getTime() && t < to.getTime();
    });
    const counts = sumBySeverity(items);
    const hour = String(from.getHours()).padStart(2, "0");
    buckets.push({
      label: `${hour}:00`,
      fullLabel: `${shortWeekday(from)} ${hour}:00–${String(to.getHours()).padStart(2, "0")}:00`,
      start: from.toISOString(),
      end: to.toISOString(),
      total: items.length,
      ...counts,
    });
  }
  return buckets;
}

function buildDailyTape(alerts: AlertSummary[], now: Date): TapeBucket[] {
  const today = new Date(now);
  today.setHours(0, 0, 0, 0);
  const buckets: TapeBucket[] = [];
  for (let i = 6; i >= 0; i -= 1) {
    const from = new Date(today.getTime() - i * 86_400_000);
    const to = new Date(from.getTime() + 86_400_000);
    const items = alerts.filter((alert) => {
      const t = Date.parse(alert.timestamp);
      return t >= from.getTime() && t < to.getTime();
    });
    const counts = sumBySeverity(items);
    buckets.push({
      label: shortWeekday(from),
      fullLabel: from.toLocaleDateString("en-US", { weekday: "short", month: "short", day: "numeric" }),
      start: from.toISOString(),
      end: to.toISOString(),
      total: items.length,
      ...counts,
    });
  }
  return buckets;
}

export function buildDashboard(
  store: Store,
  range: DashboardRange = "24h",
  now: Date = new Date(),
): DashboardResponse {
  const alerts = store.listAlerts({ limit: 500, sort: "newest" }).items;
  const investigations = store.listInvestigations(true);
  const agents = store.listAgents();

  const waiting = alerts.filter((alert) => alert.status === "new" || alert.status === "escalated");
  const activeCases = investigations.filter((item) => item.status !== "closed");
  const criticalOpen = alerts.filter(
    (alert) =>
      alert.severity === "critical" &&
      (alert.status === "new" || alert.status === "investigating" || alert.status === "escalated"),
  );

  const verdicts: Record<AiVerdict, number> = {
    true_positive: 0,
    suspicious: 0,
    false_positive: 0,
    benign: 0,
    untriaged: 0,
  };
  const waitingVerdicts: Record<AiVerdict, number> = {
    true_positive: 0,
    suspicious: 0,
    false_positive: 0,
    benign: 0,
    untriaged: 0,
  };
  for (const alert of alerts) verdicts[alert.verdict] += 1;
  for (const alert of waiting) waitingVerdicts[alert.verdict] += 1;

  const aiTriaged = alerts.length - verdicts.untriaged;
  const weekAgo = now.getTime() - 7 * 86_400_000;
  const resolvedThisWeek = alerts.filter(
    (alert) => alert.status === "resolved" && Date.parse(alert.timestamp) >= weekAgo,
  ).length;
  const connected = agents.filter((agent) => agent.status === "connected").length;

  const tacticCounts = new Map<string, number>();
  for (const alert of alerts) {
    const unique = new Set(alert.mitre.map((tag) => tag.tactic));
    for (const tactic of unique) tacticCounts.set(tactic, (tacticCounts.get(tactic) ?? 0) + 1);
  }
  const tactics: TacticCount[] = [...tacticCounts.entries()]
    .map(([tactic, count]) => ({ tactic, count }))
    .sort((a, b) => b.count - a.count || a.tactic.localeCompare(b.tactic))
    .slice(0, 6);

  const tape = range === "7d" ? buildDailyTape(alerts, now) : buildHourlyTape(alerts, now);
  const attention = sortByPriority(waiting).slice(0, 5);
  const offline = agents.filter((agent): agent is WazuhAgent => agent.status !== "connected");

  const criticalCase = activeCases.find((item) => item.severity === "critical");
  let shiftBrief: DashboardResponse["shiftBrief"];

  if (criticalCase) {
    const detail = store.getInvestigation(criticalCase.id);
    shiftBrief = {
      headline: criticalCase.title,
      body: criticalCase.summary,
      bullets: detail?.nextSteps.slice(0, 3) ?? [],
      caseId: criticalCase.id,
      caseTitle: criticalCase.title,
      updatedAt: now.toISOString(),
    };
  } else if (attention.length > 0) {
    const top = attention[0];
    const topDetail = store.getAlert(top.id);
    const next = topDetail?.recommendations.filter((rec) => rec.status === "pending").slice(0, 3) ?? [];
    shiftBrief = {
      headline: `${waiting.length} ${waiting.length === 1 ? "alert is" : "alerts are"} waiting on a decision`,
      body: `The highest-priority item is ${top.id} on ${top.agentName}: ${top.title}. ${
        topDetail?.summary?.split(/(?<=\.)\s/)[0] ?? top.description
      }`,
      bullets: next.length
        ? next.map((rec) => `${rec.title} (${rec.risk} risk, awaiting approval)`)
        : attention.slice(0, 3).map((alert) => `${alert.id}: ${alert.title} on ${alert.agentName}`),
      caseId: null,
      caseTitle: null,
      updatedAt: now.toISOString(),
    };
  } else {
    shiftBrief = {
      headline: "The queue is clear",
      body:
        alerts.length === 0
          ? "No alerts have been ingested yet. Connect Wazuh or sync the demo feed to populate the workspace."
          : "Every alert in the workspace has been triaged and is either closed or attached to an investigation.",
      bullets: activeCases.slice(0, 3).map((item) => `${item.id}: ${item.title} is ${item.status}`),
      caseId: activeCases[0]?.id ?? null,
      caseTitle: activeCases[0]?.title ?? null,
      updatedAt: now.toISOString(),
    };
  }

  return {
    generatedAt: now.toISOString(),
    range,
    kpis: {
      needsDecision: waiting.length,
      activeInvestigations: activeCases.length,
      openCritical: criticalOpen.length,
      aiTriaged,
      totalAlerts: alerts.length,
      aiCoveragePct: alerts.length ? Math.round((aiTriaged / alerts.length) * 100) : 0,
      fleetConnected: connected,
      fleetTotal: agents.length,
      resolvedThisWeek,
    },
    tape,
    verdicts,
    waitingVerdicts,
    tactics,
    attention,
    investigations: activeCases,
    fleet: { connected, total: agents.length, offline },
    shiftBrief,
  };
}
