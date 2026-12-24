import type {
  AiVerdict,
  AlertDetail,
  CopilotCitation,
  Recommendation,
  Severity,
} from "@sable/shared";
import type { Store } from "../db.js";
import { relativeTime } from "../format.js";
import type { AlertBrief, CopilotContext } from "./context.js";
import { sortByPriority } from "./context.js";

export interface LocalReply {
  content: string;
  citations: CopilotCitation[];
  engine: string;
}

const VERDICT_LABEL: Record<AiVerdict, string> = {
  true_positive: "True positive",
  suspicious: "Suspicious",
  false_positive: "False positive",
  benign: "Benign",
  untriaged: "Untriaged",
};

const STATUS_LABEL: Record<string, string> = {
  new: "New",
  investigating: "Investigating",
  escalated: "Escalated",
  resolved: "Resolved",
  dismissed: "Dismissed",
  open: "Open",
  monitoring: "Monitoring",
  contained: "Contained",
  closed: "Closed",
};

const SEVERITY_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

const STOPWORDS = new Set([
  "the", "and", "for", "with", "this", "that", "what", "whats", "about", "should", "would",
  "could", "tell", "more", "walk", "through", "explain", "happened", "next", "does", "mean",
  "from", "have", "show", "give", "please", "investigate", "summary", "summarize", "case",
  "alert", "alerts", "need", "needs", "right", "now", "can", "you", "our", "are", "was",
  "were", "how", "why", "who", "when", "where", "which", "any", "there", "their", "them",
  "into", "over", "under", "after", "before", "status", "check", "look", "here", "current",
]);

function capitalize(value: string): string {
  return value.charAt(0).toUpperCase() + value.slice(1);
}

function citeAlert(alert: { id: string; title: string }): CopilotCitation {
  return { type: "alert", id: alert.id, label: alert.title };
}

function citeCase(item: { id: string; title: string }): CopilotCitation {
  return { type: "investigation", id: item.id, label: item.title };
}

function dedupeCitations(citations: CopilotCitation[]): CopilotCitation[] {
  const seen = new Set<string>();
  const out: CopilotCitation[] = [];
  for (const item of citations) {
    const key = `${item.type}:${item.id}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item);
  }
  return out.slice(0, 8);
}

function tokenize(message: string): string[] {
  return message
    .toLowerCase()
    .replace(/[^a-z0-9.\-_/]+/g, " ")
    .split(/\s+/)
    .map((token) => token.replace(/^[._-]+|[._-]+$/g, ""))
    .filter((token) => token.length >= 3 && !STOPWORDS.has(token));
}

function severityWord(severity: string): string {
  return capitalize(severity);
}

function alertHeader(alert: AlertDetail): string {
  const conf = alert.confidence != null ? ` · ${VERDICT_LABEL[alert.verdict]} ${alert.confidence}%` : "";
  return `### ${alert.id} · ${alert.title}\n**${severityWord(alert.severity)}${conf} · ${STATUS_LABEL[alert.status] ?? alert.status}** on **${alert.agentName}** (\`${alert.agentIp}\`)`;
}

function recommendationLine(rec: Recommendation): string {
  const state =
    rec.status === "pending"
      ? "awaiting your approval"
      : rec.status === "rejected"
        ? "rejected"
        : rec.result
          ? `${rec.status} — ${rec.result}`
          : rec.status;
  return `- **${rec.title}** · target \`${rec.target}\` · ${rec.risk} risk — ${state}`;
}

function answerAlert(store: Store, alert: AlertDetail): LocalReply {
  const citations: CopilotCitation[] = [citeAlert(alert)];
  const parts: string[] = [alertHeader(alert)];

  if (alert.verdict === "untriaged") {
    parts.push(
      `Sable has not triaged this alert yet. ${alert.description}\n\nRun **AI triage** from the alert page or the queue to generate a verdict. The evidence already collected is below.`,
    );
    if (alert.evidence.length) {
      parts.push(`**Evidence on hand**\n${alert.evidence.map((item) => `- **${item.id} · ${item.title}** — ${item.detail}`).join("\n")}`);
    }
  } else {
    parts.push(alert.summary ?? alert.description);
    if (alert.reasoning.length) {
      const reasons = alert.reasoning
        .map((item) => `- ${item.text}${item.evidenceIds.length ? ` _(${item.evidenceIds.join(", ")})_` : ""}`)
        .join("\n");
      parts.push(`**Why Sable thinks so**\n${reasons}`);
    }
    if (alert.recommendations.length) {
      const pending = alert.recommendations.filter((rec) => rec.status === "pending");
      const decided = alert.recommendations.filter((rec) => rec.status !== "pending");
      if (pending.length) {
        parts.push(`**Recommended response · ${pending.length} waiting**
${pending.map(recommendationLine).join("\n")}`);
      }
      if (decided.length) {
        const executed = decided.filter((rec) => rec.status === "executed" || rec.status === "approved").length;
        const rejected = decided.filter((rec) => rec.status === "rejected").length;
        parts.push(`**Response history:** ${executed} approved or executed, ${rejected} rejected.`);
      }
    } else if (alert.verdict === "false_positive" || alert.verdict === "benign") {
      parts.push("No response action is needed. Confirm the assessment and close the alert.");
    }
  }

  if (alert.caseId) {
    const investigation = store.getInvestigation(alert.caseId);
    if (investigation) {
      citations.push(citeCase(investigation));
      parts.push(`**Linked case:** [${investigation.id} · ${investigation.title}](/investigations/${investigation.id}) · ${STATUS_LABEL[investigation.status] ?? investigation.status}, ${investigation.alertCount} alerts.`);
    }
  }
  parts.push(`[Open alert](/alerts/${alert.id})`);

  return {
    content: parts.join("\n\n"),
    citations: dedupeCitations(citations),
    engine: "sable-local-copilot",
  };
}

function answerCase(store: Store, caseId: string): LocalReply | null {
  const investigation = store.getInvestigation(caseId);
  if (!investigation) return null;
  const citations: CopilotCitation[] = [citeCase(investigation)];
  const parts: string[] = [
    `### ${investigation.id} · ${investigation.title}\n**${severityWord(investigation.severity)} · ${STATUS_LABEL[investigation.status] ?? investigation.status} · ${VERDICT_LABEL[investigation.verdict]} ${investigation.confidence}%** · Owner: ${investigation.owner} · ${investigation.alertCount} linked alerts`,
    investigation.aiBrief || investigation.summary,
  ];
  if (investigation.nextSteps.length) {
    parts.push(`**Suggested next steps**\n${investigation.nextSteps.map((step) => `- ${step}`).join("\n")}`);
  }
  if (investigation.alerts.length) {
    const lines = investigation.alerts
      .map((alert) => {
        citations.push(citeAlert(alert));
        return `- [${alert.id} · ${alert.title}](/alerts/${alert.id}) — ${severityWord(alert.severity)}, ${VERDICT_LABEL[alert.verdict]}${alert.confidence != null ? ` ${alert.confidence}%` : ""}, ${STATUS_LABEL[alert.status] ?? alert.status}`;
      })
      .join("\n");
    parts.push(`**Linked alerts**\n${lines}`);
  }
  parts.push(`[Open investigation](/investigations/${investigation.id})`);

  return { content: parts.join("\n\n"), citations: dedupeCitations(citations), engine: "sable-local-copilot" };
}

function answerAttention(store: Store, context: CopilotContext): LocalReply {
  const citations: CopilotCitation[] = [];
  const top = sortByPriority(context.queue);
  if (top.length === 0) {
    return {
      content:
        "**Nothing is waiting on a decision.** Every alert in the current queue has been triaged and either closed or moved into an investigation. You can ask about any alert or case by ID, or ask for a shift snapshot.",
      citations: [],
      engine: "sable-local-copilot",
    };
  }

  const lines: string[] = [];
  top.slice(0, 4).forEach((summary, index) => {
    const detail = store.getAlert(summary.id);
    if (!detail) return;
    citations.push(citeAlert(detail));
    const next = detail.recommendations.find((rec) => rec.status === "pending");
    const why = detail.summary?.split(/(?<=\.)\s/)[0] ?? detail.description;
    const nextText = next ? ` Next: **${next.title}** (${next.risk} risk, awaiting approval).` : "";
    lines.push(
      `${index + 1}. **${detail.id} · ${severityWord(detail.severity)} · ${VERDICT_LABEL[detail.verdict]}${detail.confidence != null ? ` ${detail.confidence}%` : ""}** — ${detail.title} on \`${detail.agentName}\`. ${why}${nextText}`,
    );
  });

  const criticalCase = context.investigations.find(
    (item) => item.status !== "closed" && item.severity === "critical",
  );
  let caseLine = "";
  if (criticalCase) {
    citations.push(citeCase(criticalCase));
    caseLine = `\n\n**Open critical case:** [${criticalCase.id} · ${criticalCase.title}](/investigations/${criticalCase.id}) — ${criticalCase.alertCount} linked alerts, ${VERDICT_LABEL[criticalCase.verdict]} ${criticalCase.confidence}%.`;
  }

  return {
    content: `**${top.length} ${top.length === 1 ? "alert is" : "alerts are"} waiting on a decision.** Start with these:\n\n${lines.join("\n")}${caseLine}`,
    citations: dedupeCitations(citations),
    engine: "sable-local-copilot",
  };
}

function answerFleet(context: CopilotContext): LocalReply {
  const { agentsConnected, agentsTotal, offlineAgents } = context.totals;
  const lines: string[] = [];
  const citations: CopilotCitation[] = [];

  for (const agent of offlineAgents) {
    const related = context.alertBriefs
      .filter((alert) => alert.agentName === agent.name && ["new", "escalated", "investigating"].includes(alert.status))
      .sort((a, b) => (SEVERITY_RANK[a.severity as Severity] ?? 9) - (SEVERITY_RANK[b.severity as Severity] ?? 9));
    let tail = "";
    if (related[0]) {
      citations.push(citeAlert(related[0]));
      tail = ` Open concern: [${related[0].id} · ${related[0].title}](/alerts/${related[0].id}) (${VERDICT_LABEL[related[0].verdict]}).`;
    }
    const version = agent.version !== "v4.9.2" ? ` · agent ${agent.version}` : "";
    lines.push(
      `- **${agent.name}** (\`${agent.ip}\`${version}) — ${context.totals.agentsPending && agent.id === "pending" ? "pending enrollment" : "disconnected"}, last seen ${relativeTime(agent.lastSeen)}.${tail}`,
    );
  }

  const modeNote =
    context.mode === "demo"
      ? "\n\n_This is the synthetic demo feed. Connect a live Wazuh manager with the `WAZUH_*` environment variables to replace it._"
      : "";
  const body = offlineAgents.length
    ? `Only **${agentsConnected} of ${agentsTotal}** agents are connected.\n\n${lines.join("\n")}`
    : `**All ${agentsTotal} agents are connected.** No stale agents were reported in the last sync.`;

  const versionGaps = context.agents.filter((agent) => agent.status === "connected" && agent.version !== "v4.9.2");
  const versionLine = versionGaps.length
    ? `\n\n**Version drift:** ${versionGaps.map((agent) => `${agent.name} (${agent.version})`).join(", ")}.`
    : "";

  return {
    content: `**Wazuh fleet · ${agentsConnected}/${agentsTotal} connected**\n\n${body}${versionLine}${modeNote}`,
    citations: dedupeCitations(citations),
    engine: "sable-local-copilot",
  };
}

function answerInvestigations(context: CopilotContext): LocalReply {
  const active = context.investigations.filter((item) => item.status !== "closed");
  const closed = context.investigations.filter((item) => item.status === "closed");
  const lines = [...active, ...closed].map((item) => {
    const firstSentence = item.summary.split(/(?<=\.)\s/)[0] ?? item.summary;
    return `- [${item.id} · ${item.title}](/investigations/${item.id}) — **${severityWord(item.severity)} · ${STATUS_LABEL[item.status] ?? item.status}** · ${item.alertCount} ${item.alertCount === 1 ? "alert" : "alerts"} · owner ${item.owner}. ${firstSentence}`;
  });
  return {
    content: `**${active.length} active ${active.length === 1 ? "investigation" : "investigations"} and ${closed.length} closed.**\n\n${lines.join("\n")}`,
    citations: context.investigations.map(citeCase),
    engine: "sable-local-copilot",
  };
}

function answerOverview(context: CopilotContext): LocalReply {
  const tacticCounts = new Map<string, number>();
  for (const alert of context.alertBriefs) {
    if (!alert.tactic) continue;
    tacticCounts.set(alert.tactic, (tacticCounts.get(alert.tactic) ?? 0) + 1);
  }
  const topTactics = [...tacticCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 4)
    .map(([tactic, count]) => `${tactic} (${count})`)
    .join(" · ");
  const active = context.investigations.filter((item) => item.status !== "closed");
  const citations: CopilotCitation[] = [];
  if (context.queue[0]) citations.push(citeAlert(context.queue[0]));
  const criticalCase = active.find((item) => item.severity === "critical") ?? active[0];
  if (criticalCase) citations.push(citeCase(criticalCase));

  const { totals, verdicts } = context;
  return {
    content: `**Shift snapshot · ${totals.alerts} alerts in view**\n\n- **${totals.needsDecision}** waiting on a decision, **${totals.untriaged}** untriaged, **${totals.criticalOpen}** open critical.
- **Verdicts:** ${verdicts.true_positive} true positive · ${verdicts.suspicious} suspicious · ${verdicts.benign} benign · ${verdicts.false_positive} false positive${verdicts.untriaged ? ` · ${verdicts.untriaged} untriaged` : ""}.
- **Cases:** ${totals.activeInvestigations} active${criticalCase ? `, led by [${criticalCase.id} · ${criticalCase.title}](/investigations/${criticalCase.id})` : ""}.
- **Fleet:** ${totals.agentsConnected} of ${totals.agentsTotal} agents connected.
- **Top tactics:** ${topTactics || "no MITRE tactics tagged yet"}.`,
    citations: dedupeCitations(citations),
    engine: "sable-local-copilot",
  };
}

function answerHelp(): LocalReply {
  return {
    content: `I work from the alerts, cases and Wazuh fleet in this workspace. A few things you can ask:\n\n- **What needs my attention right now?** — the highest-priority decisions in the queue.\n- **Walk me through ALT-7001** — the assessment, evidence and pending actions for any alert.\n- **Summarize INV-2042** — the brief, next steps and linked alerts for a case.\n- **How healthy is my Wazuh fleet?** — agent connectivity and version drift.`,
    citations: [],
    engine: "sable-local-copilot",
  };
}

function bestKeywordMatch(
  context: CopilotContext,
  message: string,
): { kind: "alert"; alert: AlertBrief } | { kind: "case"; id: string } | null {
  const tokens = tokenize(message);
  if (tokens.length === 0) return null;

  let bestAlert: { brief: AlertBrief; score: number } | null = null;
  for (const brief of context.alertBriefs) {
    const title = brief.title.toLowerCase();
    const agent = brief.agentName.toLowerCase();
    const summary = (brief.summary ?? "").toLowerCase();
    let score = 0;
    for (const token of tokens) {
      if (brief.id.toLowerCase().includes(token)) score += 6;
      if (agent.includes(token)) score += 4;
      if (title.includes(token)) score += 3;
      if (summary.includes(token)) score += 1;
      if ((brief.tactic ?? "").toLowerCase().includes(token)) score += 1;
    }
    if (!bestAlert || score > bestAlert.score) bestAlert = { brief, score };
  }

  let bestCase: { id: string; score: number } | null = null;
  for (const item of context.investigations) {
    const detail = context.focusInvestigation?.id === item.id ? context.focusInvestigation : null;
    const hay = `${item.title} ${item.summary} ${item.owner} ${detail?.aiBrief ?? ""}`.toLowerCase();
    let score = 0;
    for (const token of tokens) {
      if (item.id.toLowerCase().includes(token)) score += 6;
      if (item.title.toLowerCase().includes(token)) score += 4;
      if (hay.includes(token)) score += 2;
    }
    if (!bestCase || score > bestCase.score) bestCase = { id: item.id, score };
  }

  const alertScore = bestAlert?.score ?? 0;
  const caseScore = bestCase?.score ?? 0;
  if (Math.max(alertScore, caseScore) < 4) return null;
  if (bestAlert && alertScore >= caseScore) return { kind: "alert", alert: bestAlert.brief };
  if (bestCase) return { kind: "case", id: bestCase.id };
  return null;
}

export function localCopilot(store: Store, context: CopilotContext, message: string): LocalReply {
  const trimmed = message.trim();
  const upper = trimmed.toUpperCase();

  const alertIdMatch = /\bALT-\d+\b/.exec(upper)?.[0];
  if (alertIdMatch) {
    const alert = store.getAlert(alertIdMatch);
    if (alert) return answerAlert(store, alert);
    return {
      content: `I can't find \`${alertIdMatch}\` in the current workspace. Check the ID, or ask **what needs my attention** to see the live queue.`,
      citations: [],
      engine: "sable-local-copilot",
    };
  }

  const caseIdMatch = /\bINV-\d+\b/.exec(upper)?.[0];
  if (caseIdMatch) {
    const reply = answerCase(store, caseIdMatch);
    if (reply) return reply;
    return {
      content: `I can't find case \`${caseIdMatch}\` in the current workspace. Ask **what investigations are open** to see the active cases.`,
      citations: [],
      engine: "sable-local-copilot",
    };
  }

  const attentionIntent = /\b(attention|priorit(y|ies)|start|first|waiting|queue|most urgent|triage|decisions?)\b/i.test(trimmed);
  const fleetIntent = /\b(fleet|agents?|wazuh|offline|disconnected|connector|integration|sync|health(y)?)\b/i.test(trimmed);
  const investigationsIntent = /\b(investigations?|cases?|open cases|active cases)\b/i.test(trimmed);
  const overviewIntent = /\b(shift (brief|summary|snapshot)|overview|digest|how many|counts?|breakdown|stats|verdicts?|snapshot)\b/i.test(trimmed);
  const deictic = /\b(this (alert|case|one)|walk me|explain|what happened|what should i do|should i approve|tell me more|next step|follow[- ]?up)\b/i.test(trimmed);

  if (context.focusAlert && deictic && !attentionIntent && !fleetIntent && !investigationsIntent) {
    return answerAlert(store, context.focusAlert);
  }
  if (context.focusInvestigation && deictic && !attentionIntent && !fleetIntent) {
    const reply = answerCase(store, context.focusInvestigation.id);
    if (reply) return reply;
  }

  if (attentionIntent) return answerAttention(store, context);
  if (fleetIntent) return answerFleet(context);
  if (investigationsIntent) return answerInvestigations(context);
  if (overviewIntent) return answerOverview(context);

  if (/^(hi|hello|hey|help)\b/i.test(trimmed) || trimmed.length < 12) return answerHelp();

  const match = bestKeywordMatch(context, trimmed);
  if (match) {
    if (match.kind === "alert") {
      const alert = store.getAlert(match.alert.id);
      if (alert) return answerAlert(store, alert);
    } else {
      const reply = answerCase(store, match.id);
      if (reply) return reply;
    }
  }

  const tokens = tokenize(trimmed);
  if (tokens.length > 0) {
    const scored = context.alertBriefs
      .map((brief) => {
        const hay = `${brief.title} ${brief.agentName} ${brief.summary ?? ""} ${brief.tactic ?? ""}`.toLowerCase();
        return { brief, score: tokens.filter((token) => hay.includes(token)).length };
      })
      .filter((item) => item.score > 0)
      .sort((a, b) => b.score - a.score);
    const top = scored[0];
    if (top && top.score >= 2) {
      const alert = store.getAlert(top.brief.id);
      if (alert) return answerAlert(store, alert);
    }
  }

  return answerHelp();
}
