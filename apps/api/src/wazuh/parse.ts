import { createHash } from "node:crypto";
import type {
  AgentStatus,
  AlertDetail,
  EvidenceKind,
  MitreTag,
  Severity,
  WazuhAgent,
} from "@sable/shared";
import type { IndexerHit, ManagerAgentRow } from "./client.js";

const LEVEL_TO_SEVERITY = (level: number): Severity => {
  if (level >= 12) return "critical";
  if (level >= 9) return "high";
  if (level >= 6) return "medium";
  return "low";
};

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function asStringArray(value: unknown): string[] {
  if (Array.isArray(value)) return value.map((item) => String(item)).filter(Boolean);
  if (typeof value === "string" && value.trim()) return [value.trim()];
  return [];
}

function parseMitre(rule: Record<string, unknown>, haystack: string): MitreTag[] {
  const mitre = asRecord(rule.mitre);
  const ids = asStringArray(mitre.id);
  const tactics = asStringArray(mitre.tactic);
  const techniques = asStringArray(mitre.technique);
  if (ids.length > 0) {
    return ids.map((id, index) => ({
      tactic: tactics[index] ?? tactics[0] ?? "Uncategorized",
      technique: techniques[index] ?? techniques[0] ?? "Unknown technique",
      id,
    }));
  }

  const inferred: MitreTag[] = [];
  const add = (tactic: string, technique: string, id: string) => {
    if (!inferred.some((item) => item.id === id)) inferred.push({ tactic, technique, id });
  };
  if (/(ssh|sshd).*(fail|brute|authentication fail|invalid user)|authentication failure/.test(haystack)) {
    add("Credential Access", "Brute Force: Password Guessing", "T1110.001");
  }
  if (/(accepted|successful).*(ssh|login|password|publickey)/.test(haystack)) {
    add("Initial Access", "Valid Accounts", "T1078");
  }
  if (/\bsudo\b/.test(haystack)) {
    add("Privilege Escalation", "Abuse Elevation Control Mechanism: Sudo and Sudo Caching", "T1548.003");
  }
  if (/powershell/.test(haystack) && /(-enc|encodedcommand|hidden|base64)/.test(haystack)) {
    add("Execution", "Command and Scripting Interpreter: PowerShell", "T1059.001");
  }
  if (/rootcheck|rootkit/.test(haystack)) {
    add("Defense Evasion", "Rootkit", "T1014");
  }
  if (/syscheck|integrity|checksum/.test(haystack)) {
    add("Defense Evasion", "Impair Defenses", "T1562");
  }
  if (/sql injection|union select|xss|cross-site/.test(haystack)) {
    add("Initial Access", "Exploit Public-Facing Application", "T1190");
  }
  if (/cloudtrail|consolelogin|aws|azure|gcp/.test(haystack)) {
    add("Initial Access", "Valid Accounts: Cloud Accounts", "T1078.004");
  }
  return inferred;
}

function inferEvidenceKind(haystack: string, groups: string[]): EvidenceKind {
  if (/syscheck|fim|integrity/.test(haystack) || groups.includes("syscheck")) return "file";
  if (/sshd|sudo|authentication|login|pam|winlogon/.test(haystack)) return "auth";
  if (/powershell|process|sysmon|execve|command/.test(haystack)) return "process";
  if (/network|firewall|ids|suricata|dns|web|http/.test(haystack)) return "network";
  if (/aws|azure|gcp|cloudtrail|office365/.test(haystack)) return "cloud";
  if (/registry|defender/.test(haystack)) return "registry";
  return "rule";
}

function truncate(value: string, max: number): string {
  const clean = value.replace(/\s+/g, " ").trim();
  return clean.length > max ? `${clean.slice(0, max - 1)}…` : clean;
}

export function alertIdForDoc(hit: IndexerHit): string {
  const source = hit._source;
  const rule = asRecord(source.rule);
  const agent = asRecord(source.agent);
  const docKey =
    hit._id ||
    `${String(source["@timestamp"] ?? "")}|${String(rule.id ?? "")}|${String(agent.id ?? "")}|${String(rule.description ?? "")}`;
  const hash = createHash("sha1").update(docKey).digest("hex");
  const numeric = (Number.parseInt(hash.slice(0, 8), 16) % 900_000) + 100_000;
  return `ALT-${numeric}`;
}

/** Convert an OpenSearch hit from `wazuh-alerts-*` into Sable's normalized alert. */
export function parseIndexerHit(hit: IndexerHit, nowIso: string = new Date().toISOString()): AlertDetail {
  const source = asRecord(hit._source);
  const rule = asRecord(source.rule);
  const agent = asRecord(source.agent);
  const data = asRecord(source.data);
  const decoder = asRecord(source.decoder);
  const predecoder = asRecord(source.predecoder);
  const fullLog = typeof source.full_log === "string" ? source.full_log : "";
  const title = truncate(String(rule.description ?? (fullLog || "Wazuh alert")), 160);
  const ruleId = String(rule.id ?? "0");
  const ruleLevel = Number(rule.level ?? 0) || 0;
  const severity = LEVEL_TO_SEVERITY(ruleLevel);
  const ruleGroups = asStringArray(rule.groups);
  const timestampRaw = String(source["@timestamp"] ?? nowIso);
  const timestamp = Number.isNaN(Date.parse(timestampRaw)) ? nowIso : new Date(timestampRaw).toISOString();
  const agentName = String(agent.name ?? agent.id ?? "unknown-agent");
  const agentIp = String(agent.ip ?? "0.0.0.0");
  const agentId = String(agent.id ?? "000");

  const haystack = `${title} ${fullLog} ${ruleGroups.join(" ")} ${JSON.stringify(data)}`.toLowerCase();
  const kind = inferEvidenceKind(haystack, ruleGroups);
  const mitre = parseMitre(rule, haystack);

  const description = fullLog
    ? truncate(fullLog, 320)
    : `Wazuh rule ${ruleId} (level ${ruleLevel}) fired on ${agentName}: ${title}.`;

  const firstSeen = new Date(Math.max(0, Date.parse(timestamp) - 1000)).toISOString();
  const srcip = typeof data.srcip === "string" ? data.srcip : undefined;
  const dataKeys = Object.keys(data);

  const alertId = alertIdForDoc(hit);
  const evidence = [
    {
      id: "E1",
      timestamp: firstSeen,
      kind: "rule" as EvidenceKind,
      title: `Wazuh rule ${ruleId} fired`,
      detail: `Level ${ruleLevel} · groups: ${ruleGroups.length ? ruleGroups.join(", ") : "none"} · decoder: ${String(decoder.name ?? predecoder.program ?? "unknown")}`,
      ...(ruleGroups.length ? { indicator: ruleGroups[ruleGroups.length - 1] } : {}),
      source: `Wazuh rule ${ruleId} · ${agentName}`,
    },
    {
      id: "E2",
      timestamp,
      kind,
      title: truncate(title, 120),
      detail: truncate(
        fullLog ||
          (dataKeys.length
            ? Object.entries(data)
                .slice(0, 8)
                .map(([key, value]) => `${key}=${typeof value === "string" ? value : JSON.stringify(value)}`)
                .join(" · ")
            : description),
        420,
      ),
      ...(srcip ? { indicator: srcip } : {}),
      source: `${String(source.location ?? "Wazuh log")} · ${agentName}`,
    },
  ];

  return {
    id: alertId,
    title,
    description,
    severity,
    verdict: "untriaged",
    confidence: null,
    summary: null,
    reasoning: [],
    evidence,
    recommendations: [],
    status: "new",
    agentId,
    agentName,
    agentIp,
    ruleId,
    ruleLevel,
    ruleGroups,
    mitre,
    timestamp,
    assignee: null,
    caseId: null,
    source: "wazuh",
    raw: { _index: hit._index, _id: hit._id, ...source },
    pendingActions: 0,
    evidenceCount: evidence.length,
    updatedAt: nowIso,
  };
}

export function mapManagerStatus(status: string | undefined): AgentStatus {
  switch ((status ?? "").toLowerCase()) {
    case "active":
    case "connected":
      return "connected";
    case "pending":
    case "never_connected":
      return "pending";
    default:
      return "disconnected";
  }
}

export function parseManagerAgent(row: ManagerAgentRow, nowIso: string = new Date().toISOString()): WazuhAgent {
  return {
    id: String(row.id ?? `unknown-${row.name ?? "agent"}`),
    name: String(row.name ?? `agent-${row.id ?? "unknown"}`),
    ip: String(row.ip ?? "0.0.0.0"),
    os: {
      name: row.os?.name ?? "Unknown",
      version: row.os?.version ?? "",
      platform: row.os?.platform ?? "unknown",
    },
    version: String(row.version ?? "unknown"),
    status: mapManagerStatus(row.status),
    groups: Array.isArray(row.group) ? row.group.map(String) : [],
    lastSeen: row.lastKeepAlive && !Number.isNaN(Date.parse(row.lastKeepAlive)) ? row.lastKeepAlive : null,
    nodeName: String(row.node_name ?? "unknown"),
    registeredAt: row.dateAdd && !Number.isNaN(Date.parse(row.dateAdd)) ? row.dateAdd : nowIso,
  };
}
