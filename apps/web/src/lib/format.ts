import type {
  ActionKind,
  AgentStatus,
  AiVerdict,
  AlertStatus,
  EvidenceKind,
  InvestigationStatus,
  RiskLevel,
  Severity,
} from "@sable/shared";

export function cn(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(" ");
}

export function relativeTime(iso: string | null | undefined, now: number = Date.now()): string {
  if (!iso) return "never";
  const then = Date.parse(iso);
  if (Number.isNaN(then)) return "unknown";
  const diffSec = Math.round((now - then) / 1000);
  if (diffSec < 45) return "just now";
  const abs = Math.abs(diffSec);
  if (abs < 3600) return `${Math.max(1, Math.round(abs / 60))}m ago`;
  if (abs < 86_400) return `${Math.max(1, Math.round(abs / 3600))}h ago`;
  if (abs < 604_800) return `${Math.max(1, Math.round(abs / 86_400))}d ago`;
  return `${Math.max(1, Math.round(abs / 604_800))}w ago`;
}

export function absoluteDateTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "Unknown time";
  return date.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function shortDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "Unknown";
  return date.toLocaleDateString(undefined, { month: "short", day: "numeric" });
}

export function shortDateTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "Unknown";
  return date.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function timeOnly(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

export function longDate(date: Date = new Date()): string {
  return date.toLocaleDateString(undefined, {
    weekday: "long",
    month: "long",
    day: "numeric",
  });
}

export function formatDuration(ms: number | null | undefined): string {
  if (ms == null) return "—";
  if (ms < 1000) return `${ms} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  return `${Math.floor(ms / 60_000)}m ${Math.round((ms % 60_000) / 1000)}s`;
}

export function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
};

export const VERDICT_LABEL: Record<AiVerdict, string> = {
  true_positive: "True positive",
  suspicious: "Suspicious",
  false_positive: "False positive",
  benign: "Benign",
  untriaged: "Untriaged",
};

export const ALERT_STATUS_LABEL: Record<AlertStatus, string> = {
  new: "New",
  investigating: "Investigating",
  escalated: "Escalated",
  resolved: "Resolved",
  dismissed: "Dismissed",
};

export const CASE_STATUS_LABEL: Record<InvestigationStatus, string> = {
  open: "Open",
  monitoring: "Monitoring",
  contained: "Contained",
  closed: "Closed",
};

export const AGENT_STATUS_LABEL: Record<AgentStatus, string> = {
  connected: "Connected",
  disconnected: "Disconnected",
  pending: "Pending",
};

export const RISK_LABEL: Record<RiskLevel, string> = {
  low: "Low risk",
  medium: "Medium risk",
  high: "High risk",
};

export const ACTION_KIND_LABEL: Record<ActionKind, string> = {
  isolate_host: "Isolate host",
  block_ip: "Block indicator",
  disable_user: "Disable account",
  kill_process: "Terminate process",
  collect_forensics: "Collect evidence",
  rotate_credentials: "Rotate credentials",
  revoke_sessions: "Revoke sessions",
  escalate: "Escalate",
  close_alert: "Close alert",
};

export const EVIDENCE_KIND_LABEL: Record<EvidenceKind, string> = {
  auth: "Authentication",
  process: "Process",
  network: "Network",
  file: "File",
  registry: "Registry",
  cloud: "Cloud",
  rule: "Detection",
  identity: "Identity",
};

const GREETINGS = [
  { until: 5, text: "Still up" },
  { until: 12, text: "Good morning" },
  { until: 17, text: "Good afternoon" },
  { until: 22, text: "Good evening" },
  { until: 24, text: "Good evening" },
];

export function greeting(date: Date = new Date()): string {
  const hour = date.getHours();
  return GREETINGS.find((item) => hour < item.until)?.text ?? "Welcome back";
}

export function firstName(name: string): string {
  return name.trim().split(/\s+/)[0] ?? name;
}

export async function copyText(value: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value);
      return true;
    }
  } catch {
    // fall through to the legacy path
  }
  try {
    const area = document.createElement("textarea");
    area.value = value;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(area);
    return ok;
  } catch {
    return false;
  }
}

export function prefersReducedMotion(): boolean {
  return typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

export function pluralize(count: number, singular: string, plural?: string): string {
  return `${count} ${count === 1 ? singular : (plural ?? `${singular}s`)}`;
}
