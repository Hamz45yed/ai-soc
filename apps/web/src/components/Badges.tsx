import type {
  AgentStatus,
  AiVerdict,
  AlertStatus,
  InvestigationStatus,
  RiskLevel,
  Severity,
} from "@sable/shared";
import { cn, RISK_LABEL, SEVERITY_LABEL, VERDICT_LABEL } from "../lib/format";

export function SeverityBadge({
  severity,
  className,
  label,
}: {
  severity: Severity;
  className?: string;
  label?: string;
}) {
  return (
    <span className={cn("sev", `sev--${severity}`, className)}>
      <i className="sev__dot" aria-hidden="true" />
      {label ?? SEVERITY_LABEL[severity]}
    </span>
  );
}

export function VerdictPill({
  verdict,
  confidence,
  size = "md",
}: {
  verdict: AiVerdict;
  confidence?: number | null;
  size?: "sm" | "md" | "lg";
}) {
  return (
    <span className={cn("pill vpill", `vpill--${verdict}`, size !== "md" && `vpill--${size}`)}>
      {verdict !== "untriaged" ? <i className="pill__dot" aria-hidden="true" /> : null}
      <span>{VERDICT_LABEL[verdict]}</span>
      {confidence != null && verdict !== "untriaged" ? (
        <span className="pill__num tnum">{Math.round(confidence)}%</span>
      ) : null}
    </span>
  );
}

export function RiskPill({ risk }: { risk: RiskLevel }) {
  return <span className={cn("pill risk-pill", `risk-pill--${risk}`)}>{RISK_LABEL[risk]}</span>;
}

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
  connected: "Connected",
  disconnected: "Disconnected",
  pending: "Pending",
};

export type AnyStatus = AlertStatus | InvestigationStatus | AgentStatus;

export function StatusBadge({ status, className }: { status: AnyStatus | string; className?: string }) {
  return (
    <span className={cn("status", `status--${status}`, className)}>
      <i className="status__dot" aria-hidden="true" />
      {STATUS_LABEL[status] ?? status}
    </span>
  );
}
