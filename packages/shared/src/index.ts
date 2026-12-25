/**
 * Shared domain types for the Sable API and web client.
 * Everything crossing the HTTP boundary is camelCase.
 */

export type Severity = "critical" | "high" | "medium" | "low";

export type AiVerdict =
  | "true_positive"
  | "suspicious"
  | "false_positive"
  | "benign"
  | "untriaged";

export type AlertStatus =
  | "new"
  | "investigating"
  | "escalated"
  | "resolved"
  | "dismissed";

export type RiskLevel = "low" | "medium" | "high";

export type EvidenceKind =
  | "process"
  | "network"
  | "auth"
  | "file"
  | "registry"
  | "cloud"
  | "rule"
  | "identity";

export interface MitreTag {
  tactic: string;
  technique: string;
  id: string;
}

export interface EvidenceItem {
  id: string;
  timestamp: string;
  kind: EvidenceKind;
  title: string;
  detail: string;
  indicator?: string;
  source: string;
}

export type ActionKind =
  | "isolate_host"
  | "block_ip"
  | "disable_user"
  | "kill_process"
  | "collect_forensics"
  | "rotate_credentials"
  | "revoke_sessions"
  | "escalate"
  | "close_alert";

export interface Recommendation {
  id: string;
  kind: ActionKind;
  title: string;
  description: string;
  target: string;
  risk: RiskLevel;
  status: "pending" | "executing" | "approved" | "rejected" | "executed" | "failed";
  result?: string;
  decidedAt?: string;
  decidedBy?: string;
}

export interface AiReasoning {
  text: string;
  evidenceIds: string[];
}

export interface AiAssessment {
  verdict: Exclude<AiVerdict, "untriaged">;
  confidence: number;
  summary: string;
  reasoning: AiReasoning[];
  recommendations?: Recommendation[];
  engine?: string;
}

export interface AlertSummary {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  verdict: AiVerdict;
  confidence: number | null;
  status: AlertStatus;
  agentId: string;
  agentName: string;
  agentIp: string;
  ruleId: string;
  ruleLevel: number;
  ruleGroups: string[];
  mitre: MitreTag[];
  timestamp: string;
  assignee: string | null;
  caseId: string | null;
  source: "demo" | "wazuh";
  pendingActions: number;
  evidenceCount: number;
}

export interface AlertDetail extends AlertSummary {
  summary: string | null;
  reasoning: AiReasoning[];
  evidence: EvidenceItem[];
  recommendations: Recommendation[];
  raw: Record<string, unknown>;
  updatedAt: string;
}

export interface AlertFacets {
  all: number;
  decision: number;
  true_positive: number;
  suspicious: number;
  false_positive: number;
  benign: number;
  untriaged: number;
}

export interface AlertListResponse {
  items: AlertSummary[];
  total: number;
  limit: number;
  offset: number;
  facets: AlertFacets;
}

export type AgentStatus = "connected" | "disconnected" | "pending";

export interface WazuhAgent {
  id: string;
  name: string;
  ip: string;
  os: { name: string; version: string; platform: string };
  version: string;
  status: AgentStatus;
  groups: string[];
  lastSeen: string | null;
  nodeName: string;
  registeredAt: string;
}

export type InvestigationStatus = "open" | "monitoring" | "contained" | "closed";

export interface InvestigationSummary {
  id: string;
  title: string;
  summary: string;
  status: InvestigationStatus;
  severity: Severity;
  verdict: Exclude<AiVerdict, "untriaged">;
  confidence: number;
  owner: string;
  alertCount: number;
  mitre: MitreTag[];
  createdAt: string;
  updatedAt: string;
}

export interface CaseTimelineEvent {
  id: string;
  timestamp: string;
  title: string;
  detail: string;
  severity: Severity;
  alertId: string;
  verdict: AiVerdict;
}

export interface InvestigationDetail extends InvestigationSummary {
  aiBrief: string;
  nextSteps: string[];
  alerts: AlertSummary[];
  timeline: CaseTimelineEvent[];
}

export interface TapeBucket {
  label: string;
  fullLabel: string;
  start: string;
  end: string;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface DashboardKpis {
  needsDecision: number;
  activeInvestigations: number;
  openCritical: number;
  aiTriaged: number;
  totalAlerts: number;
  aiCoveragePct: number;
  fleetConnected: number;
  fleetTotal: number;
  resolvedThisWeek: number;
}

export interface ShiftBrief {
  headline: string;
  body: string;
  bullets: string[];
  caseId: string | null;
  caseTitle: string | null;
  updatedAt: string;
}

export interface TacticCount {
  tactic: string;
  count: number;
}

export type DashboardRange = "24h" | "7d";

export interface DashboardResponse {
  generatedAt: string;
  range: DashboardRange;
  kpis: DashboardKpis;
  tape: TapeBucket[];
  verdicts: Record<AiVerdict, number>;
  waitingVerdicts: Record<AiVerdict, number>;
  tactics: TacticCount[];
  attention: AlertSummary[];
  investigations: InvestigationSummary[];
  fleet: { connected: number; total: number; offline: WazuhAgent[] };
  shiftBrief: ShiftBrief;
}

export interface SyncRun {
  id: number;
  startedAt: string;
  finishedAt: string | null;
  mode: "demo" | "live";
  status: "success" | "error" | "running";
  alertsIngested: number;
  agentsSynced: number;
  alertsTriaged: number;
  durationMs: number | null;
  message: string;
}

export interface IntegrationCheck {
  state: "connected" | "demo" | "not_configured" | "error";
  label: string;
  detail: string;
  endpoint: string | null;
}

export interface WazuhStatusResponse {
  mode: "demo" | "live";
  manager: IntegrationCheck;
  indexer: IntegrationCheck;
  activeResponse: IntegrationCheck;
  ai: {
    engine: "remote" | "local";
    provider: string;
    model: string;
    live: boolean;
  };
  counts: {
    alerts: number;
    alertsLast24h: number;
    untriaged: number;
    agentsConnected: number;
    agentsDisconnected: number;
    agentsPending: number;
  };
  lastSync: SyncRun | null;
  syncRuns: SyncRun[];
  syncLookbackHours: number;
  syncLimit: number;
}

export interface CopilotCitation {
  type: "alert" | "investigation";
  id: string;
  label: string;
}

export interface ChatMessage {
  id: string;
  role: "user" | "assistant";
  content: string;
  citations: CopilotCitation[];
  engine?: string;
  createdAt: string;
}

export interface ChatResponse {
  conversationId: string;
  message: ChatMessage;
  engine: string;
}

export interface CopilotReply {
  content: string;
  citations: CopilotCitation[];
  engine: string;
}

export interface SearchResponse {
  query: string;
  alerts: AlertSummary[];
  investigations: InvestigationSummary[];
}

export interface SyncResponse {
  mode: "demo" | "live";
  alertsIngested: number;
  agentsSynced: number;
  alertsTriaged: number;
  message: string;
  durationMs: number;
}

export interface MeResponse {
  username: string;
  name: string;
  initials: string;
  role: string;
}

export interface AuthStatusResponse {
  setupRequired: boolean;
  authenticated: boolean;
  user: MeResponse | null;
}

export interface ApiError {
  error: string;
  message: string;
}
