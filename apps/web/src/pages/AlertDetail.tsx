import type {
  AlertDetail as AlertRecord,
  AlertStatus,
  Recommendation,
} from "@sable/shared";
import {
  ArrowLeft,
  ArrowRight,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  FolderOpen,
  FolderPlus,
  RefreshCw,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { SeverityBadge, StatusBadge, VerdictPill, RiskPill } from "../components/Badges";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { EmptyState, Skeleton, Spinner } from "../components/EmptyState";
import { api } from "../lib/api";
import {
  absoluteDateTime,
  ACTION_KIND_LABEL,
  ALERT_STATUS_LABEL,
  cn,
  copyText,
  EVIDENCE_KIND_LABEL,
  prefersReducedMotion,
  pluralize,
  relativeTime,
  RISK_LABEL,
  SEVERITY_LABEL,
  shortDateTime,
  timeOnly,
  VERDICT_LABEL,
} from "../lib/format";
import { useAsync, useMinuteTick } from "../lib/hooks";
import { actionIcon, evidenceIcon } from "../lib/icons";
import { useToast } from "../state/ToastContext";
import { useWorkspace } from "../state/WorkspaceContext";

const STATUS_OPTIONS: AlertStatus[] = ["new", "investigating", "escalated", "resolved", "dismissed"];

function artifactLike(value: string): boolean {
  if (/^(ALT|INV)-/i.test(value)) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) return true;
  if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(value)) return true;
  if (value.startsWith("/") || value.startsWith("\\")) return true;
  if (/^[a-z][a-z0-9_.-]{2,}$/i.test(value)) return true;
  return false;
}

function DetailSkeleton() {
  return (
    <div className="detail-skeleton" aria-hidden="true">
      <Skeleton width={110} height={14} />
      <Skeleton width={280} height={14} className="skeleton-gap" />
      <Skeleton width="62%" height={34} className="skeleton-gap" />
      <Skeleton width={360} height={14} className="skeleton-gap" />
      <div className="detail-grid detail-skeleton__grid">
        <div className="detail-main">
          <Skeleton width="100%" height={310} radius={16} />
          <Skeleton width="100%" height={230} radius={16} />
        </div>
        <Skeleton width="100%" height={380} radius={16} />
      </div>
    </div>
  );
}

export function AlertDetail() {
  const { id = "" } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const { push } = useToast();
  const { bumpVersion, version, status: workspaceStatus } = useWorkspace();
  const now = useMinuteTick(30_000);

  const { data: alert, loading, error, errorStatus, reload, setData } = useAsync<AlertRecord>(
    (signal) => api.getAlert(id, signal),
    [id, version],
  );
  const agentsRes = useAsync((signal) => api.agents({}, signal), [version]);
  const caseId = alert?.caseId ?? null;
  const caseRes = useAsync(
    (signal) => (caseId ? api.getInvestigation(caseId, signal) : Promise.resolve(null)),
    [caseId, version],
  );

  const [statusBusy, setStatusBusy] = useState(false);
  const [triaging, setTriaging] = useState(false);
  const [creatingCase, setCreatingCase] = useState(false);
  const [decidingRecId, setDecidingRecId] = useState<string | null>(null);
  const [confirmRec, setConfirmRec] = useState<Recommendation | null>(null);
  const [dialogBusy, setDialogBusy] = useState(false);
  const [focusedEvidence, setFocusedEvidence] = useState<string | null>(null);
  const [copied, setCopied] = useState<string | null>(null);

  const agent = useMemo(
    () => agentsRes.data?.items.find((item) => item.name === alert?.agentName) ?? null,
    [agentsRes.data, alert?.agentName],
  );

  const artifacts = useMemo(() => {
    if (!alert) return [];
    const seen = new Set<string>();
    const list: string[] = [];
    for (const item of alert.evidence) {
      const value = item.indicator?.trim();
      if (!value || seen.has(value) || !artifactLike(value)) continue;
      seen.add(value);
      list.push(value);
    }
    return list.slice(0, 6);
  }, [alert]);

  const rawJson = useMemo(() => (alert ? JSON.stringify(alert.raw, null, 2) : ""), [alert]);

  useEffect(() => {
    setTriaging(false);
    setFocusedEvidence(null);
    setConfirmRec(null);
  }, [id]);

  if (!alert && loading) {
    return (
      <div>
        <Link to="/alerts" className="back-link">
          <ArrowLeft size={15} aria-hidden="true" />
          Alert queue
        </Link>
        <DetailSkeleton />
      </div>
    );
  }

  if (!alert) {
    const notFound = errorStatus === 404;
    const failed = Boolean(error) && !notFound;
    return (
      <div>
        <Link to="/alerts" className="back-link">
          <ArrowLeft size={15} aria-hidden="true" />
          Alert queue
        </Link>
        <div className="panel">
          <EmptyState
            icon={ShieldCheck}
            titleLevel={1}
            title={failed ? "This alert didn't load" : "Alert not found"}
            text={
              notFound
                ? `We couldn't find ${id} in this workspace. It may have been removed or never ingested.`
                : error ?? `We couldn't find ${id} in this workspace. It may have been removed or never ingested.`
            }
            action={
              failed ? (
                <button type="button" className="btn btn--primary" onClick={reload}>
                  Try again
                </button>
              ) : (
                <Link to="/alerts" className="btn btn--primary">
                  Back to alert queue
                </Link>
              )
            }
          />
        </div>
      </div>
    );
  }

  const pendingRecs = alert.recommendations.filter((rec) => rec.status === "pending");
  const liveMode = workspaceStatus?.mode === "live";

  const markCopied = (key: string) => {
    setCopied(key);
    window.setTimeout(() => setCopied((current) => (current === key ? null : current)), 1600);
  };

  const handleCopy = async (value: string, key: string) => {
    const ok = await copyText(value);
    if (ok) {
      markCopied(key);
      push({ tone: "success", title: "Copied to clipboard", message: value.length > 48 ? `${value.slice(0, 48)}…` : value });
    } else {
      push({ tone: "error", title: "Couldn't copy that value", message: "Select the text and copy it manually." });
    }
  };

  const scrollToEvidence = (evidenceId: string) => {
    const target = document.getElementById(`evidence-${evidenceId}`);
    if (!target) return;
    setFocusedEvidence(evidenceId);
    target.scrollIntoView({ behavior: prefersReducedMotion() ? "auto" : "smooth", block: "center" });
    window.setTimeout(() => setFocusedEvidence((current) => (current === evidenceId ? null : current)), 1900);
  };

  const changeStatus = async (next: AlertStatus) => {
    if (!alert || next === alert.status || statusBusy) return;
    setStatusBusy(true);
    try {
      const updated = await api.patchAlert(alert.id, { status: next });
      setData(updated);
      push({
        tone: "success",
        title: "Status updated",
        message: `${alert.id} is now ${ALERT_STATUS_LABEL[next].toLowerCase()}.`,
      });
      bumpVersion();
    } catch (err) {
      push({
        tone: "error",
        title: "Couldn't update the status",
        message: err instanceof Error ? err.message : "Unknown error",
      });
    } finally {
      setStatusBusy(false);
    }
  };

  const runTriage = async () => {
    if (!alert || triaging) return;
    setTriaging(true);
    try {
      const result = await api.triageAlert(alert.id);
      setData(result.alert);
      push({
        tone: "ai",
        title: "Assessment refreshed",
        message: `${VERDICT_LABEL[result.alert.verdict]}${result.alert.confidence != null ? ` with ${result.alert.confidence}% confidence` : ""}. Evidence links and proposed actions were updated.`,
      });
      bumpVersion();
    } catch (err) {
      push({
        tone: "error",
        title: "AI triage failed",
        message: err instanceof Error ? err.message : "Unknown error",
      });
    } finally {
      setTriaging(false);
    }
  };

  const openCase = async () => {
    if (!alert || creatingCase) return;
    setCreatingCase(true);
    try {
      const result = await api.createInvestigation(alert.id);
      push({
        tone: "success",
        title: result.created ? `Opened ${result.investigation.id}` : `Already linked to ${result.investigation.id}`,
        message: result.created
          ? "The alert was attached and Sable drafted a case brief with next steps."
          : "Opening the existing investigation for this alert.",
      });
      bumpVersion();
      navigate(`/investigations/${result.investigation.id}`);
    } catch (err) {
      push({
        tone: "error",
        title: "Couldn't open an investigation",
        message: err instanceof Error ? err.message : "Unknown error",
      });
    } finally {
      setCreatingCase(false);
    }
  };

  const submitDecision = async (rec: Recommendation, approve: boolean) => {
    if (!alert) return;
    setDecidingRecId(rec.id);
    if (confirmRec) setDialogBusy(true);
    try {
      const result = await api.decide(alert.id, rec.id, approve ? "approve" : "reject");
      setData(result.alert);
      setConfirmRec(null);
      const failed = result.recommendation.status === "failed";
      let title: string;
      if (!approve) title = "Action rejected";
      else if (failed) title = "The action failed";
      else if (result.recommendation.status === "approved") title = "Approved — complete it manually";
      else if (!liveMode) title = "Simulated in demo mode";
      else title = "Executed via Wazuh";
      push({
        tone: failed ? "error" : approve ? "success" : "info",
        title,
        message: result.recommendation.result ?? result.message,
      });
      bumpVersion();
    } catch (err) {
      push({
        tone: "error",
        title: approve ? "Couldn't approve that action" : "Couldn't reject that action",
        message: err instanceof Error ? err.message : "Unknown error",
      });
    } finally {
      setDecidingRecId(null);
      setDialogBusy(false);
    }
  };

  const requestApprove = (rec: Recommendation) => {
    if (rec.risk === "high") {
      setConfirmRec(rec);
      return;
    }
    void submitDecision(rec, true);
  };

  return (
    <div className="detail-page">
      <Link to="/alerts" className="back-link">
        <ArrowLeft size={15} aria-hidden="true" />
        Alert queue
      </Link>

      <header className="detail-head">
        <div className="detail-head__actions">
          <button
            type="button"
            className="btn btn--ai btn--sm"
            onClick={() => navigate(`/copilot?alert=${alert.id}`)}
          >
            <Sparkles size={15} aria-hidden="true" />
            Ask Sable about this alert
          </button>
          {alert.caseId ? (
            <Link to={`/investigations/${alert.caseId}`} className="btn btn--secondary btn--sm">
              <FolderOpen size={15} aria-hidden="true" />
              Open {alert.caseId}
            </Link>
          ) : (
            <button
              type="button"
              className="btn btn--primary btn--sm"
              onClick={() => void openCase()}
              disabled={creatingCase}
            >
              {creatingCase ? <Spinner size={15} /> : <FolderPlus size={15} aria-hidden="true" />}
              {creatingCase ? "Opening…" : "Open investigation"}
            </button>
          )}
        </div>

        <div className="detail-head__meta-row">
          <SeverityBadge severity={alert.severity} />
          <span className="detail-head__rule mono">
            Rule {alert.ruleId} · level {alert.ruleLevel}
          </span>
          <label className={cn("status-select", `status-select--${alert.status}`)}>
            <span className="status-select__dot" aria-hidden="true" />
            <span className="sr-only">Alert status</span>
            <select
              value={alert.status}
              onChange={(event) => void changeStatus(event.target.value as AlertStatus)}
              disabled={statusBusy}
              aria-label="Alert status"
            >
              {STATUS_OPTIONS.map((option) => (
                <option key={option} value={option}>
                  {ALERT_STATUS_LABEL[option]}
                </option>
              ))}
            </select>
            {statusBusy ? <Spinner size={13} /> : <ChevronDown size={13} aria-hidden="true" />}
          </label>
        </div>

        <h1 className="detail-head__title">{alert.title}</h1>
        <p className="detail-head__meta">
          <span className="mono">{alert.id}</span>
          <i aria-hidden="true">·</i>
          <span>
            on <strong>{alert.agentName}</strong> (<span className="mono">{alert.agentIp}</span>)
          </span>
          <i aria-hidden="true">·</i>
          <span title={absoluteDateTime(alert.timestamp)}>
            detected {shortDateTime(alert.timestamp)} ({relativeTime(alert.timestamp, now)})
          </span>
          {alert.assignee ? (
            <>
              <i aria-hidden="true">·</i>
              <span>assigned to {alert.assignee}</span>
            </>
          ) : null}
        </p>
      </header>

      <div className="detail-grid">
        <div className="detail-main">
          <section className={cn("panel assessment", `assessment--${alert.verdict}`)} aria-labelledby="assessment-title">
            <div className="panel__head assessment__head">
              <div className="ai-title">
                <span className="ai-orb" aria-hidden="true">
                  <Sparkles size={15} />
                </span>
                <div>
                  <h2 className="panel__title" id="assessment-title">
                    Sable's assessment
                  </h2>
                  <p className="panel__sub">
                    Grounded in {alert.evidence.length} evidence {alert.evidence.length === 1 ? "item" : "items"} and the raw Wazuh alert.
                  </p>
                </div>
              </div>
              {alert.verdict !== "untriaged" ? (
                <button
                  type="button"
                  className="btn btn--ghost btn--sm"
                  onClick={() => void runTriage()}
                  disabled={triaging}
                >
                  {triaging ? <Spinner size={14} /> : <RefreshCw size={14} aria-hidden="true" />}
                  {triaging ? "Re-reading evidence…" : "Re-run triage"}
                </button>
              ) : null}
            </div>

            {alert.verdict === "untriaged" ? (
              <div className="assessment-empty">
                <span className="ai-orb ai-orb--lg" aria-hidden="true">
                  <Sparkles size={19} />
                </span>
                <h3>This alert hasn't been triaged yet</h3>
                <p>
                  Sable can read the Wazuh fields, evidence and available context to propose a verdict and the response
                  actions worth considering. Nothing is executed automatically.
                </p>
                <button type="button" className="btn btn--primary" onClick={() => void runTriage()} disabled={triaging}>
                  {triaging ? <Spinner size={15} /> : <Sparkles size={15} aria-hidden="true" />}
                  {triaging ? "Reading the evidence…" : "Run AI triage"}
                </button>
              </div>
            ) : (
              <div className="panel__body assessment__body">
                <div className="assessment__verdict">
                  <div className="assessment__verdict-text">
                    <p className="assessment__verdict-word">{VERDICT_LABEL[alert.verdict]}</p>
                    <p className="assessment__verdict-sub">
                      {SEVERITY_LABEL[alert.severity]} severity ·{" "}
                      {alert.source === "demo" ? "synthetic demo feed" : "live Wazuh alert"}
                    </p>
                  </div>
                  <div
                    className="confidence"
                    role="meter"
                    aria-valuemin={0}
                    aria-valuemax={100}
                    aria-valuenow={alert.confidence ?? 0}
                    aria-label="Assessment confidence"
                  >
                    <div className="confidence__head">
                      <span>Confidence</span>
                      <strong className="mono tnum">{alert.confidence ?? 0}%</strong>
                    </div>
                    <div className="confidence__track">
                      <span className="confidence__fill" style={{ width: `${alert.confidence ?? 0}%` }} />
                    </div>
                  </div>
                </div>

                <p className="assessment__summary">{alert.summary}</p>

                {alert.reasoning.length > 0 ? (
                  <div className="assessment__why">
                    <h3>Why Sable thinks so</h3>
                    <ol className="reason-list">
                      {alert.reasoning.map((item, index) => (
                        <li key={index} className="reason-item">
                          <span className="reason-item__text">{item.text}</span>
                          {item.evidenceIds.length > 0 ? (
                            <span className="erefs" aria-label="Cited evidence">
                              {item.evidenceIds.map((evidenceId) => (
                                <button
                                  key={evidenceId}
                                  type="button"
                                  className="eref"
                                  onClick={() => scrollToEvidence(evidenceId)}
                                  title={`Jump to evidence ${evidenceId}`}
                                >
                                  {evidenceId}
                                </button>
                              ))}
                            </span>
                          ) : null}
                        </li>
                      ))}
                    </ol>
                  </div>
                ) : null}
              </div>
            )}
          </section>

          <section className="panel actions-panel" aria-labelledby="actions-title">
            <div className="panel__head">
              <div>
                <h2 className="panel__title" id="actions-title">
                  Recommended response
                </h2>
                <p className="panel__sub">
                  Sable proposes; you decide. Nothing runs until you approve an action.
                </p>
              </div>
              {pendingRecs.length > 0 ? (
                <span className="count-chip count-chip--accent">{pendingRecs.length} awaiting you</span>
              ) : alert.recommendations.length > 0 ? (
                <span className="count-chip">No open decisions</span>
              ) : null}
            </div>
            <div className="panel__body actions-panel__body">
              {alert.recommendations.length === 0 ? (
                <div className="inline-empty">
                  {alert.verdict === "false_positive" || alert.verdict === "benign"
                    ? "No response action is needed for this assessment. Confirm the verdict and close the alert."
                    : alert.verdict === "untriaged"
                      ? "Response actions will appear once Sable has triaged this alert."
                      : "Sable didn't find a response action that needs your approval."}
                </div>
              ) : (
                <ul className="action-list">
                  {alert.recommendations.map((rec) => {
                    const Icon = actionIcon(rec.kind);
                    const busy = decidingRecId === rec.id;
                    const statusLabel =
                      rec.status === "executing"
                        ? "Executing"
                        : rec.status === "executed"
                        ? "Executed"
                        : rec.status === "approved"
                          ? "Approved"
                          : rec.status === "rejected"
                            ? "Rejected"
                            : rec.status === "failed"
                              ? "Failed"
                              : "Pending";
                    return (
                      <li key={rec.id} className={cn("action-row", `action-row--${rec.status}`)}>
                        <span className="action-row__icon" aria-hidden="true">
                          <Icon size={17} />
                        </span>
                        <div className="action-row__main">
                          <div className="action-row__heading">
                            <h3>{rec.title}</h3>
                            <RiskPill risk={rec.risk} />
                          </div>
                          <p className="action-row__desc">{rec.description}</p>
                          <p className="action-row__target">
                            <span className="action-kind">{ACTION_KIND_LABEL[rec.kind]}</span>
                            <span className="mono">{rec.target}</span>
                          </p>
                          {rec.status !== "pending" ? (
                            <p className={cn("action-result", `action-result--${rec.status}`)}>
                              <strong>{statusLabel}</strong>
                              {rec.result ? <span> — {rec.result}</span> : null}
                              {rec.decidedBy ? <span className="action-result__by"> · {rec.decidedBy}</span> : null}
                            </p>
                          ) : null}
                        </div>
                        {rec.status === "pending" ? (
                          <div className="action-row__buttons">
                            <button
                              type="button"
                              className="btn btn--ghost btn--sm"
                              disabled={busy || dialogBusy}
                              onClick={() => void submitDecision(rec, false)}
                            >
                              {busy && !confirmRec ? <Spinner size={13} /> : null}
                              Reject
                            </button>
                            <button
                              type="button"
                              className={cn("btn btn--sm", rec.risk === "high" ? "btn--secondary" : "btn--primary")}
                              disabled={busy || dialogBusy}
                              onClick={() => requestApprove(rec)}
                            >
                              {busy && confirmRec ? <Spinner size={13} /> : null}
                              Approve
                            </button>
                          </div>
                        ) : null}
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </section>

          <section className="panel evidence-panel" aria-labelledby="evidence-title">
            <div className="panel__head">
              <div>
                <h2 className="panel__title" id="evidence-title">
                  Evidence
                </h2>
                <p className="panel__sub">
                  Telemetry behind this alert, ordered from earliest to latest. Use the E-links above to jump to a piece.
                </p>
              </div>
              <span className="count-chip">{pluralize(alert.evidence.length, "item")}</span>
            </div>
            <div className="panel__body">
              {alert.evidence.length === 0 ? (
                <div className="inline-empty">No supporting evidence was attached to this alert.</div>
              ) : (
                <ol className="evidence-list">
                  {alert.evidence.map((item) => {
                    const Icon = evidenceIcon(item.kind);
                    const eventTime = timeOnly(item.timestamp);
                    const iso = item.timestamp;
                    return (
                      <li
                        key={item.id}
                        id={`evidence-${item.id}`}
                        className={cn("evidence-item", focusedEvidence === item.id && "is-focused")}
                      >
                        <div className="evidence-item__time">
                          <strong className="tnum">{eventTime}</strong>
                          <span>
                            {new Date(iso).toLocaleDateString(undefined, { month: "short", day: "numeric" })}
                          </span>
                        </div>
                        <div className="evidence-item__rail" aria-hidden="true">
                          <span className="evidence-item__node">
                            <Icon size={14} />
                          </span>
                        </div>
                        <div className="evidence-item__content">
                          <div className="evidence-item__title-row">
                            <span className="eref eref--static">{item.id}</span>
                            <h3>{item.title}</h3>
                          </div>
                          <p className="evidence-item__detail">{item.detail}</p>
                          <div className="evidence-item__meta">
                            <span className="chip chip--kind">{EVIDENCE_KIND_LABEL[item.kind]}</span>
                            <span className="mono">{item.source}</span>
                            {item.indicator ? (
                              <button
                                type="button"
                                className="indicator-chip"
                                onClick={() => void handleCopy(item.indicator!, item.indicator!)}
                                title={`Copy ${item.indicator}`}
                              >
                                <span className="mono">{item.indicator}</span>
                                {copied === item.indicator ? <Check size={12} /> : <Copy size={12} />}
                              </button>
                            ) : null}
                          </div>
                        </div>
                      </li>
                    );
                  })}
                </ol>
              )}
            </div>
          </section>

          <details className="panel raw-panel">
            <summary className="raw-panel__summary">
              <span>
                <span className="panel__title">Raw Wazuh alert</span>
                <span className="panel__sub">The original document Sable worked from, plus its Wazuh fields.</span>
              </span>
              <span className="raw-panel__hint">
                JSON <ChevronDown size={15} className="raw-panel__chevron" aria-hidden="true" />
              </span>
            </summary>
            <div className="raw-panel__body">
              <button
                type="button"
                className="btn btn--secondary btn--sm raw-panel__copy"
                onClick={() => void handleCopy(rawJson, "raw")}
              >
                {copied === "raw" ? <Check size={14} /> : <Copy size={14} aria-hidden="true" />}
                {copied === "raw" ? "Copied" : "Copy JSON"}
              </button>
              <pre className="raw-json" tabIndex={0}>
                <code>{rawJson}</code>
              </pre>
            </div>
          </details>
        </div>

        <aside className="detail-rail" aria-label="Alert context">
          <section className="panel glance">
            <div className="panel__head">
              <div>
                <h2 className="panel__title">At a glance</h2>
                <p className="panel__sub">The context around this detection.</p>
              </div>
            </div>
            <div className="glance__section">
              <p className="glance__label">Agent</p>
              <div className="glance-agent">
                <div className="glance-agent__top">
                  <strong>{alert.agentName}</strong>
                  <StatusBadge status={agent?.status ?? (alert.source === "demo" ? "connected" : "pending")} />
                </div>
                <p className="mono glance-mono">{alert.agentIp}</p>
                <p className="glance__text">
                  {agent
                    ? `${agent.os.name} ${agent.os.version} · agent ${agent.id} · ${agent.version}`
                    : `Agent ${alert.agentId} · ${alert.source === "demo" ? "synthetic demo feed" : "from Wazuh alert"}`}
                </p>
              </div>
            </div>

            <div className="glance__section">
              <p className="glance__label">Wazuh rule</p>
              <div className="glance__rule-row">
                <span className="mono">Rule {alert.ruleId}</span>
                <span className="glance__level tnum">Level {alert.ruleLevel}</span>
              </div>
              {alert.ruleGroups.length > 0 ? (
                <div className="chips">
                  {alert.ruleGroups.map((group) => (
                    <span key={group} className="chip">
                      {group}
                    </span>
                  ))}
                </div>
              ) : null}
            </div>

            <div className="glance__section">
              <p className="glance__label">MITRE ATT&amp;CK</p>
              {alert.mitre.length === 0 ? (
                <p className="glance__text">No technique is mapped to this alert.</p>
              ) : (
                <ul className="mitre-list">
                  {alert.mitre.map((tag, index) => (
                    <li key={`${tag.id}-${index}`} className="mitre-item">
                      <span className="mitre-item__tactic">{tag.tactic}</span>
                      <span className="mitre-item__technique">{tag.technique}</span>
                      <span className="chip chip--ai mono">{tag.id}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="glance__section">
              <p className="glance__label">Key artifacts</p>
              {artifacts.length === 0 ? (
                <p className="glance__text">No copyable artifacts were extracted from the evidence.</p>
              ) : (
                <ul className="artifact-list">
                  {artifacts.map((value) => (
                    <li key={value}>
                      <span className="mono artifact-list__value">{value}</span>
                      <button
                        type="button"
                        className="icon-btn icon-btn--sm"
                        onClick={() => void handleCopy(value, `artifact-${value}`)}
                        aria-label={`Copy ${value}`}
                        title="Copy"
                      >
                        {copied === `artifact-${value}` ? <Check size={13} /> : <Copy size={13} />}
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="glance__section">
              <p className="glance__label">Linked case</p>
              {alert.caseId ? (
                <Link to={`/investigations/${alert.caseId}`} className="linked-case">
                  <span className="linked-case__icon" aria-hidden="true">
                    <FolderOpen size={16} />
                  </span>
                  <span className="linked-case__text">
                    <span className="mono">{alert.caseId}</span>
                    <strong>
                      {caseRes.data?.title ?? (caseRes.loading ? "Loading case…" : "Open investigation")}
                    </strong>
                    {caseRes.data ? (
                      <span className="linked-case__meta">
                        {caseRes.data.alertCount} {caseRes.data.alertCount === 1 ? "alert" : "alerts"} · {caseRes.data.owner}
                      </span>
                    ) : null}
                  </span>
                  <ChevronRight size={16} aria-hidden="true" />
                </Link>
              ) : (
                <div className="linked-case-empty">
                  <p className="glance__text">
                    Not linked to a case yet. Open an investigation to group related alerts and share context.
                  </p>
                  <button
                    type="button"
                    className="btn btn--secondary btn--sm"
                    onClick={() => void openCase()}
                    disabled={creatingCase}
                  >
                    {creatingCase ? <Spinner size={14} /> : <FolderPlus size={14} aria-hidden="true" />}
                    {creatingCase ? "Opening…" : "Open investigation"}
                  </button>
                </div>
              )}
            </div>

            <div className="glance__footer">
              <span className={cn("pill source-pill", alert.source === "wazuh" && "source-pill--live")}>
                {alert.source === "demo" ? "Synthetic demo data" : "Live Wazuh alert"}
              </span>
              <span className="glance__id mono">{alert.id}</span>
            </div>
          </section>
        </aside>
      </div>

      <ConfirmDialog
        open={confirmRec != null}
        title={confirmRec ? `Approve “${confirmRec.title}”?` : "Approve action"}
        description={
          confirmRec ? (
            <div className="confirm-copy">
              <p>{confirmRec.description}</p>
              <dl className="confirm-facts">
                <div>
                  <dt>Target</dt>
                  <dd className="mono">{confirmRec.target}</dd>
                </div>
                <div>
                  <dt>Risk</dt>
                  <dd>{RISK_LABEL[confirmRec.risk]}</dd>
                </div>
                <div>
                  <dt>What happens</dt>
                  <dd>
                    {liveMode
                      ? confirmRec.kind === "block_ip" && /^\d{1,3}(\.\d{1,3}){3}$/.test(confirmRec.target)
                        ? "Sable sends this block to the Wazuh Manager active-response API for the affected agent."
                        : "Sable records your approval. This action has no automatic Wazuh mapping in live mode, so complete it manually."
                      : "Demo mode is active. Approving simulates the action and logs your decision; no host, account or network is changed."}
                  </dd>
                </div>
              </dl>
            </div>
          ) : null
        }
        confirmLabel={confirmRec ? `Approve ${ACTION_KIND_LABEL[confirmRec.kind].toLowerCase()}` : "Approve action"}
        tone={confirmRec?.risk === "high" ? "danger" : "primary"}
        busy={dialogBusy}
        onConfirm={() => {
          if (confirmRec) void submitDecision(confirmRec, true);
        }}
        onCancel={() => {
          if (!dialogBusy) setConfirmRec(null);
        }}
      />
    </div>
  );
}
