import type {
  AlertDetail as AlertRecord,
  InvestigationDetail as CaseRecord,
  InvestigationStatus,
  Recommendation,
} from "@sable/shared";
import {
  ArrowLeft,
  ArrowRight,
  ChevronDown,
  ChevronRight,
  CircleAlert,
  FolderSearch,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  RiskPill,
  SeverityBadge,
  StatusBadge,
  VerdictPill,
} from "../components/Badges";
import { EmptyState, Skeleton, Spinner } from "../components/EmptyState";
import { Markdown } from "../components/Markdown";
import { api } from "../lib/api";
import {
  absoluteDateTime,
  CASE_STATUS_LABEL,
  cn,
  pluralize,
  relativeTime,
  shortDate,
  timeOnly,
} from "../lib/format";
import { useAsync, useMinuteTick } from "../lib/hooks";
import { actionIcon } from "../lib/icons";
import { useToast } from "../state/ToastContext";
import { useWorkspace } from "../state/WorkspaceContext";

const STATUS_OPTIONS: InvestigationStatus[] = ["open", "monitoring", "contained", "closed"];

function CaseSkeleton() {
  return (
    <div aria-hidden="true">
      <Skeleton width={110} height={14} />
      <Skeleton width={320} height={14} className="skeleton-gap" />
      <Skeleton width="56%" height={34} className="skeleton-gap" />
      <Skeleton width={280} height={14} className="skeleton-gap" />
      <div className="detail-grid detail-skeleton__grid">
        <div className="detail-main">
          <Skeleton width="100%" height={250} radius={16} />
          <Skeleton width="100%" height={180} radius={16} />
          <Skeleton width="100%" height={220} radius={16} />
        </div>
        <Skeleton width="100%" height={430} radius={16} />
      </div>
    </div>
  );
}

export function InvestigationDetail() {
  const { id = "" } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const { push } = useToast();
  const { bumpVersion, version, status: workspaceStatus } = useWorkspace();
  const now = useMinuteTick(30_000);
  const [statusBusy, setStatusBusy] = useState(false);

  const { data, loading, error, errorStatus, reload, setData } = useAsync<CaseRecord>(
    (signal) => api.getInvestigation(id, signal),
    [id, version],
  );

  const pendingIds = useMemo(
    () => (data?.alerts ?? []).filter((alert) => alert.pendingActions > 0).map((alert) => alert.id),
    [data],
  );
  const pendingKey = pendingIds.join(",");
  const pendingRes = useAsync(
    async (signal) => {
      if (pendingIds.length === 0) return [] as AlertRecord[];
      return Promise.all(pendingIds.map((alertId) => api.getAlert(alertId, signal)));
    },
    [pendingKey, version],
  );

  if (!data && loading) {
    return (
      <div>
        <Link to="/investigations" className="back-link">
          <ArrowLeft size={15} aria-hidden="true" />
          Investigations
        </Link>
        <CaseSkeleton />
      </div>
    );
  }

  if (!data) {
    const notFound = errorStatus === 404;
    const failed = Boolean(error) && !notFound;
    return (
      <div>
        <Link to="/investigations" className="back-link">
          <ArrowLeft size={15} aria-hidden="true" />
          Investigations
        </Link>
        <div className="panel">
          <EmptyState
            icon={FolderSearch}
            titleLevel={1}
            title={failed ? "This investigation didn't load" : "Investigation not found"}
            text={
              notFound
                ? `We couldn't find ${id} in this workspace. It may have been removed.`
                : error ?? `We couldn't find ${id} in this workspace. It may have been removed.`
            }
            action={
              failed ? (
                <button type="button" className="btn btn--primary" onClick={reload}>
                  Try again
                </button>
              ) : (
                <Link to="/investigations" className="btn btn--primary">
                  Back to investigations
                </Link>
              )
            }
          />
        </div>
      </div>
    );
  }

  const pendingDecisions: Array<{ alert: AlertRecord; rec: Recommendation }> = [];
  for (const alert of pendingRes.data ?? []) {
    for (const rec of alert.recommendations) {
      if (rec.status === "pending") pendingDecisions.push({ alert, rec });
    }
  }
  const primaryAlert =
    data.alerts.find((alert) => alert.pendingActions > 0) ?? data.alerts[0] ?? null;

  const changeStatus = async (next: InvestigationStatus) => {
    if (next === data.status || statusBusy) return;
    setStatusBusy(true);
    try {
      const updated = await api.patchInvestigation(data.id, { status: next });
      setData(updated);
      push({
        tone: "success",
        title: "Case status updated",
        message: `${data.id} is now ${CASE_STATUS_LABEL[next].toLowerCase()}.`,
      });
      bumpVersion();
    } catch (err) {
      push({
        tone: "error",
        title: "Couldn't update the case",
        message: err instanceof Error ? err.message : "Unknown error",
      });
    } finally {
      setStatusBusy(false);
    }
  };

  return (
    <div className="detail-page">
      <Link to="/investigations" className="back-link">
        <ArrowLeft size={15} aria-hidden="true" />
        Investigations
      </Link>

      <header className="detail-head">
        <div className="detail-head__actions">
          <button
            type="button"
            className="btn btn--ai btn--sm"
            onClick={() => navigate(`/copilot?case=${data.id}`)}
          >
            <Sparkles size={15} aria-hidden="true" />
            Ask Sable about this case
          </button>
          {primaryAlert ? (
            <Link to={`/alerts/${primaryAlert.id}`} className="btn btn--secondary btn--sm">
              Open {primaryAlert.id}
              <ArrowRight size={14} aria-hidden="true" />
            </Link>
          ) : null}
        </div>

        <div className="detail-head__meta-row">
          <SeverityBadge severity={data.severity} />
          <VerdictPill verdict={data.verdict} confidence={data.confidence} />
          <label className={cn("status-select", `status-select--${data.status}`)}>
            <span className="status-select__dot" aria-hidden="true" />
            <span className="sr-only">Case status</span>
            <select
              value={data.status}
              onChange={(event) => void changeStatus(event.target.value as InvestigationStatus)}
              disabled={statusBusy}
              aria-label="Case status"
            >
              {STATUS_OPTIONS.map((option) => (
                <option key={option} value={option}>
                  {CASE_STATUS_LABEL[option]}
                </option>
              ))}
            </select>
            {statusBusy ? <Spinner size={13} /> : <ChevronDown size={13} aria-hidden="true" />}
          </label>
        </div>

        <h1 className="detail-head__title">{data.title}</h1>
        <p className="detail-head__meta">
          <span className="mono">{data.id}</span>
          <i aria-hidden="true">·</i>
          <span>
            owner <strong>{data.owner}</strong>
          </span>
          <i aria-hidden="true">·</i>
          <span>{pluralize(data.alertCount, "linked alert")}</span>
          <i aria-hidden="true">·</i>
          <span title={absoluteDateTime(data.updatedAt)}>updated {relativeTime(data.updatedAt, now)}</span>
        </p>
      </header>

      <div className="detail-grid">
        <div className="detail-main">
          <section className="brief-panel case-brief" aria-labelledby="case-brief-title">
            <div className="brief-panel__head">
              <div className="brief-panel__identity">
                <span className="ai-orb" aria-hidden="true">
                  <Sparkles size={15} />
                </span>
                <span className="brief-panel__label" id="case-brief-title">
                  Sable's case brief
                </span>
              </div>
              <span className="grounded-chip" title="Synthesized from the alerts linked to this case.">
                <ShieldCheck size={13} aria-hidden="true" />
                {pluralize(data.alertCount, "linked alert")}
              </span>
            </div>
            <Markdown className="case-brief__body">{data.aiBrief || data.summary}</Markdown>
          </section>

          <section className="panel next-steps-panel" aria-labelledby="next-steps-title">
            <div className="panel__head">
              <div>
                <h2 className="panel__title" id="next-steps-title">
                  Suggested next steps
                </h2>
                <p className="panel__sub">A working plan from Sable. Adapt it as the case moves.</p>
              </div>
              <span className="count-chip">{pluralize(data.nextSteps.length, "step")}</span>
            </div>
            <div className="panel__body">
              {data.nextSteps.length === 0 ? (
                <div className="inline-empty">Sable hasn't proposed next steps for this case yet.</div>
              ) : (
                <ol className="next-steps">
                  {data.nextSteps.map((step, index) => (
                    <li key={`${index}-${step}`} className="next-step">
                      <span className="next-step__num mono tnum">{String(index + 1).padStart(2, "0")}</span>
                      <span className="next-step__text">{step}</span>
                    </li>
                  ))}
                </ol>
              )}
            </div>
          </section>

          {pendingDecisions.length > 0 ? (
            <section className="panel decisions-panel" aria-labelledby="case-decisions-title">
              <div className="panel__head">
                <div>
                  <h2 className="panel__title" id="case-decisions-title">
                    Decisions waiting in this case
                  </h2>
                  <p className="panel__sub">
                    Response actions proposed on linked alerts. Open the alert to approve with full context.
                  </p>
                </div>
                <span className="count-chip count-chip--accent">{pendingDecisions.length} awaiting you</span>
              </div>
              <div className="panel__body">
                <ul className="decision-list">
                  {pendingDecisions.map(({ alert, rec }) => {
                    const Icon = actionIcon(rec.kind);
                    return (
                      <li key={`${alert.id}-${rec.id}`} className="decision-row">
                        <span className="action-row__icon" aria-hidden="true">
                          <Icon size={16} />
                        </span>
                        <div className="decision-row__main">
                          <div className="decision-row__title">
                            <strong>{rec.title}</strong>
                            <RiskPill risk={rec.risk} />
                          </div>
                          <p className="decision-row__meta">
                            <span className="mono">{rec.target}</span>
                            <i aria-hidden="true">·</i>
                            <span>
                              from <span className="mono">{alert.id}</span> on {alert.agentName}
                            </span>
                          </p>
                        </div>
                        <Link to={`/alerts/${alert.id}`} className="btn btn--secondary btn--sm">
                          Review <ArrowRight size={14} aria-hidden="true" />
                        </Link>
                      </li>
                    );
                  })}
                </ul>
              </div>
            </section>
          ) : null}

          <section className="panel linked-alerts-panel" aria-labelledby="linked-alerts-title">
            <div className="panel__head">
              <div>
                <h2 className="panel__title" id="linked-alerts-title">
                  Linked alerts
                </h2>
                <p className="panel__sub">Every detection Sable or an analyst attached to this case.</p>
              </div>
              <span className="count-chip">{pluralize(data.alertCount, "alert")}</span>
            </div>
            {data.alerts.length === 0 ? (
              <div className="panel__body">
                <div className="inline-empty">No alerts are linked to this case yet.</div>
              </div>
            ) : (
              <ul className="linked-alert-list">
                {data.alerts.map((alert) => (
                  <li key={alert.id}>
                    <Link to={`/alerts/${alert.id}`} className="linked-alert-row">
                      <SeverityBadge severity={alert.severity} className="linked-alert-row__sev" />
                      <span className="linked-alert-row__main">
                        <span className="linked-alert-row__title">{alert.title}</span>
                        <span className="linked-alert-row__meta">
                          <span className="mono">{alert.id}</span>
                          <i aria-hidden="true">·</i>
                          <span>Rule {alert.ruleId}</span>
                          <i aria-hidden="true">·</i>
                          <span>{relativeTime(alert.timestamp, now)}</span>
                        </span>
                      </span>
                      <VerdictPill verdict={alert.verdict} confidence={alert.confidence} />
                      <StatusBadge status={alert.status} />
                      <ChevronRight size={16} className="linked-alert-row__chev" aria-hidden="true" />
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className="panel timeline-panel" aria-labelledby="case-timeline-title">
            <div className="panel__head">
              <div>
                <h2 className="panel__title" id="case-timeline-title">
                  Case timeline
                </h2>
                <p className="panel__sub">How the signals linked to this case arrived, oldest first.</p>
              </div>
            </div>
            <div className="panel__body">
              {data.timeline.length === 0 ? (
                <div className="inline-empty">Nothing on the timeline yet.</div>
              ) : (
                <ol className="case-timeline">
                  {data.timeline.map((event) => (
                    <li key={event.id} className="case-timeline__item">
                      <div className="case-timeline__time">
                        <strong className="tnum">{timeOnly(event.timestamp)}</strong>
                        <span>{shortDate(event.timestamp)}</span>
                      </div>
                      <div className="case-timeline__rail" aria-hidden="true">
                        <i className={`sev-dot sev-dot--${event.severity}`} />
                      </div>
                      <div className="case-timeline__content">
                        <Link to={`/alerts/${event.alertId}`} className="case-timeline__title">
                          {event.title}
                        </Link>
                        <p className="case-timeline__detail">{event.detail}</p>
                        <div className="case-timeline__meta">
                          <span className="mono">{event.alertId}</span>
                          <VerdictPill verdict={event.verdict} confidence={null} size="sm" />
                        </div>
                      </div>
                    </li>
                  ))}
                </ol>
              )}
            </div>
          </section>
        </div>

        <aside className="detail-rail" aria-label="Case context">
          <section className="panel glance">
            <div className="panel__head">
              <div>
                <h2 className="panel__title">Case details</h2>
                <p className="panel__sub">Ownership and status for this investigation.</p>
              </div>
            </div>
            <dl className="case-facts">
              <div>
                <dt>Status</dt>
                <dd>
                  <StatusBadge status={data.status} />
                </dd>
              </div>
              <div>
                <dt>Owner</dt>
                <dd>{data.owner}</dd>
              </div>
              <div>
                <dt>Severity</dt>
                <dd>
                  <SeverityBadge severity={data.severity} />
                </dd>
              </div>
              <div>
                <dt>Sable's verdict</dt>
                <dd>
                  <VerdictPill verdict={data.verdict} confidence={data.confidence} size="sm" />
                </dd>
              </div>
              <div>
                <dt>Opened</dt>
                <dd title={absoluteDateTime(data.createdAt)}>{relativeTime(data.createdAt, now)}</dd>
              </div>
              <div>
                <dt>Last updated</dt>
                <dd title={absoluteDateTime(data.updatedAt)}>{relativeTime(data.updatedAt, now)}</dd>
              </div>
              <div>
                <dt>Linked alerts</dt>
                <dd>{data.alertCount}</dd>
              </div>
              <div>
                <dt>Open decisions</dt>
                <dd>
                  {pendingDecisions.length > 0 ? (
                    <span className="accent-text">{pendingDecisions.length} awaiting approval</span>
                  ) : (
                    "None"
                  )}
                </dd>
              </div>
            </dl>

            <div className="glance__section">
              <p className="glance__label">MITRE ATT&amp;CK</p>
              {data.mitre.length === 0 ? (
                <p className="glance__text">No techniques are mapped to this case yet.</p>
              ) : (
                <ul className="mitre-list">
                  {data.mitre.map((tag, index) => (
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
              <p className="glance__label">Data source</p>
              <span className={cn("pill source-pill", workspaceStatus?.mode === "live" && "source-pill--live")}>
                {workspaceStatus?.mode === "live" ? "Live Wazuh workspace" : "Synthetic demo data"}
              </span>
              <p className="glance__text glance__text--tight">
                {workspaceStatus?.mode === "live"
                  ? "Case content comes from live Wazuh alerts and Sable's analysis."
                  : "Hosts, users and addresses in this case are invented for the demo."}
              </p>
            </div>
          </section>

          <section className="panel case-rail-note">
            <span className="ai-orb" aria-hidden="true">
              <CircleAlert size={15} />
            </span>
            <div>
              <h3>Keep the human in the loop</h3>
              <p>
                Case status and response actions are analyst decisions. Sable drafts and explains; nothing on a host
                changes until someone approves it from the alert.
              </p>
            </div>
          </section>
        </aside>
      </div>
    </div>
  );
}
