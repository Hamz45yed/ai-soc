import type { DashboardRange } from "@sable/shared";
import {
  ArrowRight,
  CheckCircle2,
  ChevronRight,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { SeverityBadge, StatusBadge, VerdictPill } from "../components/Badges";
import { EmptyState, Skeleton } from "../components/EmptyState";
import { ShiftTape } from "../components/ShiftTape";
import { api } from "../lib/api";
import {
  cn,
  firstName,
  greeting,
  longDate,
  pluralize,
  relativeTime,
} from "../lib/format";
import { useAsync, useMinuteTick } from "../lib/hooks";
import { useWorkspace } from "../state/WorkspaceContext";

function OverviewSkeleton() {
  return (
    <>
      <div className="kpi-strip" aria-hidden="true">
        {[0, 1, 2, 3].map((index) => (
          <div className="kpi" key={index}>
            <Skeleton width={92} height={12} />
            <Skeleton width={64} height={30} className="skeleton-gap" />
            <Skeleton width="70%" height={12} className="skeleton-gap" />
          </div>
        ))}
      </div>
      <div className="overview-grid" aria-hidden="true">
        <div className="overview-col overview-col--main">
          <section className="panel tape-panel">
            <div className="panel__head">
              <div>
                <Skeleton width={140} height={16} />
                <Skeleton width={220} height={12} className="skeleton-gap" />
              </div>
            </div>
            <div className="panel__body">
              <Skeleton width="100%" height={230} radius={12} />
            </div>
          </section>
          <section className="panel">
            <div className="panel__head">
              <Skeleton width={170} height={16} />
            </div>
            <div className="panel__body">
              {[0, 1, 2, 3].map((index) => (
                <Skeleton key={index} width="100%" height={54} radius={10} className="skeleton-gap" />
              ))}
            </div>
          </section>
        </div>
        <div className="overview-col overview-col--side">
          <section className="brief-panel">
            <Skeleton width={120} height={14} />
            <Skeleton width="85%" height={24} className="skeleton-gap" />
            <Skeleton width="100%" height={14} className="skeleton-gap" />
            <Skeleton width="92%" height={14} className="skeleton-gap" />
            <Skeleton width="60%" height={14} className="skeleton-gap" />
          </section>
          <section className="panel">
            <div className="panel__head">
              <Skeleton width={160} height={16} />
            </div>
            <div className="panel__body">
              <Skeleton width="100%" height={150} radius={10} />
            </div>
          </section>
        </div>
      </div>
    </>
  );
}

export function Overview() {
  const { me, status, version } = useWorkspace();
  const [range, setRange] = useState<DashboardRange>("24h");
  const { data, loading, error, reload } = useAsync(
    (signal) => api.dashboard(range, signal),
    [range, version],
  );
  const now = useMinuteTick(60_000);

  const rangeControl = (
    <div className="segmented" role="group" aria-label="Time range">
      {(["24h", "7d"] as DashboardRange[]).map((value) => (
        <button
          key={value}
          type="button"
          className={cn("segmented__btn", range === value && "is-active")}
          aria-pressed={range === value}
          onClick={() => setRange(value)}
        >
          {value === "24h" ? "24 hours" : "7 days"}
        </button>
      ))}
    </div>
  );

  if (!data && error) {
    return (
      <div className="overview">
        <header className="page-head">
          <div>
            <h1>{greeting()}, {firstName(me.name)}.</h1>
            <p className="page-head__sub">{longDate()}</p>
          </div>
        </header>
        <div className="panel">
          <EmptyState
            icon={ShieldCheck}
            title="The shift brief didn't load"
            text={error}
            action={
              <button type="button" className="btn btn--primary" onClick={reload}>
                Try again
              </button>
            }
          />
        </div>
      </div>
    );
  }

  if (!data) {
    return (
      <div className="overview">
        <header className="page-head">
          <div>
            <h1>{greeting()}, {firstName(me.name)}.</h1>
            <p className="page-head__sub">Pulling together your shift brief…</p>
          </div>
          <div className="page-head__actions">{rangeControl}</div>
        </header>
        <OverviewSkeleton />
      </div>
    );
  }

  const { kpis, tape, waitingVerdicts, attention, investigations, tactics, shiftBrief, fleet } = data;
  const tapeTotal = tape.reduce((sum, bucket) => sum + bucket.total, 0);
  const waitingParts = [
    waitingVerdicts.true_positive ? `${waitingVerdicts.true_positive} true positive` : null,
    waitingVerdicts.suspicious ? `${waitingVerdicts.suspicious} suspicious` : null,
    waitingVerdicts.untriaged ? `${waitingVerdicts.untriaged} untriaged` : null,
  ].filter(Boolean);

  const caseStatusCounts = investigations.reduce<Record<string, number>>((acc, item) => {
    acc[item.status] = (acc[item.status] ?? 0) + 1;
    return acc;
  }, {});
  const caseSummary =
    Object.entries(caseStatusCounts)
      .map(([key, count]) => `${count} ${key}`)
      .join(" · ") || "No active cases";
  const linkedAlerts = investigations.reduce((sum, item) => sum + item.alertCount, 0);
  const maxTactic = Math.max(1, ...tactics.map((item) => item.count));
  const engineLabel = status?.ai.live ? `${status.ai.provider}` : "Local engine";
  const rangeText = data.range === "24h" ? "last 24 hours" : "last 7 days";
  // While a range switch is loading, data still belongs to the previous range.
  const shownRange = data.range;

  return (
    <div className="overview">
      <header className="page-head">
        <div>
          <h1>
            {greeting()}, {firstName(me.name)}.
          </h1>
          <p className="page-head__sub">
            {longDate()} · {kpis.needsDecision > 0
              ? `${kpis.needsDecision} ${kpis.needsDecision === 1 ? "alert is" : "alerts are"} waiting on your judgment.`
              : "Nothing is waiting on your judgment."}
          </p>
        </div>
        <div className="page-head__actions">
          {loading ? <span className="page-head__updating">Updating…</span> : null}
          {rangeControl}
          <Link to="/alerts?view=decision" className="btn btn--primary">
            Review queue
            <ArrowRight size={16} aria-hidden="true" />
          </Link>
        </div>
      </header>

      <section className="kpi-strip" aria-label="Shift at a glance">
        <div className="kpi">
          <p className="kpi__label">Waiting on you</p>
          <p className={cn("kpi__value tnum", kpis.needsDecision > 0 && "kpi__value--accent")}>
            {kpis.needsDecision}
          </p>
          <p className="kpi__note">{waitingParts.length ? waitingParts.join(" · ") : "Queue is clear"}</p>
        </div>
        <div className="kpi">
          <p className="kpi__label">Active investigations</p>
          <p className="kpi__value tnum">{kpis.activeInvestigations}</p>
          <p className="kpi__note">
            {caseSummary}
            {linkedAlerts > 0 ? ` · ${pluralize(linkedAlerts, "linked alert")}` : ""}
          </p>
        </div>
        <div className="kpi">
          <p className="kpi__label">Triaged by AI</p>
          <p className="kpi__value tnum">
            {kpis.aiCoveragePct}
            <span className="kpi__unit">%</span>
          </p>
          <p className="kpi__note">
            {kpis.aiTriaged} of {kpis.totalAlerts} alerts in view
          </p>
        </div>
        <div className="kpi">
          <p className="kpi__label">Agents online</p>
          <p className="kpi__value tnum">
            {kpis.fleetConnected}
            <span className="kpi__unit">/ {kpis.fleetTotal}</span>
          </p>
          <p className="kpi__note kpi__note--truncate" title={fleet.offline.map((agent) => agent.name).join(", ")}>
            {fleet.offline.length
              ? `${fleet.offline.length} offline: ${fleet.offline.map((agent) => agent.name).join(", ")}`
              : "Every agent is reporting"}
          </p>
        </div>
      </section>

      <div className="overview-grid">
        <div className="overview-col overview-col--main">
          <section className="panel tape-panel" aria-labelledby="tape-title">
            <div className="panel__head">
              <div>
                <h2 className="panel__title" id="tape-title">
                  Alert volume
                </h2>
                <p className="panel__sub">
                  {shownRange === "24h" ? "Hourly" : "Daily"}, by severity · {pluralize(tapeTotal, "alert")} in the {rangeText}
                </p>
              </div>
              <div className="legend" aria-label="Severity legend">
                <span className="legend__item legend__item--critical">
                  <i /> Critical
                </span>
                <span className="legend__item legend__item--high">
                  <i /> High
                </span>
                <span className="legend__item legend__item--medium">
                  <i /> Medium
                </span>
                <span className="legend__item legend__item--low">
                  <i /> Low
                </span>
              </div>
            </div>
            <div className="panel__body">
              <ShiftTape key={shownRange} buckets={tape} range={shownRange} />
            </div>
          </section>

          <section className="panel attention-panel" aria-labelledby="attention-title">
            <div className="panel__head">
              <div>
                <h2 className="panel__title" id="attention-title">
                  Needs your judgment
                </h2>
                <p className="panel__sub">The highest-priority alerts waiting for an analyst decision.</p>
              </div>
              <Link to="/alerts?view=decision" className="text-link">
                Open queue <ArrowRight size={14} aria-hidden="true" />
              </Link>
            </div>
            {attention.length === 0 ? (
              <div className="panel__body">
                <EmptyState
                  compact
                  icon={CheckCircle2}
                  title="Nothing is waiting on you"
                  text="Every alert has been triaged and either closed or attached to an investigation."
                  action={
                    <Link to="/alerts" className="btn btn--secondary btn--sm">
                      Browse all alerts
                    </Link>
                  }
                />
              </div>
            ) : (
              <ul className="attn-list">
                {attention.map((alert) => (
                  <li key={alert.id}>
                    <Link to={`/alerts/${alert.id}`} className="attn-row">
                      <SeverityBadge severity={alert.severity} className="attn-row__sev" />
                      <span className="attn-row__main">
                        <span className="attn-row__title">{alert.title}</span>
                        <span className="attn-row__meta">
                          <span className="mono">{alert.id}</span>
                          <i aria-hidden="true">·</i>
                          <span>{alert.agentName}</span>
                          <i aria-hidden="true">·</i>
                          <span>{relativeTime(alert.timestamp, now)}</span>
                          {alert.mitre[0] ? (
                            <>
                              <i aria-hidden="true">·</i>
                              <span>{alert.mitre[0].tactic}</span>
                            </>
                          ) : null}
                        </span>
                      </span>
                      <VerdictPill verdict={alert.verdict} confidence={alert.confidence} />
                      <ChevronRight size={16} className="attn-row__chev" aria-hidden="true" />
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>

        <aside className="overview-col overview-col--side">
          <section className="brief-panel" aria-labelledby="brief-title">
            <div className="brief-panel__head">
              <div className="brief-panel__identity">
                <span className="ai-orb" aria-hidden="true">
                  <Sparkles size={15} />
                </span>
                <span className="brief-panel__label">Sable's read</span>
              </div>
              <span className="grounded-chip" title="Synthesized from the alerts and cases currently in this workspace.">
                <ShieldCheck size={13} aria-hidden="true" />
                Grounded
              </span>
            </div>
            <h2 className="brief-panel__headline" id="brief-title">
              {shiftBrief.headline}
            </h2>
            <p className="brief-panel__body">{shiftBrief.body}</p>
            {shiftBrief.bullets.length ? (
              <ul className="brief-panel__list">
                {shiftBrief.bullets.map((bullet) => (
                  <li key={bullet}>
                    <ChevronRight size={14} aria-hidden="true" />
                    <span>{bullet}</span>
                  </li>
                ))}
              </ul>
            ) : null}
            <div className="brief-panel__footer">
              {shiftBrief.caseId ? (
                <Link to={`/investigations/${shiftBrief.caseId}`} className="btn btn--ai btn--sm">
                  Open {shiftBrief.caseId}
                  <ArrowRight size={14} aria-hidden="true" />
                </Link>
              ) : (
                <Link to="/copilot" className="btn btn--ai btn--sm">
                  Ask Sable
                  <ArrowRight size={14} aria-hidden="true" />
                </Link>
              )}
              <span className="brief-panel__engine" title="The component that synthesized this brief.">
                {engineLabel} · just now
              </span>
            </div>
          </section>

          <section className="panel" aria-labelledby="cases-title">
            <div className="panel__head">
              <div>
                <h2 className="panel__title" id="cases-title">
                  Active investigations
                </h2>
                <p className="panel__sub">Correlated cases that are still open.</p>
              </div>
              <Link to="/investigations" className="text-link">
                View all <ArrowRight size={14} aria-hidden="true" />
              </Link>
            </div>
            {investigations.length === 0 ? (
              <div className="panel__body">
                <EmptyState compact icon={CheckCircle2} title="No active investigations" text="New cases can be opened from any alert." />
              </div>
            ) : (
              <ul className="case-list">
                {investigations.map((item) => (
                  <li key={item.id}>
                    <Link to={`/investigations/${item.id}`} className="case-row">
                      <span className="case-row__top">
                        <span className="case-row__id">
                          <i className={`sev-dot sev-dot--${item.severity}`} aria-hidden="true" />
                          <span className="mono">{item.id}</span>
                        </span>
                        <StatusBadge status={item.status} />
                      </span>
                      <span className="case-row__title">{item.title}</span>
                      <span className="case-row__meta">
                        {pluralize(item.alertCount, "alert")} · {item.owner === "Unassigned" ? "Unassigned" : item.owner} · updated{" "}
                        {relativeTime(item.updatedAt, now)}
                      </span>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className="panel tactics-panel" aria-labelledby="tactics-title">
            <div className="panel__head">
              <div>
                <h2 className="panel__title" id="tactics-title">
                  Pressure by tactic
                </h2>
                <p className="panel__sub">MITRE ATT&amp;CK tactics seen across alerts in view.</p>
              </div>
            </div>
            <div className="panel__body">
              {tactics.length === 0 ? (
                <p className="muted-note">No MITRE tactics have been tagged on these alerts yet.</p>
              ) : (
                <ul className="tactic-list">
                  {tactics.map((item, index) => (
                    <li key={item.tactic} className="tactic-row">
                      <div className="tactic-row__head">
                        <span className="tactic-row__name">{item.tactic}</span>
                        <span className="tactic-row__count tnum">{item.count}</span>
                      </div>
                      <div className="tactic-track" aria-hidden="true">
                        <span
                          className="tactic-track__fill"
                          style={{ width: `${(item.count / maxTactic) * 100}%`, opacity: index === 0 ? 0.95 : 0.58 }}
                        />
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </section>
        </aside>
      </div>
    </div>
  );
}
