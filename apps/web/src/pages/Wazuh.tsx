import type { IntegrationCheck, SyncRun } from "@sable/shared";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  CircleSlash,
  Cpu,
  Database,
  FlaskConical,
  History,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  Users,
  X,
} from "lucide-react";
import { useState, type ComponentType } from "react";
import { SeverityBadge, StatusBadge } from "../components/Badges";
import { EmptyState, Skeleton, Spinner } from "../components/EmptyState";
import { api } from "../lib/api";
import {
  absoluteDateTime,
  cn,
  formatDuration,
  pluralize,
  relativeTime,
} from "../lib/format";
import { useAsync, useDebounced, useMinuteTick } from "../lib/hooks";
import { useWorkspace } from "../state/WorkspaceContext";

type AgentFilter = "all" | "connected" | "disconnected" | "pending";

const CHECK_STATE_LABEL: Record<IntegrationCheck["state"], string> = {
  connected: "Connected",
  demo: "Demo",
  not_configured: "Not configured",
  error: "Needs attention",
};

function CheckTile({
  icon: Icon,
  check,
  stateLabel,
}: {
  icon: ComponentType<{ size?: number }>;
  check: IntegrationCheck;
  stateLabel?: string;
}) {
  const StateIcon =
    check.state === "connected"
      ? CheckCircle2
      : check.state === "error"
        ? AlertTriangle
        : check.state === "demo"
          ? FlaskConical
          : CircleSlash;
  return (
    <article className={cn("check-tile", `check-tile--${check.state}`)}>
      <div className="check-tile__top">
        <span className="check-tile__icon" aria-hidden="true">
          <Icon size={18} />
        </span>
        <span className={cn("check-state", `check-state--${check.state}`)}>
          <StateIcon size={13} aria-hidden="true" />
          {stateLabel ?? CHECK_STATE_LABEL[check.state]}
        </span>
      </div>
      <h2 className="check-tile__label">{check.label}</h2>
      <p className="check-tile__detail">{check.detail}</p>
      {check.endpoint ? <p className="check-tile__endpoint mono">{check.endpoint}</p> : null}
    </article>
  );
}

function AgentRowSkeleton() {
  return (
    <tr aria-hidden="true">
      <td>
        <Skeleton width={88} height={14} />
      </td>
      <td>
        <Skeleton width={120} height={14} />
      </td>
      <td>
        <Skeleton width={92} height={14} />
      </td>
      <td>
        <Skeleton width={130} height={14} />
      </td>
      <td>
        <Skeleton width={56} height={14} />
      </td>
      <td>
        <Skeleton width={110} height={14} />
      </td>
      <td>
        <Skeleton width={64} height={14} />
      </td>
    </tr>
  );
}

export function Wazuh() {
  const { version, syncing, runSync, statusLoading } = useWorkspace();
  const now = useMinuteTick(30_000);
  const [agentFilter, setAgentFilter] = useState<AgentFilter>("all");
  const [agentQuery, setAgentQuery] = useState("");
  const debouncedQuery = useDebounced(agentQuery.trim(), 200);

  const statusRes = useAsync((signal) => api.wazuhStatus(signal), [version]);
  const agentsRes = useAsync(
    (signal) =>
      api.agents(
        {
          q: debouncedQuery || undefined,
          status: agentFilter === "all" ? undefined : agentFilter,
        },
        signal,
      ),
    [debouncedQuery, agentFilter, version],
  );

  const status = statusRes.data;

  if (!status && (statusRes.loading || statusLoading)) {
    return (
      <div className="wazuh-page">
        <header className="page-head">
          <div>
            <h1>Wazuh integration</h1>
            <p className="page-head__sub">Checking the telemetry source, agent fleet and sync history…</p>
          </div>
        </header>
        <div className="checks-grid" aria-hidden="true">
          {[0, 1, 2, 3].map((index) => (
            <div key={index} className="check-tile">
              <Skeleton width={32} height={32} radius={9} />
              <Skeleton width={110} height={15} className="skeleton-gap" />
              <Skeleton width="92%" height={12} className="skeleton-gap" />
              <Skeleton width="64%" height={12} className="skeleton-gap" />
            </div>
          ))}
        </div>
        <div className="panel">
          <div className="panel__body">
            <Skeleton width="100%" height={280} radius={12} />
          </div>
        </div>
      </div>
    );
  }

  if (!status) {
    return (
      <div className="wazuh-page">
        <header className="page-head">
          <div>
            <h1>Wazuh integration</h1>
            <p className="page-head__sub">Telemetry source, agent fleet and sync history.</p>
          </div>
        </header>
        <div className="panel">
          <EmptyState
            icon={AlertTriangle}
            title="Integration status didn't load"
            text={statusRes.error ?? "The status endpoint did not respond."}
            action={
              <button type="button" className="btn btn--primary" onClick={statusRes.reload}>
                Try again
              </button>
            }
          />
        </div>
      </div>
    );
  }

  const demo = status.mode === "demo";
  const checksHealthy = status.manager.state === "connected" && status.indexer.state === "connected";
  const lastSync = status.lastSync;
  const agentCounts = agentsRes.data?.counts ?? {
    all: status.counts.agentsConnected + status.counts.agentsDisconnected + status.counts.agentsPending,
    connected: status.counts.agentsConnected,
    disconnected: status.counts.agentsDisconnected,
    pending: status.counts.agentsPending,
  };
  const agents = agentsRes.data?.items ?? [];

  const aiCheck: IntegrationCheck = {
    state: status.ai.live ? "connected" : "demo",
    label: "AI engine",
    detail: status.ai.live
      ? `${status.ai.provider} · ${status.ai.model}. Remote triage and copilot answers are active.`
      : `${status.ai.model}. No model API key is configured, so triage and copilot answers use the deterministic local engine.`,
    endpoint: null,
  };

  const runSyncNow = async () => {
    await runSync();
  };

  return (
    <div className="wazuh-page">
      <header className="page-head">
        <div>
          <h1>Wazuh integration</h1>
          <p className="page-head__sub">
            {demo
              ? "Synthetic demo feed · alerts and agents are bundled for exploration."
              : "Live adapter · alerts come from the Indexer, agents from the Manager."}
          </p>
        </div>
        <div className="page-head__actions">
          {syncing ? <span className="page-head__updating">Syncing…</span> : null}
          <button
            type="button"
            className="btn btn--primary"
            onClick={() => void runSyncNow()}
            disabled={syncing}
          >
            {syncing ? <Spinner size={15} /> : <RefreshCw size={15} aria-hidden="true" />}
            {syncing ? "Syncing…" : "Sync now"}
          </button>
        </div>
      </header>

      {demo ? (
        <div className="banner banner--demo" role="note">
          <span className="banner__icon" aria-hidden="true">
            <FlaskConical size={18} />
          </span>
          <div className="banner__text">
            <strong>You're viewing the synthetic demo feed</strong>
            <p>
              Every alert, host and address here is invented for the walkthrough. To connect a real Wazuh deployment,
              copy <code>.env.example</code> to <code>.env</code>, fill in the <code>WAZUH_*</code> variables and restart
              the API. <code>README.md</code> walks through each one.
            </p>
          </div>
        </div>
      ) : checksHealthy ? (
        <div className="banner banner--live" role="note">
          <span className="banner__icon" aria-hidden="true">
            <ShieldCheck size={18} />
          </span>
          <div className="banner__text">
            <strong>Live Wazuh adapter is active</strong>
            <p>
              Sable is reading alerts from the Indexer and agents from the Manager. Approved block actions are
              dispatched through Wazuh active response when configured; everything else stays a manual step.
            </p>
          </div>
        </div>
      ) : (
        <div className="banner banner--error" role="alert">
          <span className="banner__icon" aria-hidden="true">
            <AlertTriangle size={18} />
          </span>
          <div className="banner__text">
            <strong>Live mode is on, but a Wazuh endpoint needs attention</strong>
            <p>Check the tiles below, then confirm the credentials and network reachability and sync again.</p>
          </div>
        </div>
      )}

      <section className="checks-grid" aria-label="Integration checks">
        <CheckTile icon={Server} check={status.manager} />
        <CheckTile icon={Database} check={status.indexer} />
        <CheckTile icon={Activity} check={status.activeResponse} />
        <CheckTile icon={Cpu} check={aiCheck} />
      </section>

      <section className="panel fleet-panel" aria-labelledby="fleet-title">
        <div className="panel__head fleet-head">
          <div>
            <h2 className="panel__title" id="fleet-title">
              <Users size={17} aria-hidden="true" />
              Agent fleet
            </h2>
            <p className="panel__sub">
              {agentCounts.connected} connected · {agentCounts.disconnected} disconnected · {agentCounts.pending} pending
            </p>
          </div>
          <div className="search-field search-field--sm fleet-search">
            <Search size={14} className="search-field__icon" aria-hidden="true" />
            <input
              type="search"
              value={agentQuery}
              onChange={(event) => setAgentQuery(event.target.value)}
              placeholder="Search host, IP or group…"
              aria-label="Search agents"
              spellCheck={false}
              autoComplete="off"
            />
            {agentQuery ? (
              <button type="button" className="search-field__clear" onClick={() => setAgentQuery("")} aria-label="Clear agent search">
                <X size={13} />
              </button>
            ) : null}
          </div>
        </div>

        <div className="fleet-tabs" role="group" aria-label="Filter agents by status">
          {(
            [
              ["all", "All", agentCounts.all],
              ["connected", "Connected", agentCounts.connected],
              ["disconnected", "Disconnected", agentCounts.disconnected],
              ["pending", "Pending", agentCounts.pending],
            ] as Array<[AgentFilter, string, number]>
          ).map(([value, label, count]) => (
            <button
              key={value}
              type="button"
              className={cn("fleet-tab", agentFilter === value && "is-active")}
              aria-pressed={agentFilter === value}
              onClick={() => setAgentFilter(value)}
            >
              {label} <span className="tnum">{count}</span>
            </button>
          ))}
        </div>

        <div className="table-scroll">
          <table className="data-table agent-table">
            <caption className="sr-only">Wazuh agents</caption>
            <thead>
              <tr>
                <th scope="col">Status</th>
                <th scope="col">Agent</th>
                <th scope="col">IP address</th>
                <th scope="col">Operating system</th>
                <th scope="col">Version</th>
                <th scope="col">Groups</th>
                <th scope="col">Last seen</th>
              </tr>
            </thead>
            <tbody>
              {agentsRes.loading && !agentsRes.data
                ? [0, 1, 2, 3, 4, 5].map((index) => <AgentRowSkeleton key={index} />)
                : agents.map((agent) => (
                    <tr key={agent.id} className={cn(agent.status === "disconnected" && "is-muted-row")}>
                      <td>
                        <StatusBadge status={agent.status} />
                      </td>
                      <td>
                        <span className="agent-cell">
                          <strong>{agent.name}</strong>
                          <span className="mono">ID {agent.id}</span>
                        </span>
                      </td>
                      <td className="mono agent-ip">{agent.ip}</td>
                      <td>
                        <span className="agent-cell">
                          <span>{agent.os.name}</span>
                          <span className="agent-cell__sub">{agent.os.version || "—"}</span>
                        </span>
                      </td>
                      <td className="mono agent-version">{agent.version}</td>
                      <td>
                        {agent.groups.length ? (
                          <span className="chips">
                            {agent.groups.map((group) => (
                              <span key={group} className="chip">
                                {group}
                              </span>
                            ))}
                          </span>
                        ) : (
                          <span className="muted-note">—</span>
                        )}
                      </td>
                      <td title={agent.lastSeen ? absoluteDateTime(agent.lastSeen) : "Never reported"}>
                        {agent.status === "connected" ? "Just now" : relativeTime(agent.lastSeen, now)}
                      </td>
                    </tr>
                  ))}
            </tbody>
          </table>
        </div>

        {agentsRes.error && !agentsRes.data ? (
          <div className="panel__body">
            <EmptyState
              compact
              icon={AlertTriangle}
              title="Agents didn't load"
              text={agentsRes.error}
              action={
                <button type="button" className="btn btn--secondary btn--sm" onClick={agentsRes.reload}>
                  Try again
                </button>
              }
            />
          </div>
        ) : null}
        {agentsRes.data && agents.length === 0 ? (
          <div className="panel__body">
            <EmptyState
              compact
              icon={Search}
              title="No agents match"
              text="Try a different hostname, IP, group or status filter."
              action={
                <button
                  type="button"
                  className="btn btn--secondary btn--sm"
                  onClick={() => {
                    setAgentQuery("");
                    setAgentFilter("all");
                  }}
                >
                  Clear agent filters
                </button>
              }
            />
          </div>
        ) : null}
      </section>

      <section className="panel history-panel" aria-labelledby="history-title">
        <div className="panel__head">
          <div>
            <h2 className="panel__title" id="history-title">
              <History size={17} aria-hidden="true" />
              Sync history
            </h2>
            <p className="panel__sub">
              Every pull from Wazuh and every demo-feed triage run is recorded. Lookback window:{" "}
              {status.syncLookbackHours}h · limit {status.syncLimit} alerts per live sync.
            </p>
          </div>
          {lastSync ? (
            <span className="count-chip" title={absoluteDateTime(lastSync.startedAt)}>
              Last run {relativeTime(lastSync.finishedAt ?? lastSync.startedAt, now)}
            </span>
          ) : null}
        </div>

        {status.syncRuns.length === 0 ? (
          <div className="panel__body">
            <EmptyState
              compact
              icon={History}
              title="No syncs yet"
              text="Use Sync now to pull alerts and agents, or to triage pending items in the demo feed."
            />
          </div>
        ) : (
          <div className="table-scroll">
            <table className="data-table history-table">
              <caption className="sr-only">Sync history</caption>
              <thead>
                <tr>
                  <th scope="col">When</th>
                  <th scope="col">Mode</th>
                  <th scope="col">Result</th>
                  <th scope="col">New alerts</th>
                  <th scope="col">Agents</th>
                  <th scope="col">Triaged</th>
                  <th scope="col">Duration</th>
                  <th scope="col">Notes</th>
                </tr>
              </thead>
              <tbody>
                {status.syncRuns.map((run: SyncRun) => (
                  <tr key={run.id}>
                    <td title={absoluteDateTime(run.startedAt)} className="nowrap">
                      {relativeTime(run.finishedAt ?? run.startedAt, now)}
                    </td>
                    <td>
                      <span className={cn("pill mode-chip", run.mode === "live" ? "mode-chip--live" : "mode-chip--demo")}>
                        {run.mode === "live" ? "Live" : "Demo"}
                      </span>
                    </td>
                    <td>
                      <span className={cn("run-result", `run-result--${run.status}`)}>
                        {run.status === "running" ? (
                          <Spinner size={13} />
                        ) : run.status === "success" ? (
                          <CheckCircle2 size={14} aria-hidden="true" />
                        ) : (
                          <AlertTriangle size={14} aria-hidden="true" />
                        )}
                        {run.status === "success" ? "Success" : run.status === "running" ? "Running" : "Failed"}
                      </span>
                    </td>
                    <td className="tnum">{run.alertsIngested}</td>
                    <td className="tnum">{run.agentsSynced}</td>
                    <td className="tnum">{run.alertsTriaged}</td>
                    <td className="tnum nowrap">{formatDuration(run.durationMs)}</td>
                    <td className="history-table__message" title={run.message}>
                      {run.message}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <p className="wazuh-footnote">
        Sable is an independent project and is not affiliated with Wazuh, Inc.{" "}
        {status.counts.untriaged > 0
          ? `${pluralize(status.counts.untriaged, "alert")} still ${status.counts.untriaged === 1 ? "needs" : "need"} AI triage.`
          : "Every ingested alert currently has an AI verdict."}
      </p>
    </div>
  );
}
