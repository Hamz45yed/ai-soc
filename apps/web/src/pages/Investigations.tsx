import {
  ChevronRight,
  FolderKanban,
  FolderSearch,
  ShieldCheck,
} from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { SeverityBadge, StatusBadge, VerdictPill } from "../components/Badges";
import { EmptyState, Skeleton } from "../components/EmptyState";
import { api } from "../lib/api";
import { cn, pluralize, relativeTime } from "../lib/format";
import { useAsync, useMinuteTick } from "../lib/hooks";
import { useWorkspace } from "../state/WorkspaceContext";

type Filter = "active" | "closed" | "all";

export function Investigations() {
  const { version } = useWorkspace();
  const now = useMinuteTick(30_000);
  const [filter, setFilter] = useState<Filter>("active");
  const { data, loading, error, reload } = useAsync((signal) => api.listInvestigations(signal), [version]);

  const cases = useMemo(() => data ?? [], [data]);
  const active = cases.filter((item) => item.status !== "closed");
  const closed = cases.filter((item) => item.status === "closed");
  const visible = filter === "active" ? active : filter === "closed" ? closed : cases;

  return (
    <div className="cases-page">
      <header className="page-head">
        <div>
          <h1>Investigations</h1>
          <p className="page-head__sub">
            {data
              ? `${pluralize(active.length, "active investigation")} · ${closed.length} closed. Each case groups related alerts with a shared brief.`
              : "Loading investigations…"}
          </p>
        </div>
        <div className="page-head__actions">
          <div className="segmented" role="group" aria-label="Filter investigations">
            {(
              [
                ["active", "Active", active.length],
                ["closed", "Closed", closed.length],
                ["all", "All", cases.length],
              ] as Array<[Filter, string, number]>
            ).map(([value, label, count]) => (
              <button
                key={value}
                type="button"
                className={cn("segmented__btn", filter === value && "is-active")}
                aria-pressed={filter === value}
                onClick={() => setFilter(value)}
              >
                {label} <span className="tnum segmented__count">{count}</span>
              </button>
            ))}
          </div>
        </div>
      </header>

      <section className="panel cases-panel" aria-label="Investigations">
        {!data && loading ? (
          <div className="cases-skeleton" aria-hidden="true">
            {[0, 1, 2].map((index) => (
              <div key={index} className="cases-skeleton__row">
                <Skeleton width={150} height={14} />
                <Skeleton width={`${46 + index * 9}%`} height={20} />
                <Skeleton width="82%" height={13} />
                <Skeleton width="64%" height={13} />
              </div>
            ))}
          </div>
        ) : null}

        {!data && error ? (
          <EmptyState
            icon={FolderSearch}
            title="Investigations didn't load"
            text={error}
            action={
              <button type="button" className="btn btn--primary" onClick={reload}>
                Try again
              </button>
            }
          />
        ) : null}

        {data && visible.length === 0 ? (
          <EmptyState
            icon={filter === "closed" ? ShieldCheck : FolderKanban}
            title={filter === "closed" ? "No closed investigations yet" : "No active investigations"}
            text={
              filter === "closed"
                ? "Cases you close will be kept here with their brief and linked alerts."
                : "Open an investigation from any alert to group related signals and draft a shared brief."
            }
            action={
              <Link to="/alerts?view=decision" className="btn btn--secondary">
                Go to the alert queue
              </Link>
            }
          />
        ) : null}

        {data && visible.length > 0 ? (
          <ul className="investigation-list">
            {visible.map((item) => (
              <li key={item.id}>
                <Link to={`/investigations/${item.id}`} className="investigation-row">
                  <span className="investigation-row__main">
                    <span className="investigation-row__top">
                      <span className="mono investigation-row__id">{item.id}</span>
                      <SeverityBadge severity={item.severity} />
                      <VerdictPill verdict={item.verdict} confidence={item.confidence} size="sm" />
                    </span>
                    <span className="investigation-row__title">{item.title}</span>
                    <span className="investigation-row__summary">{item.summary}</span>
                    <span className="investigation-row__meta">
                      {pluralize(item.alertCount, "linked alert")}
                      <i aria-hidden="true">·</i>
                      <span>Owner: {item.owner}</span>
                      {item.mitre.length > 0 ? (
                        <>
                          <i aria-hidden="true">·</i>
                          <span>{item.mitre.length} MITRE {item.mitre.length === 1 ? "technique" : "techniques"}</span>
                        </>
                      ) : null}
                    </span>
                  </span>
                  <span className="investigation-row__side">
                    <StatusBadge status={item.status} />
                    <span className="investigation-row__updated">Updated {relativeTime(item.updatedAt, now)}</span>
                    <ChevronRight size={17} className="investigation-row__chev" aria-hidden="true" />
                  </span>
                </Link>
              </li>
            ))}
          </ul>
        ) : null}
      </section>
    </div>
  );
}
