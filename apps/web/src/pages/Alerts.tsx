import type { AlertStatus } from "@sable/shared";
import {
  ArrowLeft,
  ArrowRight,
  Check,
  ChevronDown,
  ChevronRight,
  ListFilter,
  RefreshCw,
  Search,
  SearchX,
  Sparkles,
  X,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { SeverityBadge, StatusBadge, VerdictPill } from "../components/Badges";
import { EmptyState, Skeleton, Spinner } from "../components/EmptyState";
import { api } from "../lib/api";
import {
  absoluteDateTime,
  cn,
  pluralize,
  relativeTime,
} from "../lib/format";
import { useAsync, useMinuteTick } from "../lib/hooks";
import { useToast } from "../state/ToastContext";
import { useWorkspace } from "../state/WorkspaceContext";

const LIMIT = 12;

const TABS: Array<{ value: string; label: string; facet: "all" | "decision" | "true_positive" | "suspicious" | "benign" | "false_positive" | "untriaged" }> = [
  { value: "all", label: "All alerts", facet: "all" },
  { value: "decision", label: "Needs decision", facet: "decision" },
  { value: "true_positive", label: "True positive", facet: "true_positive" },
  { value: "suspicious", label: "Suspicious", facet: "suspicious" },
  { value: "benign", label: "Benign", facet: "benign" },
  { value: "false_positive", label: "False positive", facet: "false_positive" },
  { value: "untriaged", label: "Untriaged", facet: "untriaged" },
];

const VIEW_VALUES = new Set(TABS.map((tab) => tab.value));
const STATUS_VALUES: AlertStatus[] = ["new", "investigating", "escalated", "resolved", "dismissed"];

function SelectField({
  label,
  value,
  onChange,
  options,
  icon: Icon,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  options: Array<{ value: string; label: string }>;
  icon?: typeof ChevronDown;
}) {
  return (
    <label className="select-field">
      {Icon ? <Icon size={14} className="select-field__icon" aria-hidden="true" /> : null}
      <span className="sr-only">{label}</span>
      <select value={value} onChange={(event) => onChange(event.target.value)} aria-label={label}>
        {options.map((option) => (
          <option key={option.value || "all"} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
      <ChevronDown size={14} className="select-field__chevron" aria-hidden="true" />
    </label>
  );
}

function TableSkeleton() {
  return (
    <div className="table-skeleton" aria-hidden="true">
      {Array.from({ length: 8 }).map((_, index) => (
        <div className="table-skeleton__row" key={index}>
          <Skeleton width={16} height={16} radius={4} />
          <Skeleton width={74} height={14} />
          <div className="table-skeleton__main">
            <Skeleton width={`${48 + ((index * 13) % 38)}%`} height={14} />
            <Skeleton width="34%" height={11} />
          </div>
          <Skeleton width={92} height={14} />
          <Skeleton width={112} height={24} radius={99} />
          <Skeleton width={74} height={14} />
        </div>
      ))}
    </div>
  );
}

export function Alerts() {
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();
  const { push } = useToast();
  const { version, bumpVersion, syncing, runSync } = useWorkspace();
  const now = useMinuteTick(30_000);

  const rawView = searchParams.get("view") ?? "all";
  const view = VIEW_VALUES.has(rawView) ? rawView : "all";
  const severity = searchParams.get("severity") ?? "";
  const status = searchParams.get("status") ?? "";
  const sort = searchParams.get("sort") ?? "newest";
  const q = searchParams.get("q") ?? "";
  const page = Math.max(1, Number(searchParams.get("page") ?? "1") || 1);

  const [queryDraft, setQueryDraft] = useState(q);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [bulkBusy, setBulkBusy] = useState<string | null>(null);
  const [triaging, setTriaging] = useState(false);
  const selectAllRef = useRef<HTMLInputElement>(null);
  // React Router's functional setSearchParams closes over the searchParams of
  // the render that created it. Debounced callbacks can outlive that render, so
  // always build the next URL from the latest committed params.
  const searchParamsRef = useRef(searchParams);
  searchParamsRef.current = searchParams;

  const updateParams = (patch: Record<string, string | null>, resetPage = true) => {
    const next = new URLSearchParams(searchParamsRef.current);
    for (const [key, value] of Object.entries(patch)) {
      if (value === null || value === "") next.delete(key);
      else next.set(key, value);
    }
    if (resetPage) next.delete("page");
    setSearchParams(next, { replace: true });
  };

  useEffect(() => {
    setQueryDraft(q);
  }, [q]);

  useEffect(() => {
    const handle = window.setTimeout(() => {
      const trimmed = queryDraft.trim();
      if (trimmed !== q) updateParams({ q: trimmed || null });
    }, 280);
    return () => window.clearTimeout(handle);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [queryDraft]);

  useEffect(() => {
    setSelected(new Set());
  }, [view, severity, status, sort, q, page]);

  const { data, loading, error, reload } = useAsync(
    (signal) =>
      api.listAlerts(
        {
          view,
          severity: severity || undefined,
          status: status || undefined,
          q: q || undefined,
          sort,
          limit: LIMIT,
          offset: (page - 1) * LIMIT,
        },
        signal,
      ),
    [view, severity, status, sort, q, page, version],
  );

  const items = data?.items ?? [];
  const allSelected = items.length > 0 && items.every((item) => selected.has(item.id));
  const someSelected = items.some((item) => selected.has(item.id));

  useEffect(() => {
    if (selectAllRef.current) selectAllRef.current.indeterminate = someSelected && !allSelected;
  }, [someSelected, allSelected]);

  useEffect(() => {
    if (data && page > 1 && items.length === 0 && data.total > 0) {
      updateParams({ page: null }, false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data, page, items.length]);

  const activeFilterCount = [severity, status, q, sort !== "newest" ? sort : ""].filter(Boolean).length;

  const toggleOne = (id: string) => {
    setSelected((previous) => {
      const next = new Set(previous);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleAll = () => {
    setSelected(allSelected ? new Set() : new Set(items.map((item) => item.id)));
  };

  const clearFilters = () => {
    setQueryDraft("");
    updateParams({ q: null, severity: null, status: null, sort: null });
  };

  const applyBulk = async (nextStatus: AlertStatus, label: string) => {
    const ids = [...selected];
    if (ids.length === 0) return;
    setBulkBusy(label);
    try {
      await Promise.all(ids.map((id) => api.patchAlert(id, { status: nextStatus })));
      push({
        tone: "success",
        title: `${label} ${pluralize(ids.length, "alert")}`,
        message: ids.length === 1 ? `${ids[0]} was updated.` : "The selected alerts were updated and logged.",
      });
      setSelected(new Set());
      reload();
      bumpVersion();
    } catch (err) {
      push({
        tone: "error",
        title: "Couldn't update those alerts",
        message: err instanceof Error ? err.message : "Unknown error",
      });
    } finally {
      setBulkBusy(null);
    }
  };

  const runTriage = async () => {
    if (triaging) return;
    setTriaging(true);
    try {
      const pending = await api.listAlerts({ view: "untriaged", limit: 50, sort: "oldest" });
      if (pending.items.length === 0) {
        push({ tone: "info", title: "Nothing to triage", message: "Every alert already has an AI verdict." });
        return;
      }
      await Promise.all(pending.items.map((item) => api.triageAlert(item.id)));
      push({
        tone: "ai",
        title: `Triaged ${pluralize(pending.items.length, "alert")}`,
        message: "Sable reviewed the remaining untriaged alerts and attached evidence-backed recommendations.",
      });
      reload();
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

  const facets = data?.facets;
  const total = data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / LIMIT));
  const offset = (page - 1) * LIMIT;
  const untriagedCount = facets?.untriaged ?? 0;

  const selectedArray = useMemo(() => [...selected], [selected]);

  return (
    <div className="alerts-page">
      <header className="page-head">
        <div>
          <h1>Alert queue</h1>
          <p className="page-head__sub">
            {facets
              ? activeFilterCount > 0
                ? `${pluralize(total, "alert")} matching · ${pluralize(facets.all, "alert")} in the workspace · ${facets.decision} waiting on a decision`
                : `${pluralize(facets.all, "alert")} in view · ${facets.decision} waiting on a decision`
              : "Loading the alert queue…"}
          </p>
        </div>
        <div className="page-head__actions">
          {loading && data ? <span className="page-head__updating">Refreshing…</span> : null}
          <button
            type="button"
            className="btn btn--secondary"
            onClick={() => void runSync()}
            disabled={syncing}
            title="Sync alerts and agents from Wazuh"
          >
            <RefreshCw size={15} className={cn(syncing && "spin")} aria-hidden="true" />
            {syncing ? "Syncing…" : "Sync Wazuh"}
          </button>
          <button
            type="button"
            className="btn btn--primary"
            onClick={() => void runTriage()}
            disabled={triaging || (facets != null && untriagedCount === 0)}
            title={facets != null && untriagedCount === 0 ? "Every alert already has an AI verdict" : "Triage untriaged alerts with AI"}
          >
            {triaging ? <Spinner size={15} /> : <Sparkles size={15} aria-hidden="true" />}
            {triaging ? "Triaging…" : untriagedCount > 0 ? `Run AI triage (${untriagedCount})` : "Run AI triage"}
          </button>
        </div>
      </header>

      <div className="alerts-tabs" role="tablist" aria-label="Alert views">
        {TABS.map((tab) => (
          <button
            key={tab.value}
            type="button"
            role="tab"
            aria-selected={view === tab.value}
            className={cn("alerts-tab", view === tab.value && "is-active")}
            onClick={() => updateParams({ view: tab.value === "all" ? null : tab.value })}
          >
            {tab.label}
            <span className="alerts-tab__count tnum">{facets ? facets[tab.facet] : "–"}</span>
          </button>
        ))}
      </div>

      <section className="panel alerts-panel" aria-label="Alerts">
        <div className="alerts-toolbar">
          <div className="search-field">
            <Search size={15} className="search-field__icon" aria-hidden="true" />
            <input
              type="search"
              value={queryDraft}
              onChange={(event) => setQueryDraft(event.target.value)}
              placeholder="Search title, host, IP, rule or alert ID…"
              aria-label="Search alerts"
              spellCheck={false}
              autoComplete="off"
            />
            {queryDraft ? (
              <button
                type="button"
                className="search-field__clear"
                onClick={() => setQueryDraft("")}
                aria-label="Clear search"
              >
                <X size={14} />
              </button>
            ) : null}
          </div>
          <div className="alerts-toolbar__filters">
            <SelectField
              label="Severity"
              value={severity}
              onChange={(value) => updateParams({ severity: value || null })}
              icon={ListFilter}
              options={[
                { value: "", label: "All severities" },
                { value: "critical", label: "Critical" },
                { value: "high", label: "High" },
                { value: "medium", label: "Medium" },
                { value: "low", label: "Low" },
              ]}
            />
            <SelectField
              label="Status"
              value={status}
              onChange={(value) => updateParams({ status: value || null })}
              options={[
                { value: "", label: "Any status" },
                ...STATUS_VALUES.map((value) => ({ value, label: value.charAt(0).toUpperCase() + value.slice(1) })),
              ]}
            />
            <SelectField
              label="Sort alerts"
              value={sort}
              onChange={(value) => updateParams({ sort: value === "newest" ? null : value })}
              options={[
                { value: "newest", label: "Newest first" },
                { value: "oldest", label: "Oldest first" },
                { value: "severity", label: "Severity" },
                { value: "confidence", label: "AI confidence" },
              ]}
            />
            {activeFilterCount > 0 ? (
              <button type="button" className="btn btn--ghost btn--sm" onClick={clearFilters}>
                Clear filters
                <span className="filter-count">{activeFilterCount}</span>
              </button>
            ) : null}
          </div>
        </div>

        {selected.size > 0 ? (
          <div className="bulk-bar" role="region" aria-label="Bulk actions">
            <span className="bulk-bar__count">
              <span className="bulk-bar__check">
                <Check size={13} aria-hidden="true" />
              </span>
              {selected.size} selected
            </span>
            <div className="bulk-bar__actions">
              <button
                type="button"
                className="btn btn--secondary btn--sm"
                disabled={bulkBusy != null}
                onClick={() => void applyBulk("investigating", "Moved to investigating:")}
              >
                {bulkBusy === "Moved to investigating:" ? <Spinner size={14} /> : null}
                Mark investigating
              </button>
              <button
                type="button"
                className="btn btn--secondary btn--sm"
                disabled={bulkBusy != null}
                onClick={() => void applyBulk("resolved", "Resolved")}
              >
                Resolve
              </button>
              <button
                type="button"
                className="btn btn--ghost btn--sm"
                disabled={bulkBusy != null}
                onClick={() => void applyBulk("dismissed", "Dismissed")}
              >
                Dismiss
              </button>
              <button
                type="button"
                className="btn btn--ghost btn--sm"
                onClick={() => setSelected(new Set())}
                disabled={bulkBusy != null}
              >
                Cancel
              </button>
            </div>
          </div>
        ) : null}

        {!data && loading ? <TableSkeleton /> : null}

        {!data && error ? (
          <EmptyState
            icon={SearchX}
            title="The alert queue didn't load"
            text={error}
            action={
              <button type="button" className="btn btn--primary" onClick={reload}>
                Try again
              </button>
            }
          />
        ) : null}

        {data && data.items.length === 0 ? (
          <EmptyState
            icon={SearchX}
            title="No alerts match these filters"
            text={
              q
                ? `Nothing matched “${q}”${activeFilterCount > 1 ? " with the current filters" : ""}. Try a shorter search or clear the filters.`
                : "Try widening the alert view or clearing a filter."
            }
            action={
              activeFilterCount > 0 ? (
                <button type="button" className="btn btn--secondary" onClick={clearFilters}>
                  Clear filters
                </button>
              ) : undefined
            }
          />
        ) : null}

        {data && data.items.length > 0 ? (
          <>
            <div className={cn("table-scroll", loading && "is-refreshing")}>
              <table className="alert-table">
                <caption className="sr-only">Alerts in the current view</caption>
                <thead>
                  <tr>
                    <th scope="col" className="col-check">
                      <input
                        ref={selectAllRef}
                        type="checkbox"
                        checked={allSelected}
                        onChange={toggleAll}
                        aria-label={allSelected ? "Deselect all alerts on this page" : "Select all alerts on this page"}
                      />
                    </th>
                    <th scope="col">Severity</th>
                    <th scope="col">Alert</th>
                    <th scope="col" className="col-agent">
                      Agent
                    </th>
                    <th scope="col">AI verdict</th>
                    <th scope="col">Status</th>
                    <th scope="col">Received</th>
                    <th scope="col" className="col-chevron">
                      <span className="sr-only">Open</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((alert) => {
                    const isSelected = selected.has(alert.id);
                    return (
                      <tr
                        key={alert.id}
                        className={cn("alert-row", isSelected && "is-selected")}
                        tabIndex={0}
                        onClick={() => navigate(`/alerts/${alert.id}`)}
                        onKeyDown={(event) => {
                          if (event.target !== event.currentTarget) return;
                          if (event.key === "Enter" || event.key === " ") {
                            event.preventDefault();
                            navigate(`/alerts/${alert.id}`);
                          }
                        }}
                      >
                        <td className="col-check" onClick={(event) => event.stopPropagation()}>
                          <input
                            type="checkbox"
                            checked={isSelected}
                            onChange={() => toggleOne(alert.id)}
                            aria-label={`Select ${alert.id}`}
                          />
                        </td>
                        <td className="col-sev">
                          <SeverityBadge severity={alert.severity} />
                        </td>
                        <td className="col-alert">
                          <Link
                            to={`/alerts/${alert.id}`}
                            className="alert-row__title"
                            onClick={(event) => event.stopPropagation()}
                            tabIndex={-1}
                          >
                            {alert.title}
                          </Link>
                          <span className="alert-row__meta">
                            <span className="mono">Rule {alert.ruleId}</span>
                            <i aria-hidden="true">·</i>
                            <span>{alert.ruleGroups[alert.ruleGroups.length - 1] ?? "wazuh"}</span>
                            {alert.caseId ? (
                              <>
                                <i aria-hidden="true">·</i>
                                <span className="row-case">{alert.caseId}</span>
                              </>
                            ) : null}
                            {alert.pendingActions > 0 ? (
                              <>
                                <i aria-hidden="true">·</i>
                                <span className="row-pending">
                                  {alert.pendingActions} {alert.pendingActions === 1 ? "action" : "actions"} pending
                                </span>
                              </>
                            ) : null}
                          </span>
                        </td>
                        <td className="col-agent">
                          <span className="alert-row__agent">{alert.agentName}</span>
                          <span className="alert-row__ip mono">{alert.agentIp}</span>
                        </td>
                        <td className="col-verdict">
                          <VerdictPill verdict={alert.verdict} confidence={alert.confidence} />
                        </td>
                        <td className="col-status">
                          <StatusBadge status={alert.status} />
                        </td>
                        <td className="col-time" title={absoluteDateTime(alert.timestamp)}>
                          <span>{relativeTime(alert.timestamp, now)}</span>
                          <span className="mono">{alert.id}</span>
                        </td>
                        <td className="col-chevron" aria-hidden="true">
                          <ChevronRight size={16} />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <div className="pager">
              <p className="pager__info tnum">
                Showing {offset + 1}–{Math.min(offset + LIMIT, total)} of {total}
              </p>
              <div className="pager__controls">
                <button
                  type="button"
                  className="btn btn--secondary btn--sm"
                  disabled={page <= 1 || loading}
                  onClick={() => updateParams({ page: page - 1 <= 1 ? null : String(page - 1) }, false)}
                >
                  <ArrowLeft size={14} aria-hidden="true" />
                  Previous
                </button>
                <span className="pager__page tnum">
                  Page {Math.min(page, totalPages)} of {totalPages}
                </span>
                <button
                  type="button"
                  className="btn btn--secondary btn--sm"
                  disabled={page >= totalPages || loading}
                  onClick={() => updateParams({ page: String(page + 1) }, false)}
                >
                  Next
                  <ArrowRight size={14} aria-hidden="true" />
                </button>
              </div>
            </div>
          </>
        ) : null}
      </section>
    </div>
  );
}
