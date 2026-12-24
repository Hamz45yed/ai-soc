import type { AlertSummary, InvestigationSummary } from "@sable/shared";
import {
  CornerDownLeft,
  FolderKanban,
  Inbox,
  LayoutDashboard,
  ListFilter,
  RadioTower,
  Search,
  ShieldAlert,
  Sparkles,
  X,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState, type ComponentType } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../lib/api";
import { cn, SEVERITY_LABEL, VERDICT_LABEL, CASE_STATUS_LABEL } from "../lib/format";
import { useDebounced } from "../lib/hooks";

interface PaletteItem {
  id: string;
  group: "Pages" | "Alerts" | "Investigations";
  label: string;
  sub: string;
  to: string;
  icon: ComponentType<{ size?: number; strokeWidth?: number; className?: string }>;
  tone?: string;
  tag?: string;
}

const QUICK_PAGES: PaletteItem[] = [
  { id: "page-overview", group: "Pages", label: "Overview", sub: "Shift brief, alert volume and posture", to: "/", icon: LayoutDashboard },
  { id: "page-decision", group: "Pages", label: "Needs a decision", sub: "Alerts waiting on your judgment", to: "/alerts?view=decision", icon: ListFilter },
  { id: "page-alerts", group: "Pages", label: "Alert queue", sub: "Every alert in the workspace", to: "/alerts", icon: Inbox },
  { id: "page-cases", group: "Pages", label: "Investigations", sub: "Correlated cases and next steps", to: "/investigations", icon: FolderKanban },
  { id: "page-copilot", group: "Pages", label: "Copilot", sub: "Ask Sable about alerts and cases", to: "/copilot", icon: Sparkles },
  { id: "page-wazuh", group: "Pages", label: "Wazuh", sub: "Integration health, agent fleet and sync history", to: "/wazuh", icon: RadioTower },
];

function alertItem(alert: AlertSummary): PaletteItem {
  return {
    id: `alert-${alert.id}`,
    group: "Alerts",
    label: `${alert.id} — ${alert.title}`,
    sub: `${SEVERITY_LABEL[alert.severity]} · ${alert.agentName} · ${VERDICT_LABEL[alert.verdict]}`,
    to: `/alerts/${alert.id}`,
    icon: ShieldAlert,
    tone: `tone--${alert.severity}`,
  };
}

function caseItem(item: InvestigationSummary): PaletteItem {
  return {
    id: `case-${item.id}`,
    group: "Investigations",
    label: `${item.id} — ${item.title}`,
    sub: `${CASE_STATUS_LABEL[item.status]} · ${item.alertCount} ${item.alertCount === 1 ? "alert" : "alerts"} · ${SEVERITY_LABEL[item.severity]}`,
    to: `/investigations/${item.id}`,
    icon: FolderKanban,
  };
}

export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const navigate = useNavigate();
  const inputRef = useRef<HTMLInputElement>(null);
  const [query, setQuery] = useState("");
  const rawQuery = query.trim();
  const debounced = useDebounced(rawQuery, 160);
  const [results, setResults] = useState<{ query: string; alerts: PaletteItem[]; cases: PaletteItem[] }>({
    query: "",
    alerts: [],
    cases: [],
  });
  const [loading, setLoading] = useState(false);
  const [selected, setSelected] = useState(0);

  useEffect(() => {
    if (!open) return;
    setQuery("");
    setSelected(0);
    const id = window.setTimeout(() => inputRef.current?.focus(), 20);
    return () => window.clearTimeout(id);
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const controller = new AbortController();
    setLoading(true);
    const run = async () => {
      try {
        if (!debounced) {
          const response = await api.listAlerts({ view: "decision", limit: 4, sort: "severity" }, controller.signal);
          setResults({ query: "", alerts: response.items.map(alertItem), cases: [] });
        } else {
          const response = await api.search(debounced, controller.signal);
          setResults({
            query: debounced,
            alerts: response.alerts.map(alertItem),
            cases: response.investigations.map(caseItem),
          });
        }
      } catch (error) {
        if (error instanceof DOMException && error.name === "AbortError") return;
        setResults({ query: debounced, alerts: [], cases: [] });
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    };
    void run();
    return () => controller.abort();
  }, [open, debounced]);

  const pending = rawQuery !== debounced;
  const busy = pending || loading;

  const items = useMemo<PaletteItem[]>(() => {
    const needle = rawQuery.toLowerCase();
    const pages = needle
      ? QUICK_PAGES.filter((page) => `${page.label} ${page.sub}`.toLowerCase().includes(needle))
      : QUICK_PAGES;
    // Only merge server results that belong to the query currently in the box.
    const fresh = results.query === debounced && !pending && !loading;
    return [...pages, ...(fresh ? results.alerts : []), ...(fresh ? results.cases : [])];
  }, [rawQuery, debounced, pending, loading, results]);

  useEffect(() => {
    setSelected(0);
  }, [debounced, open]);

  if (!open) return null;

  const go = (item: PaletteItem | undefined) => {
    if (!item) return;
    navigate(item.to);
    onClose();
  };

  const groups: Array<{ name: PaletteItem["group"]; items: Array<{ item: PaletteItem; index: number }> }> = [];
  items.forEach((item, index) => {
    let group = groups.find((entry) => entry.name === item.group);
    if (!group) {
      group = { name: item.group, items: [] };
      groups.push(group);
    }
    group.items.push({ item, index });
  });

  const handleKeyDown = (event: React.KeyboardEvent) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      if (items.length) setSelected((value) => (value + 1) % items.length);
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      if (items.length) setSelected((value) => (value - 1 + items.length) % items.length);
    } else if (event.key === "Enter") {
      event.preventDefault();
      if (!busy) go(items[selected]);
    } else if (event.key === "Escape") {
      event.preventDefault();
      onClose();
    }
  };

  return (
    <div
      className="palette-overlay"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div className="palette" role="dialog" aria-modal="true" aria-label="Search Sable" onKeyDown={handleKeyDown}>
        <div className="palette__input-row">
          <Search size={18} aria-hidden="true" />
          <input
            ref={inputRef}
            className="palette__input"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Search alerts, cases or jump to a page…"
            aria-label="Search alerts, cases and pages"
            aria-controls="palette-results"
            aria-activedescendant={items[selected] ? `palette-${items[selected].id}` : undefined}
            autoFocus
            autoComplete="off"
            spellCheck={false}
          />
          <button type="button" className="palette__close" onClick={onClose} aria-label="Close search">
            <X size={16} />
          </button>
        </div>

        <div className="palette__results" id="palette-results" role="listbox">
          {busy && items.length === 0 ? (
            <div className="palette__state">Searching the workspace…</div>
          ) : null}
          {!busy && items.length === 0 ? (
            <div className="palette__state">
              <strong>No matches for “{rawQuery}”</strong>
              <span>Try an alert ID, a hostname, a technique or “jumphost”.</span>
            </div>
          ) : null}
          {groups.map((group) => (
            <div className="palette__group" key={group.name}>
              <p className="palette__group-label">
                {group.name}
                {group.name === "Alerts" && !debounced ? <span>waiting on you</span> : null}
              </p>
              {group.items.map(({ item, index }) => {
                const Icon = item.icon;
                return (
                  <button
                    key={item.id}
                    id={`palette-${item.id}`}
                    type="button"
                    role="option"
                    aria-selected={selected === index}
                    className={cn("palette__item", selected === index && "is-selected")}
                    onMouseMove={() => setSelected(index)}
                    onClick={() => go(item)}
                  >
                    <span className={cn("palette__icon", item.tone)}>
                      <Icon size={16} />
                    </span>
                    <span className="palette__text">
                      <span className="palette__label">{item.label}</span>
                      <span className="palette__sub">{item.sub}</span>
                    </span>
                    {selected === index ? (
                      <span className="palette__enter" aria-hidden="true">
                        <CornerDownLeft size={13} /> open
                      </span>
                    ) : null}
                  </button>
                );
              })}
            </div>
          ))}
        </div>

        <div className="palette__footer" aria-hidden="true">
          <span>
            <kbd>↑</kbd>
            <kbd>↓</kbd> navigate
          </span>
          <span>
            <kbd>↵</kbd> open
          </span>
          <span>
            <kbd>esc</kbd> close
          </span>
        </div>
      </div>
    </div>
  );
}
