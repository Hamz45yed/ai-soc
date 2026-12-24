import { FlaskConical, Menu, Radio, RefreshCw, Search } from "lucide-react";
import { useLocation } from "react-router-dom";
import { useEffect, useState } from "react";
import { useWorkspace } from "../../state/WorkspaceContext";
import { cn } from "../../lib/format";

const PAGE_TITLES: Array<[RegExp, string]> = [
  [/^\/$/, "Overview"],
  [/^\/alerts\/[^/]+/, "Alert detail"],
  [/^\/alerts/, "Alert queue"],
  [/^\/investigations\/[^/]+/, "Investigation"],
  [/^\/investigations/, "Investigations"],
  [/^\/copilot/, "Copilot"],
  [/^\/wazuh/, "Wazuh integration"],
];

function pageTitle(pathname: string): string {
  return PAGE_TITLES.find(([pattern]) => pattern.test(pathname))?.[1] ?? "Sable";
}

export function Topbar({ onMenu, onOpenSearch }: { onMenu: () => void; onOpenSearch: () => void }) {
  const { pathname } = useLocation();
  const { me, status, syncing, runSync } = useWorkspace();
  const [shortcut, setShortcut] = useState("Ctrl K");

  useEffect(() => {
    const platform = navigator.platform || navigator.userAgent;
    if (/mac|iphone|ipad/i.test(platform)) setShortcut("⌘K");
  }, []);

  const mode = status?.mode ?? null;
  const modeLabel = mode === "live" ? "Live · Wazuh" : mode === "demo" ? "Demo data" : "Connecting";
  const modeTitle =
    mode === "live"
      ? "Connected to a live Wazuh deployment."
      : "You are viewing Sable's synthetic demo feed. Connect Wazuh with the WAZUH_* environment variables.";

  return (
    <header className="topbar">
      <button type="button" className="icon-btn topbar__menu" onClick={onMenu} aria-label="Open navigation">
        <Menu size={19} />
      </button>
      <span className="topbar__title">{pageTitle(pathname)}</span>

      <div className="topbar__spacer" />

      <button type="button" className="topbar__search" onClick={onOpenSearch} aria-label="Search alerts, cases and pages">
        <Search size={15} aria-hidden="true" />
        <span className="topbar__search-text">Search alerts, cases…</span>
        <kbd>{shortcut}</kbd>
      </button>

      <span
        className={cn("mode-pill", mode === "live" ? "mode-pill--live" : mode === "demo" ? "mode-pill--demo" : "mode-pill--loading")}
        title={modeTitle}
      >
        {mode === "live" ? <Radio size={13} aria-hidden="true" /> : <FlaskConical size={13} aria-hidden="true" />}
        <span>{modeLabel}</span>
      </span>

      <button
        type="button"
        className="topbar__sync"
        onClick={() => void runSync()}
        disabled={syncing}
        aria-label={syncing ? "Syncing with Wazuh" : "Sync with Wazuh"}
        title={syncing ? "Syncing with Wazuh…" : "Sync alerts and agents now"}
      >
        <RefreshCw size={15} className={cn(syncing && "spin")} aria-hidden="true" />
        <span>{syncing ? "Syncing…" : "Sync"}</span>
      </button>

      <span className="avatar topbar__avatar" aria-label={`Signed in as ${me.name}`} title={`${me.name} · ${me.role}`}>
        {me.initials}
      </span>
    </header>
  );
}
