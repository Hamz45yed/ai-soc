import {
  FolderSearch,
  Inbox,
  LayoutDashboard,
  ListFilter,
  LogOut,
  RadioTower,
  Sparkles,
  X,
} from "lucide-react";
import { NavLink, useNavigate } from "react-router-dom";
import { api } from "../../lib/api";
import { cn } from "../../lib/format";
import { useAsync } from "../../lib/hooks";
import { useAuth } from "../../state/AuthContext";
import { useWorkspace } from "../../state/WorkspaceContext";
import { Mark } from "../Mark";

interface SidebarProps {
  open: boolean;
  onClose: () => void;
}

export function Sidebar({ open, onClose }: SidebarProps) {
  const { me, status, version } = useWorkspace();
  const { logout } = useAuth();
  const navigate = useNavigate();

  const counts = useAsync(
    async (signal) => {
      const [alerts, investigations] = await Promise.all([
        api.listAlerts({ limit: 1 }, signal),
        api.listInvestigations(signal),
      ]);
      return {
        decision: alerts.facets.decision,
        activeCases: investigations.filter((item) => item.status !== "closed").length,
      };
    },
    [version],
  );

  const mode = status?.mode ?? null;
  const navClass = ({ isActive }: { isActive: boolean }) => cn("nav__link", isActive && "is-active");

  return (
    <aside className={cn("sidebar", open && "is-open")} aria-label="Primary navigation">
      <div className="sidebar__brand">
        <NavLink to="/" className="brand" onClick={onClose} aria-label="Sable home">
          <Mark size={28} className="brand__mark" />
          <span className="brand__word">sable</span>
          <span className="brand__tag">AI SOC</span>
        </NavLink>
        <button type="button" className="icon-btn sidebar__close" onClick={onClose} aria-label="Close navigation">
          <X size={18} />
        </button>
      </div>

      <div className="workspace-card" aria-label="Current workspace">
        <span className="workspace-card__avatar" aria-hidden="true">
          M
        </span>
        <div className="workspace-card__text">
          <span className="workspace-card__name">Meridian SOC</span>
          <span className="workspace-card__sub">Production workspace</span>
        </div>
      </div>

      <nav className="nav" onClick={onClose}>
        <p className="nav__label">Workspace</p>
        <NavLink to="/" end className={navClass}>
          <LayoutDashboard size={17} />
          <span>Overview</span>
        </NavLink>
        <NavLink to="/alerts" className={navClass}>
          <Inbox size={17} />
          <span>Alert queue</span>
          <span className="nav__count tnum" aria-label={`${counts.data?.decision ?? 0} waiting on a decision`}>
            {counts.data ? counts.data.decision : "–"}
          </span>
        </NavLink>
        <NavLink to="/investigations" className={navClass}>
          <FolderSearch size={17} />
          <span>Investigations</span>
          <span className="nav__count tnum">{counts.data ? counts.data.activeCases : "–"}</span>
        </NavLink>
        <NavLink to="/copilot" className={navClass}>
          <Sparkles size={17} />
          <span>Copilot</span>
          <span className="nav__ai">AI</span>
        </NavLink>

        <p className="nav__label nav__label--second">Sources</p>
        <NavLink to="/wazuh" className={navClass}>
          <RadioTower size={17} />
          <span>Wazuh</span>
          <span className={cn("nav__source", mode === "live" && "nav__source--live")}>
            <i aria-hidden="true" />
            {mode === "live" ? "Live" : mode === "demo" ? "Demo" : "…"}
          </span>
        </NavLink>
      </nav>

      <div className="sidebar__footer">
        <div className="user-chip">
          <span className="avatar" aria-hidden="true">
            {me.initials}
          </span>
          <div className="user-chip__text">
            <span className="user-chip__name">{me.name}</span>
            <span className="user-chip__role">{me.role}</span>
          </div>
        </div>
        <button
          type="button"
          className="signout-btn"
          onClick={() => void logout().then(() => navigate("/login", { replace: true }))}
        >
          <LogOut size={15} aria-hidden="true" />
          Sign out
        </button>
      </div>
    </aside>
  );
}
