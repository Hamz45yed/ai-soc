import type { MeResponse, SyncResponse, WazuhStatusResponse } from "@sable/shared";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { api } from "../lib/api";
import { useToast } from "./ToastContext";

interface WorkspaceContextValue {
  me: MeResponse;
  status: WazuhStatusResponse | null;
  statusLoading: boolean;
  syncing: boolean;
  /** Bumps whenever data changes elsewhere so pages and the sidebar refetch. */
  version: number;
  refreshStatus: () => Promise<void>;
  runSync: () => Promise<SyncResponse | null>;
  bumpVersion: () => void;
}

const DEFAULT_ME: MeResponse = {
  name: "Maya Chen",
  initials: "MC",
  role: "Tier 2 SOC Analyst",
};

const WorkspaceContext = createContext<WorkspaceContextValue | null>(null);

export function WorkspaceProvider({ children }: { children: ReactNode }) {
  const { push } = useToast();
  const [me, setMe] = useState<MeResponse>(DEFAULT_ME);
  const [status, setStatus] = useState<WazuhStatusResponse | null>(null);
  const [statusLoading, setStatusLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [version, setVersion] = useState(0);
  const syncingRef = useRef(false);

  const refreshStatus = useCallback(async () => {
    try {
      const next = await api.wazuhStatus();
      setStatus(next);
    } catch {
      // Keep the last known status; pages surface API failures on their own.
    } finally {
      setStatusLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    api
      .me(controller.signal)
      .then((data) => setMe(data))
      .catch(() => undefined);
    refreshStatus();
    return () => controller.abort();
  }, [refreshStatus]);

  // Keep Wazuh presence fresh while the tab is open.
  useEffect(() => {
    const id = window.setInterval(() => {
      if (document.visibilityState === "visible") refreshStatus();
    }, 60_000);
    return () => window.clearInterval(id);
  }, [refreshStatus]);

  const bumpVersion = useCallback(() => setVersion((value) => value + 1), []);

  const runSync = useCallback(async (): Promise<SyncResponse | null> => {
    if (syncingRef.current) return null;
    syncingRef.current = true;
    setSyncing(true);
    try {
      const result = await api.syncWazuh();
      push({
        tone: "success",
        title: result.mode === "demo" ? "Demo feed synced" : "Wazuh synced",
        message: result.message,
      });
      await refreshStatus();
      setVersion((value) => value + 1);
      return result;
    } catch (error) {
      push({
        tone: "error",
        title: "Sync failed",
        message: error instanceof Error ? error.message : "Could not reach Wazuh.",
      });
      await refreshStatus();
      return null;
    } finally {
      syncingRef.current = false;
      setSyncing(false);
    }
  }, [push, refreshStatus]);

  const value = useMemo<WorkspaceContextValue>(
    () => ({ me, status, statusLoading, syncing, version, refreshStatus, runSync, bumpVersion }),
    [me, status, statusLoading, syncing, version, refreshStatus, runSync, bumpVersion],
  );

  return <WorkspaceContext.Provider value={value}>{children}</WorkspaceContext.Provider>;
}

export function useWorkspace(): WorkspaceContextValue {
  const context = useContext(WorkspaceContext);
  if (!context) throw new Error("useWorkspace must be used inside WorkspaceProvider");
  return context;
}
