import type { MeResponse } from "@sable/shared";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { api } from "../lib/api";

interface AuthContextValue {
  loading: boolean;
  setupRequired: boolean;
  user: MeResponse | null;
  login: (username: string, password: string) => Promise<void>;
  setup: (name: string, username: string, password: string, setupCode: string) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<{
    loading: boolean;
    setupRequired: boolean;
    user: MeResponse | null;
  }>({ loading: true, setupRequired: false, user: null });

  const refresh = useCallback(async () => {
    try {
      const status = await api.authStatus();
      setState({ loading: false, setupRequired: status.setupRequired, user: status.user });
    } catch {
      setState({ loading: false, setupRequired: false, user: null });
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    const onUnauthorized = () => setState((previous) => ({ ...previous, user: null }));
    window.addEventListener("sable:unauthorized", onUnauthorized);
    return () => window.removeEventListener("sable:unauthorized", onUnauthorized);
  }, []);

  const login = useCallback(async (username: string, password: string) => {
    const response = await api.login({ username, password });
    setState({ loading: false, setupRequired: false, user: response.user });
  }, []);

  const setup = useCallback(async (name: string, username: string, password: string, setupCode: string) => {
    const response = await api.setup({ name, username, password, setupCode });
    setState({ loading: false, setupRequired: false, user: response.user });
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.logout();
    } finally {
      setState({ loading: false, setupRequired: false, user: null });
    }
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({ ...state, login, setup, logout }),
    [state, login, setup, logout],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) throw new Error("useAuth must be used inside AuthProvider");
  return context;
}
