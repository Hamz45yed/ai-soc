import type {
  AlertDetail,
  AlertListResponse,
  AlertStatus,
  AuthStatusResponse,
  ChatResponse,
  DashboardRange,
  DashboardResponse,
  InvestigationDetail,
  InvestigationStatus,
  InvestigationSummary,
  MeResponse,
  Recommendation,
  SearchResponse,
  SyncResponse,
  WazuhAgent,
  WazuhStatusResponse,
} from "@sable/shared";

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, {
      ...init,
      headers: {
        Accept: "application/json",
        ...(init.body ? { "Content-Type": "application/json" } : {}),
        ...(init.headers ?? {}),
      },
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") throw error;
    throw new ApiError(0, "Could not reach the Sable API. Is the backend running?");
  }

  const text = await response.text();
  let payload: unknown = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = null;
    }
  }
  if (!response.ok) {
    const message =
      (payload as { message?: string } | null)?.message ??
      `Request failed with HTTP ${response.status}`;
    if (response.status === 401 && !path.startsWith("/api/auth/") && typeof window !== "undefined") {
      window.dispatchEvent(new Event("sable:unauthorized"));
    }
    throw new ApiError(response.status, message);
  }
  return payload as T;
}

function qs(params: Record<string, string | number | undefined | null>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    search.set(key, String(value));
  }
  const out = search.toString();
  return out ? `?${out}` : "";
}

export interface AlertQuery {
  view?: string;
  severity?: string;
  status?: string;
  verdict?: string;
  q?: string;
  sort?: string;
  limit?: number;
  offset?: number;
}

export interface AgentQuery {
  q?: string;
  status?: string;
}

export interface DecisionResponse {
  alert: AlertDetail;
  recommendation: Recommendation;
  message: string;
}

export const api = {
  authStatus: (signal?: AbortSignal) => request<AuthStatusResponse>("/api/auth/status", { signal }),

  setup: (payload: { name: string; username: string; password: string; setupCode: string }) =>
    request<{ user: MeResponse }>("/api/auth/setup", { method: "POST", body: JSON.stringify(payload) }),

  login: (payload: { username: string; password: string }) =>
    request<{ user: MeResponse }>("/api/auth/login", { method: "POST", body: JSON.stringify(payload) }),

  logout: () => request<{ ok: boolean }>("/api/auth/logout", { method: "POST" }),

  health: (signal?: AbortSignal) =>
    request<{ ok: boolean; mode: "demo" | "live"; time: string }>("/api/health", { signal }),

  dashboard: (range: DashboardRange, signal?: AbortSignal) =>
    request<DashboardResponse>(`/api/dashboard${qs({ range })}`, { signal }),

  listAlerts: (params: AlertQuery = {}, signal?: AbortSignal) =>
    request<AlertListResponse>(`/api/alerts${qs({ ...params })}`, { signal }),

  getAlert: (id: string, signal?: AbortSignal) =>
    request<{ alert: AlertDetail }>(`/api/alerts/${encodeURIComponent(id)}`, { signal }).then((r) => r.alert),

  patchAlert: (id: string, patch: { status?: AlertStatus; assignee?: string | null }) =>
    request<{ alert: AlertDetail }>(`/api/alerts/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    }).then((r) => r.alert),

  triageAlert: (id: string) =>
    request<{ alert: AlertDetail; engine: string }>(`/api/alerts/${encodeURIComponent(id)}/triage`, {
      method: "POST",
    }),

  decide: (alertId: string, recId: string, decision: "approve" | "reject") =>
    request<DecisionResponse>(
      `/api/alerts/${encodeURIComponent(alertId)}/recommendations/${encodeURIComponent(recId)}/decision`,
      { method: "POST", body: JSON.stringify({ decision }) },
    ),

  listInvestigations: (signal?: AbortSignal) =>
    request<{ items: InvestigationSummary[] }>("/api/investigations", { signal }).then((r) => r.items),

  getInvestigation: (id: string, signal?: AbortSignal) =>
    request<{ investigation: InvestigationDetail }>(`/api/investigations/${encodeURIComponent(id)}`, {
      signal,
    }).then((r) => r.investigation),

  createInvestigation: (alertId: string) =>
    request<{ investigation: InvestigationDetail; created: boolean }>("/api/investigations", {
      method: "POST",
      body: JSON.stringify({ alertId }),
    }),

  patchInvestigation: (id: string, patch: { status?: InvestigationStatus; owner?: string }) =>
    request<{ investigation: InvestigationDetail }>(`/api/investigations/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    }).then((r) => r.investigation),

  chat: (
    payload: {
      message: string;
      conversationId?: string | null;
      contextAlertId?: string | null;
      contextInvestigationId?: string | null;
    },
    signal?: AbortSignal,
  ) =>
    request<ChatResponse>("/api/copilot/chat", {
      method: "POST",
      body: JSON.stringify(payload),
      signal,
    }),

  conversations: (id: string, signal?: AbortSignal) =>
    request<{ conversationId: string; messages: ChatResponse["message"][] }>(
      `/api/copilot/conversations/${encodeURIComponent(id)}`,
      { signal },
    ),

  wazuhStatus: (signal?: AbortSignal) =>
    request<WazuhStatusResponse>("/api/integrations/wazuh", { signal }),

  syncWazuh: () => request<SyncResponse>("/api/integrations/wazuh/sync", { method: "POST" }),

  agents: (params: AgentQuery = {}, signal?: AbortSignal) =>
    request<{
      items: WazuhAgent[];
      counts: { all: number; connected: number; disconnected: number; pending: number };
    }>(`/api/integrations/wazuh/agents${qs({ ...params })}`, { signal }),

  search: (q: string, signal?: AbortSignal) =>
    request<SearchResponse>(`/api/search${qs({ q })}`, { signal }),
};
