import type {
  AIBriefResponse,
  AlertItem,
  AlertRule,
  Asset,
  AuditLog,
  AuthUser,
  HealthReady,
  IngestedLog,
  Network,
  NetworkAssessment,
  RoleItem,
  ScanHistoryItem,
  ScanJob,
  ScannerEngine,
  SecurityEvent,
  TokenResponse,
  AutoScanConfig,
  UserItem,
  UserPresenceItem,
} from "../types/api";

const API_BASE = "/api/v1";

// Strictly in-memory access token (never localStorage)
let accessToken: string | null = null;
let refreshPromise: Promise<string | null> | null = null;

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function parseErrorMessage(res: Response): Promise<string> {
  try {
    const data = await res.json();
    if (typeof data?.detail === "string") return data.detail;
    if (Array.isArray(data?.detail)) {
      return data.detail
        .map((d: { loc?: string[]; msg?: string }) =>
          d.loc && d.loc.length > 0 ? `${d.loc[d.loc.length - 1]}: ${d.msg}` : d.msg
        )
        .join(", ");
    }
    return `HTTP ${res.status}`;
  } catch {
    return `HTTP ${res.status} ${res.statusText}`;
  }
}

export async function refreshAccessToken(): Promise<string | null> {
  if (refreshPromise) return refreshPromise;
  refreshPromise = (async () => {
    try {
      const res = await fetch(`${API_BASE}/auth/refresh`, {
        method: "POST",
        credentials: "include",
      });
      if (!res.ok) {
        accessToken = null;
        return null;
      }
      const data = (await res.json()) as TokenResponse;
      accessToken = data.access_token;
      return accessToken;
    } catch {
      accessToken = null;
      return null;
    } finally {
      refreshPromise = null;
    }
  })();
  return refreshPromise;
}

async function request<T>(
  path: string,
  options: RequestInit = {},
  retryOn401 = true
): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (!headers.has("Content-Type") && options.body) {
    headers.set("Content-Type", "application/json");
  }
  if (accessToken) {
    headers.set("Authorization", `Bearer ${accessToken}`);
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
    credentials: "include",
  });

  if (res.status === 401 && retryOn401 && !path.startsWith("/auth/login")) {
    const newToken = await refreshAccessToken();
    if (newToken) {
      return request<T>(path, options, false);
    }
  }

  if (!res.ok) {
    throw new ApiError(res.status, await parseErrorMessage(res));
  }

  if (res.status === 204) {
    return undefined as unknown as T;
  }

  return (await res.json()) as T;
}

function unwrapList<T>(data: unknown): T[] {
  if (Array.isArray(data)) return data as T[];
  if (data && typeof data === "object" && "items" in data && Array.isArray((data as { items: unknown }).items)) {
    return (data as { items: T[] }).items;
  }
  return [];
}

export const api = {
  getReady: () => request<HealthReady>("/ready", { method: "GET" }, false),

  login: async (email: string, password: string): Promise<TokenResponse> => {
    const data = await request<TokenResponse>(
      "/auth/login",
      {
        method: "POST",
        body: JSON.stringify({ email, password }),
      },
      false
    );
    accessToken = data.access_token;
    return data;
  },

  logout: async (): Promise<void> => {
    try {
      await request<void>("/auth/logout", { method: "POST" }, false);
    } finally {
      accessToken = null;
    }
  },

  me: () => request<AuthUser>("/auth/me"),

  listNetworks: async (): Promise<Network[]> => unwrapList<Network>(await request<unknown>("/networks")),
  createNetwork: (payload: { name: string; cidr: string; description?: string }) =>
    request<Network>("/networks", { method: "POST", body: JSON.stringify(payload) }),

  listAssets: async (networkId: string, q?: string): Promise<Asset[]> => {
    const params = new URLSearchParams({ limit: "200" });
    if (q && q.trim()) params.set("q", q.trim());
    return unwrapList<Asset>(await request<unknown>(`/networks/${networkId}/assets?${params.toString()}`));
  },

  createAsset: (
    networkId: string,
    payload: { ip_address: string; hostname?: string; mac_address?: string; status?: string }
  ) =>
    request<Asset>(`/networks/${networkId}/assets`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  deleteAsset: (assetId: string) =>
    request<void>(`/assets/${assetId}`, { method: "DELETE" }),

  updateAsset: (assetId: string, payload: { hostname?: string | null; status?: string }) =>
    request<Asset>(`/assets/${assetId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  listEngines: async (): Promise<ScannerEngine[]> =>
    unwrapList<ScannerEngine>(await request<unknown>("/scans/engines")),

  listScans: async (networkId: string): Promise<ScanJob[]> =>
    unwrapList<ScanJob>(await request<unknown>(`/networks/${networkId}/scans`)),

  createScan: (networkId: string, payload: { scan_type: string; ports: number[]; port_profile?: string }) =>
    request<ScanJob>(`/networks/${networkId}/scans`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  cancelScan: (scanId: string) =>
    request<ScanJob>(`/scans/${scanId}/cancel`, { method: "POST" }),

  listAllScans: async (): Promise<ScanHistoryItem[]> =>
    unwrapList<ScanHistoryItem>(await request<unknown>("/scans?limit=200")),

  deleteScan: (scanId: string) =>
    request<void>(`/scans/${scanId}`, { method: "DELETE" }),

  clearScanHistory: (statusFilter?: string) => {
    const qs = statusFilter ? `?status=${encodeURIComponent(statusFilter)}` : "";
    return request<{ deleted: number }>(`/scans${qs}`, { method: "DELETE" });
  },

  listEvents: async (params: { network_id?: string; severity?: string; limit?: number } = {}): Promise<SecurityEvent[]> => {
    const qs = new URLSearchParams();
    if (params.network_id) qs.set("network_id", params.network_id);
    if (params.severity && params.severity !== "all") qs.set("severity", params.severity);
    qs.set("limit", String(params.limit ?? 150));
    return unwrapList<SecurityEvent>(await request<unknown>(`/events?${qs.toString()}`));
  },

  acknowledgeEvent: (eventId: string) =>
    request<SecurityEvent>(`/events/${eventId}/acknowledge`, { method: "POST" }),

  listAlerts: async (params: { status?: string; severity?: string; network_id?: string } = {}): Promise<AlertItem[]> => {
    const qs = new URLSearchParams();
    if (params.status && params.status !== "all") qs.set("status", params.status);
    if (params.severity && params.severity !== "all") qs.set("severity", params.severity);
    if (params.network_id) qs.set("network_id", params.network_id);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return unwrapList<AlertItem>(await request<unknown>(`/alerts${suffix}`));
  },

  acknowledgeAlert: (alertId: string) =>
    request<AlertItem>(`/alerts/${alertId}/acknowledge`, { method: "POST" }),

  resolveAlert: (alertId: string, resolution_note: string) =>
    request<AlertItem>(`/alerts/${alertId}/resolve`, {
      method: "POST",
      body: JSON.stringify({ resolution_note: resolution_note || null }),
    }),

  listAlertRules: async (): Promise<AlertRule[]> =>
    unwrapList<AlertRule>(await request<unknown>("/alerts/rules")),

  createAlertRule: (payload: {
    name: string;
    description?: string;
    event_type: string;
    min_severity: string;
    alert_severity: string;
    notification_channel: string;
    webhook_url?: string | null;
  }) =>
    request<AlertRule>("/alerts/rules", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  deleteAlertRule: (ruleId: string) =>
    request<void>(`/alerts/rules/${ruleId}`, { method: "DELETE" }),

  listUsers: async (): Promise<UserItem[]> => unwrapList<UserItem>(await request<unknown>("/users")),
  listRoles: async (): Promise<RoleItem[]> => unwrapList<RoleItem>(await request<unknown>("/roles")),
  createUser: (payload: {
    email: string;
    display_name: string;
    password: string;
    role: string;
  }) =>
    request<UserItem>("/users", { method: "POST", body: JSON.stringify(payload) }),

  updateUser: (userId: string, payload: { is_active?: boolean; role?: string }) =>
    request<UserItem>(`/users/${userId}`, { method: "PATCH", body: JSON.stringify(payload) }),

  getUserPresence: () => request<Record<string, UserPresenceItem>>("/users/presence"),

  resolveOui: (macs: string[]) =>
    request<Record<string, string>>("/oui/resolve", {
      method: "POST",
      body: JSON.stringify({ macs }),
    }),

  getAutoScan: (networkId: string) =>
    request<AutoScanConfig>(`/networks/${networkId}/autoscan`),

  updateAutoScan: (
    networkId: string,
    payload: { enabled: boolean; interval_minutes: number; scan_type: string; ports: number[] }
  ) =>
    request<AutoScanConfig>(`/networks/${networkId}/autoscan`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),

  getAssessment: (networkId: string) =>
    request<NetworkAssessment>(`/networks/${networkId}/assessment`),

  aiChat: (
    networkId: string,
    message: string,
    history: { role: "user" | "assistant"; content: string }[]
  ) =>
    request<{ reply: string; source: string }>(`/networks/${networkId}/ai-chat`, {
      method: "POST",
      body: JSON.stringify({ message, history }),
    }),

  generateAiBrief: (networkId: string, language: "ar" | "en") =>
    request<AIBriefResponse>(`/networks/${networkId}/ai-brief`, {
      method: "POST",
      body: JSON.stringify({ language }),
    }),

  listLogs: async (): Promise<IngestedLog[]> =>
    unwrapList<IngestedLog>(await request<unknown>("/logs?limit=100")),

  ingestLog: (payload: {
    source_host: string;
    source_ip?: string;
    facility?: string;
    raw_message: string;
    severity?: string;
  }) =>
    request<IngestedLog>("/logs/ingest", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  clearLogs: () => request<void>("/logs", { method: "DELETE" }),

  listAuditLogs: async (): Promise<AuditLog[]> =>
    unwrapList<AuditLog>(await request<unknown>("/audit")),
};
