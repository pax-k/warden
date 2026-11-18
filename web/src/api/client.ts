import type {
  Action,
  ActionRow,
  AuditResult,
  ConfigView,
  EventsPage,
  Findings,
  Histogram,
  Incident,
  IpSummary,
  Receipt,
  RuleStatus,
  Status,
  TopStats,
} from "./types";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

/** Called when any request comes back 401, so the app can show the login screen. */
let onUnauthorized: () => void = () => {};
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn;
}

type Params = Record<string, string | number | boolean | undefined | null>;

function qs(params?: Params): string {
  if (!params) return "";
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}

export async function request<T>(method: string, path: string, params?: Params, body?: unknown): Promise<T> {
  const resp = await fetch(`/api${path}${qs(params)}`, {
    method,
    credentials: "same-origin",
    headers: body === undefined ? undefined : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (resp.status === 401 && path !== "/login") onUnauthorized();
  const text = await resp.text();
  let data: unknown;
  try {
    data = text ? JSON.parse(text) : undefined;
  } catch {
    data = undefined;
  }
  if (!resp.ok) {
    const msg = (data as { error?: string } | undefined)?.error ?? `${resp.status} ${resp.statusText}`;
    throw new ApiError(resp.status, msg);
  }
  return data as T;
}

const get = <T>(path: string, params?: Params) => request<T>("GET", path, params);

export interface EventFilter {
  src_ip?: string;
  user?: string;
  kind?: string;
  source?: string;
  q?: string;
  since?: string;
  until?: string;
  limit?: number;
  cursor?: string;
}

export const api = {
  session: () => get<{ authenticated: boolean; ui: boolean }>("/session"),
  login: (token: string) => request<{ authenticated: boolean }>("POST", "/login", undefined, { token }),
  logout: () => request<unknown>("POST", "/logout"),

  status: () => get<Status>("/v1/status"),
  config: () => get<ConfigView>("/v1/config"),
  events: (f: EventFilter) => get<EventsPage>("/v1/events", { ...f }),
  histogram: (f: EventFilter & { bucket?: string }) => get<Histogram>("/v1/stats/histogram", { ...f }),
  top: (f: EventFilter) => get<TopStats>("/v1/stats/top", { ...f }),
  incidents: (f: { key?: string; state?: string; min_severity?: string; since?: string; limit?: number }) =>
    get<Incident[]>("/v1/incidents", f),
  incident: (id: string) => get<Incident>(`/v1/incidents/${encodeURIComponent(id)}`),
  actions: (f: { status?: string; target?: string; incident?: string; limit?: number }) =>
    get<ActionRow[]>("/v1/actions", f),
  action: (id: string) => get<ActionRow>(`/v1/actions/${encodeURIComponent(id)}`),
  approve: (id: string) => request<Action>("POST", `/v1/actions/${encodeURIComponent(id)}/approve`),
  reject: (id: string) => request<Action>("POST", `/v1/actions/${encodeURIComponent(id)}/reject`),
  bans: () => get<Receipt[]>("/v1/bans"),
  unban: (target: string) =>
    request<{ reverted: number }>("DELETE", `/v1/bans/${encodeURIComponent(target)}`),
  findings: () => get<Findings>("/v1/findings"),
  runAudit: () => request<AuditResult>("POST", "/v1/audit"),
  rules: (since?: string) => get<RuleStatus[]>("/v1/rules", { since }),
  ip: (addr: string) => get<IpSummary>(`/v1/ips/${encodeURIComponent(addr)}`),
};
