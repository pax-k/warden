import type { Fleet } from "./gen/hub";
import type {
  Action,
  ActionRow,
  AgentItem,
  AgentRun,
  AgentStatus,
  APIKey,
  AuditResult,
  BacktestSummary,
  ConfigView,
  DecisionLabel,
  DecisionRecord,
  DismissReason,
  EventsPage,
  EvidenceView,
  FeedStatus,
  Findings,
  GeoInfo,
  HardenPlanView,
  Health,
  Histogram,
  Incident,
  IntelCheck,
  IntelList,
  IpSummary,
  PackInfo,
  Receipt,
  RuleDraft,
  RuleReload,
  RuleStatus,
  RuntimesView,
  ScanStatus,
  SimResult,
  Status,
  TopStats,
  Watch,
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

export interface Session {
  authenticated: boolean;
  ui: boolean;
  /** The environment variable the login token comes from (web.token_env). */
  token_env?: string;
  /** "hub" when warden-hub serves the fleet view (W3); "host" otherwise. */
  mode?: "host" | "hub";
}

export interface EventFilter {
  src_ip?: string;
  user?: string;
  kind?: string;
  source?: string;
  container?: string;
  q?: string;
  since?: string;
  until?: string;
  limit?: number;
  cursor?: string;
}

/** benign | malicious describe an incident; confirm | reject an assessment or an action. */
export type LabelValue = "benign" | "malicious" | "confirm" | "reject";

/** What the operator can do with a rule draft. promote/demote switch an approved draft between enforce and monitor. */
export type DraftVerb = "approve" | "reject" | "retire" | "promote" | "demote";

export const api = {
  session: () => get<Session>("/session"),
  login: (token: string) => request<{ authenticated: boolean }>("POST", "/login", undefined, { token }),
  logout: () => request<unknown>("POST", "/logout"),

  status: () => get<Status>("/v1/status"),
  config: () => get<ConfigView>("/v1/config"),
  events: (f: EventFilter) => get<EventsPage>("/v1/events", { ...f }),
  histogram: (f: EventFilter & { bucket?: string }) => get<Histogram>("/v1/stats/histogram", { ...f }),
  top: (f: EventFilter) => get<TopStats>("/v1/stats/top", { ...f }),
  incidents: (f: {
    key?: string;
    state?: string;
    min_severity?: string;
    container?: string;
    since?: string;
    limit?: number;
  }) => get<Incident[]>("/v1/incidents", f),
  incident: (id: string) => get<Incident>(`/v1/incidents/${encodeURIComponent(id)}`),
  evidence: (id: string) => get<EvidenceView>(`/v1/incidents/${encodeURIComponent(id)}/evidence`),
  actions: (f: { status?: string; target?: string; incident?: string; limit?: number }) =>
    get<ActionRow[]>("/v1/actions", f),
  action: (id: string) => get<ActionRow>(`/v1/actions/${encodeURIComponent(id)}`),
  approve: (id: string) => request<Action>("POST", `/v1/actions/${encodeURIComponent(id)}/approve`),
  reject: (id: string) => request<Action>("POST", `/v1/actions/${encodeURIComponent(id)}/reject`),
  decisionLog: (f: { incident?: string; by?: string; since?: string; limit?: number }) =>
    get<DecisionRecord[]>("/v1/decision-log", {
      incident: f.incident,
      by: f.by,
      since: f.since,
      limit: f.limit,
    }),
  labels: (f: { incident?: string; decision?: string; action?: string; limit?: number }) =>
    get<DecisionLabel[]>("/v1/labels", {
      incident: f.incident,
      decision: f.decision,
      action: f.action,
      limit: f.limit,
    }),
  /** Operator feedback; the daemon records who (the dashboard is "web"). */
  label: (body: { id: string; label: LabelValue; note?: string }) =>
    request<DecisionLabel>("POST", "/v1/labels", undefined, body),
  bans: () => get<Receipt[]>("/v1/bans"),
  unban: (target: string) =>
    request<{ reverted: number }>("DELETE", `/v1/bans/${encodeURIComponent(target)}`),
  findings: () => get<Findings>("/v1/findings"),
  fleet: () => get<Fleet>("/v1/fleet"),
  runAudit: () => request<AuditResult>("POST", "/v1/audit"),
  runtimes: () => get<RuntimesView>("/v1/runtimes"),
  hardenPlan: () => get<HardenPlanView>("/v1/harden/plan"),
  scanStatus: () => get<ScanStatus>("/v1/scan/status"),
  rules: (since?: string) => get<RuleStatus[]>("/v1/rules", { since }),
  health: () => get<Health>("/v1/health"),
  packs: () => get<PackInfo[]>("/v1/packs"),
  packBacktest: (id: string) =>
    get<{ summary: BacktestSummary; result?: SimResult }>(`/v1/packs/${encodeURIComponent(id)}/backtest`),
  setPackMode: (id: string, verb: "promote" | "demote") =>
    request<PackInfo>("POST", `/v1/packs/${encodeURIComponent(id)}/${verb}`),
  keys: () => get<APIKey[]>("/v1/keys"),
  createKey: (name: string, scopes: string[]) =>
    request<{ key: APIKey; secret: string }>("POST", "/v1/keys", undefined, { name, scopes }),
  revokeKey: (name: string) => request<unknown>("DELETE", `/v1/keys/${encodeURIComponent(name)}`),
  feeds: () => get<FeedStatus[]>("/v1/feeds"),
  intelLists: () => get<IntelList[]>("/v1/intel/lists"),
  intelCheck: (addr: string) => get<IntelCheck>(`/v1/intel/check/${encodeURIComponent(addr)}`),
  setFeedMode: (name: string, verb: "promote" | "demote") =>
    request<FeedStatus>("POST", `/v1/feeds/${encodeURIComponent(name)}/${verb}`),
  ruleReloads: (limit = 10) => get<RuleReload[]>("/v1/rules/reloads", { limit: String(limit) }),
  reloadRules: () => request<RuleReload>("POST", "/v1/rules/reload"),
  ip: (addr: string) => get<IpSummary>(`/v1/ips/${encodeURIComponent(addr)}`),

  drafts: (status?: string) => get<RuleDraft[]>("/v1/drafts", { status }),
  draft: (id: string) => get<RuleDraft>(`/v1/drafts/${encodeURIComponent(id)}`),
  createDraft: (body: { yaml: string; rationale: string }) =>
    request<RuleDraft>("POST", "/v1/drafts", undefined, body),
  simulateDraft: (body: { yaml: string }) =>
    request<SimResult>("POST", "/v1/drafts/simulate", undefined, body),
  decideDraft: (id: string, verb: DraftVerb) =>
    verb === "promote" || verb === "demote"
      ? request<RuleDraft>("POST", `/v1/drafts/${encodeURIComponent(id)}/promote`, {
          mode: verb === "promote" ? "enforce" : "monitor",
        })
      : request<RuleDraft>("POST", `/v1/drafts/${encodeURIComponent(id)}/${verb}`),

  geo: (ips: string[]) =>
    get<{ enabled: boolean; database?: string; attribution?: string; results: Record<string, GeoInfo> }>(
      "/v1/geo",
      {
        ips: ips.join(","),
      },
    ),

  agent: () => get<AgentStatus>("/v1/agent"),
  inbox: (state?: "open" | "done" | "dismissed" | "all") => get<AgentItem[]>("/v1/agent/inbox", { state }),
  agentItem: (id: string) =>
    get<{ item: AgentItem; run?: AgentRun }>(`/v1/agent/items/${encodeURIComponent(id)}`),
  dismissItem: (a: { id: string; reason: DismissReason }) =>
    request<{ status: string }>("POST", `/v1/agent/items/${encodeURIComponent(a.id)}/dismiss`, undefined, {
      reason: a.reason,
    }),
  agentRuns: (job?: string) => get<AgentRun[]>("/v1/agent/runs", { job }),
  agentRun: (body: { job: string; ref: string }) =>
    request<AgentRun>("POST", "/v1/agent/run", undefined, body),
  pauseAgent: (pause: boolean) =>
    request<{ paused: boolean }>("POST", pause ? "/v1/agent/pause" : "/v1/agent/resume"),

  watches: () => get<Watch[]>("/v1/watches"),
  createWatch: (body: {
    name: string;
    query: Watch["query"];
    window: string;
    threshold: number;
    severity?: string;
  }) => request<Watch>("POST", "/v1/watches", undefined, body),
  patchWatch: (id: string, body: { enabled?: boolean; notify?: boolean }) =>
    request<Watch>("PATCH", `/v1/watches/${encodeURIComponent(id)}`, undefined, body),
  deleteWatch: (id: string) => request<unknown>("DELETE", `/v1/watches/${encodeURIComponent(id)}`),
};
