// Wire types of the control API. These mirror the JSON produced by pkg/model,
// internal/store and internal/core. Durations are nanoseconds; times are
// RFC3339 strings; severities are names.

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export const SEVERITIES: Severity[] = ["info", "low", "medium", "high", "critical"];

export interface Event {
  id: string;
  time: string;
  source: string;
  kind: string;
  src_ip?: string;
  user?: string;
  fields?: Record<string, string>;
  raw: string;
}

export interface Proposal {
  kind: string;
  target: string;
  ttl: number;
  reason: string;
  by: string;
}

export interface Signal {
  id: string;
  time: string;
  rule_id: string;
  severity: Severity;
  key: string;
  summary: string;
  event_ids?: string[];
  proposes?: Proposal[];
}

export interface Assessment {
  by: string;
  time: string;
  verdict: "malicious" | "suspicious" | "benign" | "unknown";
  confidence: number;
  summary: string;
  proposals?: Proposal[];
}

export type IncidentState = "open" | "actioned" | "closed";

export interface Incident {
  id: string;
  key: string;
  opened: string;
  updated: string;
  severity: Severity;
  state: IncidentState;
  signals: Signal[] | null;
  assessment?: Assessment;
}

export type ActionStatus =
  | "pending"
  | "applied"
  | "dryrun"
  | "denied"
  | "rejected"
  | "reverted"
  | "expired"
  | "failed";

export interface Action {
  id: string;
  incident_id?: string;
  kind: string;
  target: string;
  ttl: number;
  reason: string;
  by: string;
  status: ActionStatus;
  created: string;
}

export interface Receipt {
  action_id: string;
  kind: string;
  target: string;
  applied: string;
  expires: string;
}

export interface ActionRow extends Action {
  decision: string;
  receipt?: Receipt;
}

export interface Finding {
  auditor: string;
  check_id: string;
  severity: Severity;
  title: string;
  detail?: string;
  remediation?: string;
}

export interface Findings {
  run_id: string;
  findings: Finding[];
  previous_run_id?: string;
  added?: Finding[];
  resolved?: Finding[];
}

export interface AuditResult {
  RunID: string;
  Findings: Finding[] | null;
  Added: Finding[] | null;
  Resolved: Finding[] | null;
  Summary: string;
}

export interface Status {
  host: string;
  mode: "enforce" | "dryrun";
  uptime: string;
  sources: string[] | null;
  analyst: boolean;
  version?: string;
  now: string;
  replay?: boolean;
  counts: Record<string, number>;
  counters: Record<string, number>;
  incidents_correlating: number;
}

export interface EventsPage {
  events: Event[];
  next_cursor?: string;
}

export interface Bucket {
  time: string;
  total: number;
  counts: Record<string, number>;
}

export interface Histogram {
  since: string;
  until: string;
  bucket_seconds: number;
  buckets: Bucket[];
}

export interface SourceStat {
  src_ip: string;
  count: number;
  kinds: number;
  first: string;
  last: string;
}

export interface TopStats {
  since: string;
  sources: SourceStat[];
  kinds: Record<string, number>;
}

export interface RuleStatus {
  id: string;
  detector?: string;
  description?: string;
  severity: Severity;
  summary: string;
  proposes?: string;
  yaml?: string;
  hits: number;
  last_fired?: string;
}

export interface IpSummary {
  addr: string;
  protected: boolean;
  events?: SourceStat;
  kinds: Record<string, number>;
  incidents: Incident[];
  actions: ActionRow[];
  ban?: Receipt;
}

export interface ModuleView {
  name: string;
  module: string;
  tag?: string;
}

export interface PolicyRule {
  kind?: string;
  by?: string;
  max_ttl?: number;
  decide: string;
}

export interface ConfigView {
  host: string;
  data_dir: string;
  pipeline: { queue_size: number; retention: number };
  correlation_window: number;
  policy: {
    mode: string;
    never_touch: string[];
    default: string;
    rate_limit: { max_actions: number; per: number };
    max_ttl: number;
    escalation: Record<string, number[]>;
    rules: PolicyRule[];
  };
  sources: ModuleView[];
  parsers: ModuleView[];
  detectors: ModuleView[];
  auditors: ModuleView[];
  notifiers: ModuleView[];
  actuators: ModuleView[];
  analyst: { enabled: boolean; module: string; min_severity: Severity; daily_budget: number };
  audit: { every: number; summarize: boolean };
  reporting: { alert_min_severity: Severity; digest_every: number };
}

export interface Rate {
  seconds: number;
  events: Record<string, number>;
  total: number;
}

export type Update =
  | { type: "event"; time: string; data: Event }
  | { type: "incident"; time: string; data: Incident }
  | { type: "action"; time: string; data: Action }
  | { type: "rate"; time: string; data: Rate }
  | {
      type: "audit";
      time: string;
      data: { run_id: string; findings: number; added: number; resolved: number };
    }
  | { type: "bans_changed" | "rules" | "lagged" | "watch"; time: string; data?: unknown };

export interface SimOutcome {
  target: string;
  time: string;
  verdict: "auto" | "ask" | "deny" | "dryrun";
  ttl: number;
  reason: string;
}

export interface SimResult {
  since: string;
  until: string;
  events_scanned: number;
  truncated?: boolean;
  fires: number;
  distinct_keys: number;
  top_keys: { key: string; fires: number }[];
  first_fire?: string;
  last_fire?: string;
  would_block: number;
  would_ask: number;
  would_deny: number;
  outcomes: SimOutcome[];
  policy_mode: string;
  proposes?: string;
}

export interface RuleDraft {
  id: string;
  rule_id: string;
  yaml: string;
  rationale?: string;
  by: string;
  status: "draft" | "approved" | "rejected" | "retired";
  result: SimResult;
  created: string;
  decided?: string;
}

export interface Watch {
  id: string;
  name: string;
  query: { kind?: string; src_ip?: string; user?: string; text?: string };
  window: number;
  threshold: number;
  severity: Severity;
  notify: boolean;
  enabled: boolean;
  by: string;
  created: string;
  last_fired?: string;
  last_count: number;
  current: number;
}
