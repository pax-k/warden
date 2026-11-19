// Wire types of the control API.
//
// Everything a Go struct serializes is generated from that struct into ./gen
// (see tygo.yaml; `make gen-types`). This file re-exports those under the
// names the app uses and adds the few shapes that handlers assemble by hand
// (response envelopes built from maps). Durations are nanoseconds; times are
// RFC3339 strings; severities are names.

import type { AuditNote, AuditSummary, Rate, WatchStatus } from "./gen/core";
import type { Evidence } from "./gen/evidence";
import type { Action, Event, Finding, Fix, Incident, Receipt, Runtime, Severity } from "./gen/model";
import type { ActionRow, Bucket, SourceStat } from "./gen/store";

export type {
  AuditNote,
  AuditResult,
  AuditSummary,
  BacktestSummary,
  FeedStatus,
  Health,
  HealthItem,
  IntelCheck,
  IntelHit,
  IntelList,
  PackInfo,
  Rate,
  RuleStatus,
  ScanStatus,
  Status,
} from "./gen/core";
export type { Outcome as SimOutcome, Result as SimResult } from "./gen/drafts";
export type {
  Evidence,
  HistoryFacts,
  IncidentFacts,
  IntelFacts,
  NetworkFacts,
  SourceFacts,
} from "./gen/evidence";
export type {
  Action,
  Assessment,
  Event,
  Finding,
  Incident,
  Labels,
  Link,
  Proposal,
  Receipt,
  Runtime,
  Severity,
  Signal,
  Verdict,
} from "./gen/model";
export type {
  ActionRow,
  AgentItem,
  AgentRun,
  AgentTraceStep,
  APIKey,
  Bucket,
  Conversation,
  DecisionLabel,
  DecisionRecord,
  RuleDraft,
  RuleReload,
  SourceStat,
  WatchQuery,
} from "./gen/store";

export type ActionStatus = Action["status"];

/** GET /v1/agent: built by hand in internal/agent/http.go. */
export interface AgentStatus {
  level: "off" | "assist" | "proactive";
  configured: boolean;
  why: string;
  paused: boolean;
  daily_token_budget: number;
  tokens_today: number;
  tokens_by: Record<string, number>;
}
/** The reasons the inbox offers; "wrong" and "already handled" also label the assessment. */
export type DismissReason = "not relevant" | "wrong" | "already handled";
export type IncidentState = Incident["state"];
/** A watch as listed by the API: the stored watch plus its current count. */
export type Watch = WatchStatus;

export const SEVERITIES: Severity[] = ["info", "low", "medium", "high", "critical"];

// --- Response envelopes assembled in internal/ctl (not Go structs). ---

export interface Findings {
  run_id: string;
  findings: Finding[];
  previous_run_id?: string;
  added?: Finding[];
  resolved?: Finding[];
  /** The analyst's summary of this run (audit.summarize), when there is one. */
  summary?: AuditNote;
}

/** GET /v1/incidents/{id}/evidence (ctl.EvidenceView). */
export interface EvidenceView {
  evidence: Evidence;
  /** Identifies these facts; the analyst skips an incident whose hash is unchanged. */
  hash: string;
  /** Hash of the evidence the current assessment was made on, if any. */
  assessed_hash?: string;
}

export interface EventsPage {
  events: Event[];
  next_cursor?: string;
}

export interface Histogram {
  since: string;
  until: string;
  bucket_seconds: number;
  buckets: Bucket[];
}

export interface TopStats {
  since: string;
  sources: SourceStat[];
  kinds: Record<string, number>;
}

/** Where an address is, when a GeoIP database is configured. */
export interface GeoInfo {
  country?: string;
  country_name?: string;
  city?: string;
  lat?: number;
  lon?: number;
  /** Autonomous system number and its owner, when an ASN database is loaded. */
  asn?: number;
  org?: string;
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

/** What a module sends off the host (ADR 0011, pkg/module.Sends). */
export type Sends = "nothing" | "own" | "attacker" | "host";

export interface ModuleView {
  name: string;
  module: string;
  tag?: string;
  /** The module's declared outbound label; absent when it declares none. */
  sends?: Sends;
  /** Where it sends to, for every label but "nothing". */
  to?: string;
}

/** GET /v1/runtimes: auditor.runtime's last inventory (E1a). */
export interface RuntimesView {
  time?: string;
  runtimes: Runtime[];
}

/** One fix in a harden plan (internal/harden.Entry). */
export interface HardenEntry {
  check: string;
  fix: Fix;
  file: string;
  line: string;
  status: "apply" | "risky" | "overridden" | "skipped";
  reason?: string;
}

/** GET /v1/harden/plan: what `sudo warden harden apply` would write (F1). */
export interface HardenPlanView {
  /** False when neither auditor.sshd nor auditor.sysctl is configured. */
  auditors: boolean;
  plan?: {
    created: string;
    entries: HardenEntry[];
    /** Target file to unified diff. */
    diffs: Record<string, string>;
    /** Files the daemon could not read; the plan may miss an override. */
    partial?: string[];
  };
}

/** A policy rule with every matcher (internal/ctl policyRuleView). Empty matches anything. */
export interface PolicyRule {
  kind?: string;
  by?: string;
  max_ttl?: number;
  /** Comparison on the proposing rule's labels.confidence, e.g. ">=2". */
  confidence?: string;
  /** Comparison on labels.spoofable, e.g. "<2". */
  spoofable?: string;
  /** Glob over ATT&CK technique ids, e.g. "T1110*". */
  attack?: string;
  /** Glob over the target's CDN/WAF edge, "kind:provider". */
  edge?: string;
  /** Labels name a CVE that CISA lists as known exploited (true) or none that is (false). */
  kev?: boolean;
  decide: string;
}

export interface ConfigView {
  host: string;
  data_dir: string;
  /** The files and profiles this config was merged from, in order. */
  layers: string[];
  profiles: string[];
  /** Every enabled module that sends data off the host (as warden doctor lists them). */
  outbound: ModuleView[];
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
  enrichers: ModuleView[];
  detectors: ModuleView[];
  auditors: ModuleView[];
  notifiers: ModuleView[];
  exporters: ModuleView[];
  actuators: ModuleView[];
  enforcer: {
    embedded: boolean;
    on_unreachable: "queue" | "drop";
    queue_size: number;
    queue_timeout: number;
  };
  rules: { dirs: string[]; on_error: "keep" | "fail" };
  analyst: { enabled: boolean; module: string; min_severity: Severity; daily_budget: number };
  /** The Jev scorer (J1); the cascade (J3) runs when it is enabled and shadow is false. */
  scorer: { enabled: boolean; module: string; min_severity: Severity; shadow: boolean; thresholds: string };
  audit: { every: number; summarize: boolean };
  reporting: { alert_min_severity: Severity; digest_every: number };
}

/** Live updates: the bus's Update with its payload typed per kind. */
export type Update =
  | { type: "event"; time: string; data: Event }
  | { type: "incident"; time: string; data: Incident }
  | { type: "action"; time: string; data: Action }
  | { type: "rate"; time: string; data: Rate }
  | { type: "audit"; time: string; data: AuditSummary }
  | { type: "bans_changed" | "rules" | "lagged" | "watch" | "health"; time: string; data?: unknown };
