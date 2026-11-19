import type { DecisionRecord } from "../api/types";
import { latestLabel } from "./labels";

/** What one decision maker (an analyst, the agent, a scorer) did over some rows of the decision log. */
export interface DeciderSummary {
  by: string;
  rows: number;
  /** Calls that gave no usable answer. */
  errors: number;
  tokens: number;
  /** Mean latency of the rows that report one, in ms; undefined when none does. */
  latencyMs?: number;
  /** Rows whose newest assessment label is confirm or reject. */
  right: number;
  wrong: number;
}

/** Groups decision-log rows by who decided, most rows first. */
export function summarizeDecisions(rows: DecisionRecord[]): DeciderSummary[] {
  const by = new Map<string, DeciderSummary & { latSum: number; latN: number }>();
  for (const r of rows) {
    let s = by.get(r.by);
    if (!s) {
      s = { by: r.by, rows: 0, errors: 0, tokens: 0, right: 0, wrong: 0, latSum: 0, latN: 0 };
      by.set(r.by, s);
    }
    s.rows++;
    if (r.error) s.errors++;
    s.tokens += (r.tokens_in ?? 0) + (r.tokens_out ?? 0);
    if (r.latency_ms) {
      s.latSum += r.latency_ms;
      s.latN++;
    }
    const l = latestLabel(r.labels, (x) => x.decision_id === r.id);
    if (l?.label === "confirm") s.right++;
    else if (l?.label === "reject") s.wrong++;
  }
  return [...by.values()]
    .map(({ latSum, latN, ...s }) => ({ ...s, latencyMs: latN ? Math.round(latSum / latN) : undefined }))
    .sort((a, b) => b.rows - a.rows || a.by.localeCompare(b.by));
}

/** The cascade's state (J3) from the scorer's config. */
export function cascadeState(scorer?: { enabled: boolean; shadow: boolean }): "off" | "shadow" | "on" {
  if (!scorer?.enabled) return "off";
  return scorer.shadow ? "shadow" : "on";
}

/**
 * What the analyst does, for its tile and field. While the agent is
 * proactive and running, its Investigate job takes every incident from the
 * analyst (ADR 0010), so an enabled analyst only summarises audits.
 */
export function analystRole(
  analyst: { enabled: boolean; module: string; min_severity: string } | undefined,
  agent: { configured: boolean; level: string } | undefined,
  summarize: boolean,
): { value: string; hint: string } {
  const agentJudges = agent?.configured === true && agent.level === "proactive";
  if (!analyst?.enabled) {
    return {
      value: agentJudges ? "replaced by the agent" : "off",
      hint: agentJudges ? "the agent's Investigate job judges incidents" : "incidents get no model verdict",
    };
  }
  const value = analyst.module || "on";
  if (!agentJudges) return { value, hint: `judges ${analyst.min_severity}+ incidents` };
  return {
    value,
    hint: summarize ? "summarises audits; the agent judges incidents" : "idle: the agent judges incidents",
  };
}
