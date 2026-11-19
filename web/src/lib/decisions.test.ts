import { describe, expect, it } from "vitest";
import type { DecisionLabel, DecisionRecord } from "../api/types";
import { analystRole, cascadeState, summarizeDecisions } from "./decisions";

const row = (id: string, by: string, extra: Partial<DecisionRecord> = {}): DecisionRecord =>
  ({
    id,
    by,
    incident_id: "i",
    time: "2026-11-19T10:00:00Z",
    verdict: "malicious",
    confidence: 0.9,
    answers: [],
    action_ids: [],
    labels: [],
    ...extra,
  }) as DecisionRecord;
const label = (id: number, decision_id: string, value: string, time: string): DecisionLabel =>
  ({ id, decision_id, label: value, actor: "web", time }) as DecisionLabel;

describe("summarizeDecisions", () => {
  it("groups by decider and counts errors, tokens, latency and labels", () => {
    const s = summarizeDecisions([
      row("a", "analyst:anthropic", { tokens_in: 100, tokens_out: 20, latency_ms: 1000 }),
      row("b", "analyst:anthropic", {
        latency_ms: 3000,
        labels: [
          label(1, "b", "reject", "2026-11-19T11:00:00Z"),
          label(2, "b", "confirm", "2026-11-19T12:00:00Z"),
        ],
      }),
      row("c", "scorer:jev", { error: "timeout", labels: [label(3, "c", "reject", "2026-11-19T11:00:00Z")] }),
      // A label on the incident, not this row, does not count.
      row("d", "scorer:jev", {
        labels: [{ ...label(4, "", "benign", "2026-11-19T11:00:00Z"), incident_id: "i" }],
      }),
    ]);
    expect(s).toEqual([
      { by: "analyst:anthropic", rows: 2, errors: 0, tokens: 120, latencyMs: 2000, right: 1, wrong: 0 },
      { by: "scorer:jev", rows: 2, errors: 1, tokens: 0, latencyMs: undefined, right: 0, wrong: 1 },
    ]);
  });
  it("is empty for no rows", () => {
    expect(summarizeDecisions([])).toEqual([]);
  });
});

describe("cascadeState", () => {
  it("is off without the scorer, shadow by default, on when shadow is false", () => {
    expect(cascadeState(undefined)).toBe("off");
    expect(cascadeState({ enabled: false, shadow: false })).toBe("off");
    expect(cascadeState({ enabled: true, shadow: true })).toBe("shadow");
    expect(cascadeState({ enabled: true, shadow: false })).toBe("on");
  });
});

describe("analystRole", () => {
  const on = { enabled: true, module: "analyst.anthropic", min_severity: "medium" };
  const off = { ...on, enabled: false };
  const proactive = { configured: true, level: "proactive" };
  it("says the agent replaced the analyst while the agent judges incidents", () => {
    expect(analystRole(off, proactive, false).value).toBe("replaced by the agent");
    expect(analystRole(on, proactive, true)).toEqual({
      value: "analyst.anthropic",
      hint: "summarises audits; the agent judges incidents",
    });
    expect(analystRole(on, proactive, false).hint).toBe("idle: the agent judges incidents");
  });
  it("judges incidents itself when the agent is not running proactive", () => {
    expect(analystRole(on, { configured: false, level: "proactive" }, false).hint).toBe(
      "judges medium+ incidents",
    );
    expect(analystRole(on, { configured: true, level: "assist" }, false).hint).toBe(
      "judges medium+ incidents",
    );
    expect(analystRole(off, undefined, false)).toEqual({
      value: "off",
      hint: "incidents get no model verdict",
    });
  });
});
