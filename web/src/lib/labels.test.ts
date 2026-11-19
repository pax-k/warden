import { describe, expect, it } from "vitest";
import type { Assessment, DecisionLabel, DecisionRecord } from "../api/types";
import { latestLabel, rowFor } from "./labels";

const l = (id: number, label: string, time: string, decision_id = ""): DecisionLabel =>
  ({ id, label, time, actor: "web", decision_id }) as DecisionLabel;

describe("latestLabel", () => {
  it("picks the newest matching label", () => {
    const ls = [
      l(1, "malicious", "2026-11-19T10:00:00Z"),
      l(3, "benign", "2026-11-19T11:00:00Z"),
      l(2, "confirm", "2026-11-19T12:00:00Z", "d1"),
    ];
    expect(latestLabel(ls, (x) => !x.decision_id)?.label).toBe("benign");
    expect(latestLabel(ls, (x) => x.decision_id === "d1")?.label).toBe("confirm");
  });
  it("breaks ties by id and handles none", () => {
    const t = "2026-11-19T10:00:00Z";
    expect(latestLabel([l(5, "benign", t), l(4, "malicious", t)], () => true)?.label).toBe("benign");
    expect(latestLabel(undefined, () => true)).toBeUndefined();
    expect(latestLabel([], () => true)).toBeUndefined();
  });
});

describe("rowFor", () => {
  const row = (id: string, by: string, time: string) => ({ id, by, time }) as DecisionRecord;
  const shown = { by: "analyst:a", time: "2026-11-19T03:33:38.885+02:00" } as Assessment;
  it("finds the row of the shown assessment, whatever the time zone", () => {
    const rows = [
      row("new", "analyst:a", "2026-11-19T01:40:00Z"),
      row("it", "analyst:a", "2026-11-19T01:33:38.885Z"),
    ];
    expect(rowFor(rows, shown)?.id).toBe("it");
  });
  it("finds nothing rather than an older or another analyst's row", () => {
    expect(rowFor([row("old", "analyst:a", "2026-11-19T01:00:00Z")], shown)).toBeUndefined();
    expect(rowFor([row("b", "analyst:b", "2026-11-19T01:33:38.885Z")], shown)).toBeUndefined();
    expect(rowFor(undefined, shown)).toBeUndefined();
    expect(rowFor([row("x", "analyst:a", "2026-11-19T01:33:38.885Z")], null)).toBeUndefined();
  });
});
