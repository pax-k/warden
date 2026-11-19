import { describe, expect, it } from "vitest";
import type { DecisionLabel } from "../api/types";
import { latestLabel } from "./labels";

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
