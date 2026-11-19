import { describe, expect, it } from "vitest";
import { scoreRows } from "./scores";

describe("scoreRows", () => {
  it("orders a choice by probability and a score by level", () => {
    const rows = scoreRows([
      {
        question: "intent",
        kind: "choice",
        answer: "credential_attack",
        probability: 0.9,
        probabilities: { recon_scan: 0.1, credential_attack: 0.9 },
        confidence: 0.8,
      },
      {
        question: "urgency",
        kind: "score",
        answer: "3",
        probability: 0.93,
        value: 2.93,
        probabilities: { "3": 0.93, "0": 0, "2": 0.07 },
      },
      { question: "collateral", kind: "noul", answer: "no", probability: 0.78, value: 0.22 },
    ]);
    expect(rows[0]?.dist.map((d) => d.option)).toEqual(["credential_attack", "recon_scan"]);
    expect(rows[0]?.confidence).toBe(0.8);
    expect(rows[1]?.dist.map((d) => d.option)).toEqual(["0", "2", "3"]);
    expect(rows[1]?.answer).toBe("2.9 (level 3)");
    expect(rows[2]?.value).toBe(0.22);
    expect(rows[2]?.dist).toEqual([]);
  });
});
