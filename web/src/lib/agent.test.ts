import { describe, expect, it } from "vitest";
import { agentTokensToday } from "./agent";

describe("agentTokensToday", () => {
  it("sums the agent's jobs and leaves out the other models", () => {
    expect(
      agentTokensToday({ "agent:investigate": 1500, "agent:posture": 100, analyst: 500, scorer: 70 }),
    ).toBe(1600);
  });
  it("is 0 with nothing charged", () => {
    expect(agentTokensToday(undefined)).toBe(0);
    expect(agentTokensToday({ chat: 9 })).toBe(0);
  });
});
