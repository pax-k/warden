import { describe, expect, it } from "vitest";
import type { FleetHost } from "../api/gen/hub";
import { dashboardURL, fleetTotals, liveness, ocsfSeverity, QUIET_MS, sortHosts } from "./fleet";

const host = (name: string, over: Partial<FleetHost> = {}): FleetHost => ({
  name,
  revoked: false,
  open_incidents: 0,
  incidents: [],
  bans: [],
  pending: [],
  ...over,
});
const ban = (target: string) => ({ action_id: target, target, since: "", expires: "" });

describe("fleet", () => {
  it("maps OCSF severities", () => {
    expect([0, 1, 2, 3, 4, 5, 6, 99].map(ocsfSeverity)).toEqual([
      "info",
      "info",
      "low",
      "medium",
      "high",
      "critical",
      "critical",
      "critical",
    ]);
  });

  it("tells live, quiet, never-seen and revoked hosts apart", () => {
    const now = Date.parse("2026-11-18T12:00:00Z");
    expect(liveness(host("a", { last_seen: "2026-11-18T11:59:00Z" }), now)).toBe("live");
    expect(liveness(host("a", { last_seen: new Date(now - QUIET_MS - 1).toISOString() }), now)).toBe("quiet");
    expect(liveness(host("a"), now)).toBe("never");
    expect(liveness(host("a", { revoked: true, last_seen: "2026-11-18T11:59:00Z" }), now)).toBe("revoked");
  });

  it("puts hosts with shared bans waiting first, then open incidents", () => {
    const hs = [
      host("c"),
      host("b", { open_incidents: 3 }),
      host("a", { open_incidents: 1, pending: [ban("203.0.113.9")] }),
      host("d", { open_incidents: 3 }),
    ];
    expect(sortHosts(hs).map((h) => h.name)).toEqual(["a", "b", "d", "c"]);
    expect(hs[0]?.name).toBe("c"); // not sorted in place
  });

  it("adds up the fleet", () => {
    expect(
      fleetTotals([
        host("a", { open_incidents: 2, bans: [ban("x")] }),
        host("b", { pending: [ban("y"), ban("z")] }),
      ]),
    ).toEqual({ hosts: 2, openIncidents: 2, bans: 1, pending: 2 });
  });

  it("links only http(s) dashboards", () => {
    expect(dashboardURL(host("a", { dashboard: "https://web1.example:9478" }))).toBe(
      "https://web1.example:9478/",
    );
    expect(dashboardURL(host("a", { dashboard: "javascript:alert(1)" }))).toBeUndefined();
    expect(dashboardURL(host("a", { dashboard: "not a url" }))).toBeUndefined();
    expect(dashboardURL(host("a"))).toBeUndefined();
  });
});
