import type { FleetHost } from "../api/gen/hub";
import type { Severity } from "../api/types";

/** OCSF severity_id (the hub stores what hosts export) as warden's names. */
export function ocsfSeverity(id: number): Severity {
  if (id >= 5) return "critical";
  if (id === 4) return "high";
  if (id === 3) return "medium";
  if (id === 2) return "low";
  return "info";
}

/** A host that hasn't pushed for this long is shown as quiet. */
export const QUIET_MS = 15 * 60_000;

export type Liveness = "live" | "quiet" | "never" | "revoked";

export function liveness(h: FleetHost, nowMs: number): Liveness {
  if (h.revoked) return "revoked";
  if (!h.last_seen) return "never";
  return nowMs - Date.parse(h.last_seen) > QUIET_MS ? "quiet" : "live";
}

/** Hosts needing attention first: shared bans waiting, then open incidents, then by name. */
export function sortHosts(hosts: FleetHost[]): FleetHost[] {
  return [...hosts].sort(
    (a, b) =>
      b.pending.length - a.pending.length ||
      b.open_incidents - a.open_incidents ||
      a.name.localeCompare(b.name),
  );
}

export interface FleetTotals {
  hosts: number;
  openIncidents: number;
  bans: number;
  pending: number;
}

export function fleetTotals(hosts: FleetHost[]): FleetTotals {
  return hosts.reduce<FleetTotals>(
    (t, h) => ({
      hosts: t.hosts + 1,
      openIncidents: t.openIncidents + h.open_incidents,
      bans: t.bans + h.bans.length,
      pending: t.pending + h.pending.length,
    }),
    { hosts: 0, openIncidents: 0, bans: 0, pending: 0 },
  );
}

/** Only http(s) links leave the fleet view (the hub checks hub.yaml too). */
export function dashboardURL(h: FleetHost): string | undefined {
  if (!h.dashboard) return undefined;
  try {
    const u = new URL(h.dashboard);
    return u.protocol === "https:" || u.protocol === "http:" ? u.toString() : undefined;
  } catch {
    return undefined;
  }
}
