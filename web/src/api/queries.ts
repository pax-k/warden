import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api, type DraftVerb, type EventFilter } from "./client";

export const useStatus = () =>
  useQuery({ queryKey: ["status"], queryFn: api.status, refetchInterval: 15_000 });

/**
 * "Now" in milliseconds. A replayed store lives in the past, so relative times
 * are measured against the server's clock there instead of the wall clock.
 */
export function useNow(tickMs = 1000): number {
  const { data } = useStatus();
  const [wall, setWall] = useState(() => Date.now());
  const replay = data?.replay === true;
  useEffect(() => {
    if (replay) return;
    const id = setInterval(() => setWall(Date.now()), tickMs);
    return () => clearInterval(id);
  }, [replay, tickMs]);
  return replay && data ? Date.parse(data.now) : wall;
}

export const useConfig = () => useQuery({ queryKey: ["config"], queryFn: api.config, staleTime: 60_000 });

export const useHistogram = (f: EventFilter & { bucket?: string }, refetchMs = 30_000) =>
  useQuery({
    queryKey: ["histogram", f],
    queryFn: () => api.histogram(f),
    refetchInterval: refetchMs,
    placeholderData: keepPreviousData,
  });

export const useTop = (f: EventFilter) =>
  useQuery({
    queryKey: ["top", f],
    queryFn: () => api.top(f),
    refetchInterval: 30_000,
    placeholderData: keepPreviousData,
  });

export const useIncidents = (f: Parameters<typeof api.incidents>[0]) =>
  useQuery({
    queryKey: ["incidents", f],
    queryFn: () => api.incidents(f),
    placeholderData: keepPreviousData,
  });

export const useIncident = (id: string) =>
  useQuery({ queryKey: ["incident", id], queryFn: () => api.incident(id) });

/** The code-computed evidence the analyst judges (built on request, never stored). */
export const useEvidence = (id: string) =>
  useQuery({ queryKey: ["incident", id, "evidence"], queryFn: () => api.evidence(id) });

export const useDecisionLog = (incident: string) =>
  useQuery({ queryKey: ["decision-log", incident], queryFn: () => api.decisionLog({ incident }) });

export const useLabels = (incident: string) =>
  useQuery({ queryKey: ["labels", incident], queryFn: () => api.labels({ incident }) });

/** The whole decision log, newest first (P0c). */
export const useDecisions = (f: { by?: string; since?: string; limit?: number }) =>
  useQuery({
    queryKey: ["decision-log", "all", f],
    queryFn: () => api.decisionLog(f),
    placeholderData: keepPreviousData,
  });

/** Every operator label, newest first (P0d). */
export const useAllLabels = (limit = 200) =>
  useQuery({ queryKey: ["labels", "all", limit], queryFn: () => api.labels({ limit }) });

export const useActions = (f: Parameters<typeof api.actions>[0]) =>
  useQuery({ queryKey: ["actions", f], queryFn: () => api.actions(f), placeholderData: keepPreviousData });

export const useAction = (id: string) =>
  useQuery({ queryKey: ["action", id], queryFn: () => api.action(id) });

export const useBans = () => useQuery({ queryKey: ["bans"], queryFn: api.bans, refetchInterval: 60_000 });

export const useFindings = () => useQuery({ queryKey: ["findings"], queryFn: api.findings });
/** auditor.runtime's inventory; it changes with each audit. */
export const useRuntimes = () => useQuery({ queryKey: ["findings", "runtimes"], queryFn: api.runtimes });
/** Audits sshd and sysctl on each fetch, so it is fetched on demand. */
export const useHardenPlan = (enabled: boolean) =>
  useQuery({ queryKey: ["findings", "harden"], queryFn: api.hardenPlan, enabled, staleTime: 60_000 });
export const useScanStatus = () =>
  useQuery({ queryKey: ["findings", "scan"], queryFn: api.scanStatus, refetchInterval: 60_000 });

/** The hub's fleet view (hub mode only). */
export const useFleet = () => useQuery({ queryKey: ["fleet"], queryFn: api.fleet, refetchInterval: 30_000 });

/** Per-component health; refreshed by "health" stream updates and every 30s. */
export const useHealth = () =>
  useQuery({ queryKey: ["health"], queryFn: () => api.health(), refetchInterval: 30_000 });
export const useRules = (since = "7d") =>
  useQuery({ queryKey: ["rules", since], queryFn: () => api.rules(since) });
/** Rule packs and the most recent (re)loads; both refresh on "rules" updates. */
export const usePacks = () => useQuery({ queryKey: ["rules", "packs"], queryFn: () => api.packs() });
export const usePackBacktest = (id: string, enabled: boolean) =>
  useQuery({ queryKey: ["rules", "backtest", id], queryFn: () => api.packBacktest(id), enabled });
export const useSetPackMode = () =>
  useInvalidating(
    (a: { id: string; verb: "promote" | "demote" }) => api.setPackMode(a.id, a.verb),
    ["rules"],
  );
/** Integration keys (ADR 0008); operator only. */
export const useKeys = () => useQuery({ queryKey: ["keys"], queryFn: () => api.keys() });
export const useCreateKey = () =>
  useInvalidating((a: { name: string; scopes: string[] }) => api.createKey(a.name, a.scopes), ["keys"]);
export const useRevokeKey = () => useInvalidating((name: string) => api.revokeKey(name), ["keys"]);
/** Feed sets (ADR 0007); refreshed with "bans_changed" and "rules" updates and every minute. */
export const useFeeds = () =>
  useQuery({ queryKey: ["rules", "feeds"], queryFn: () => api.feeds(), refetchInterval: 60_000 });
export const useSetFeedMode = () =>
  useInvalidating(
    (a: { name: string; verb: "promote" | "demote" }) => api.setFeedMode(a.name, a.verb),
    ["rules", "bans"],
  );
export const useRuleReloads = (limit = 5) =>
  useQuery({ queryKey: ["rules", "reloads", limit], queryFn: () => api.ruleReloads(limit) });

export const useIp = (addr: string) => useQuery({ queryKey: ["ip", addr], queryFn: () => api.ip(addr) });
export const useIntelLists = () =>
  useQuery({ queryKey: ["intel", "lists"], queryFn: () => api.intelLists(), refetchInterval: 60_000 });
export const useIntelCheck = (addr: string) =>
  useQuery({ queryKey: ["intel", "check", addr], queryFn: () => api.intelCheck(addr), enabled: addr !== "" });

function useInvalidating<TArg, TRes>(fn: (arg: TArg) => Promise<TRes>, keys: string[]) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSettled: () => {
      for (const k of keys) qc.invalidateQueries({ queryKey: [k] });
    },
  });
}

const ACTION_KEYS = ["actions", "action", "bans", "status", "ip"];
export const useApprove = () => useInvalidating(api.approve, ACTION_KEYS);
export const useReject = () => useInvalidating(api.reject, ACTION_KEYS);
export const useUnban = () => useInvalidating(api.unban, ACTION_KEYS);
export const useLabel = () => useInvalidating(api.label, ["labels", "decision-log"]);
export const useRunAudit = () => useInvalidating(api.runAudit, ["findings"]);

export const useDrafts = (status?: string) =>
  useQuery({ queryKey: ["drafts", status ?? ""], queryFn: () => api.drafts(status) });
export const useDraft = (id: string) =>
  useQuery({ queryKey: ["drafts", "one", id], queryFn: () => api.draft(id) });
export const useDecideDraft = () =>
  useInvalidating((a: { id: string; verb: DraftVerb }) => api.decideDraft(a.id, a.verb), ["drafts", "rules"]);
export const useCreateDraft = () => useInvalidating(api.createDraft, ["drafts"]);
export const useReloadRules = () => useInvalidating((_: undefined) => api.reloadRules(), ["rules"]);

export const useWatches = () =>
  useQuery({ queryKey: ["watches"], queryFn: api.watches, refetchInterval: 30_000 });
export const usePatchWatch = () =>
  useInvalidating(
    (a: { id: string; enabled?: boolean; notify?: boolean }) =>
      api.patchWatch(a.id, { enabled: a.enabled, notify: a.notify }),
    ["watches"],
  );
export const useDeleteWatch = () => useInvalidating(api.deleteWatch, ["watches"]);
export const useCreateWatch = () => useInvalidating(api.createWatch, ["watches"]);

/** GeoIP details for some addresses; `enabled` is false when no database is configured. */
export const useGeo = (ips: string[]) => {
  const key = [...ips].sort().join(",");
  return useQuery({
    queryKey: ["geo", key],
    queryFn: () => api.geo(key ? key.split(",") : []),
    staleTime: 10 * 60_000,
    placeholderData: keepPreviousData,
  });
};

/** The proactive agent (A1a, A1b). */
export const useAgent = () => useQuery({ queryKey: ["agent"], queryFn: api.agent, refetchInterval: 30_000 });
export const useInbox = (state?: "open" | "done" | "dismissed" | "all") =>
  useQuery({ queryKey: ["agent", "inbox", state], queryFn: () => api.inbox(state), refetchInterval: 30_000 });
export const useAgentItem = (id: string) =>
  useQuery({ queryKey: ["agent", "item", id], queryFn: () => api.agentItem(id) });
export const useAgentRuns = (job?: string) =>
  useQuery({ queryKey: ["agent", "runs", job], queryFn: () => api.agentRuns(job), refetchInterval: 30_000 });
export const useDismissItem = () => useInvalidating(api.dismissItem, ["agent", "labels", "decision-log"]);
export const usePauseAgent = () => useInvalidating(api.pauseAgent, ["agent", "health"]);
