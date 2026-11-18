import { useQueryClient } from "@tanstack/react-query";
import { createContext, type ReactNode, useContext, useEffect, useMemo, useRef, useState } from "react";
import type { Rate, Update } from "./types";

type Listener = (u: Update) => void;

interface StreamValue {
  connected: boolean;
  /** Subscribe to raw updates (used by the live feed). Returns an unsubscribe function. */
  subscribe: (fn: Listener) => () => void;
  /** Events per second over the last tick; undefined until the first tick. */
  rate: Rate | undefined;
}

const StreamContext = createContext<StreamValue>({
  connected: false,
  subscribe: () => () => {},
  rate: undefined,
});

const TYPES = [
  "event",
  "incident",
  "action",
  "rate",
  "audit",
  "bans_changed",
  "rules",
  "watch",
  "health",
  "lagged",
] as const;

/**
 * One EventSource for the whole app. Updates invalidate the relevant queries
 * (coalesced, so a burst causes one refetch) and are fanned out to listeners.
 */
export function StreamProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const listeners = useRef(new Set<Listener>());
  const [connected, setConnected] = useState(false);
  const [rate, setRate] = useState<Rate>();

  useEffect(() => {
    const pending = new Set<string>();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const invalidate = (...keys: string[]) => {
      for (const k of keys) pending.add(k);
      timer ??= setTimeout(() => {
        timer = undefined;
        for (const k of pending) qc.invalidateQueries({ queryKey: [k] });
        pending.clear();
      }, 400);
    };

    const es = new EventSource("/api/v1/stream");
    es.onopen = () => setConnected(true);
    es.onerror = () => setConnected(false); // EventSource reconnects on its own
    const handle = (msg: MessageEvent<string>) => {
      let u: Update;
      try {
        u = JSON.parse(msg.data) as Update;
      } catch {
        return;
      }
      switch (u.type) {
        case "rate":
          setRate(u.data);
          break;
        case "incident":
          invalidate("incidents", "incident", "status", "rules", "ip");
          break;
        case "action":
          invalidate("actions", "action", "bans", "status", "ip");
          break;
        case "bans_changed":
          invalidate("actions", "bans", "status");
          break;
        case "audit":
          invalidate("findings");
          break;
        case "rules":
          invalidate("rules", "drafts");
          break;
        case "watch":
          invalidate("watches");
          break;
        case "health":
          invalidate("health");
          break;
        case "lagged":
          qc.invalidateQueries();
          break;
      }
      for (const fn of listeners.current) fn(u);
    };
    for (const t of TYPES) es.addEventListener(t, handle as EventListener);
    return () => {
      es.close();
      if (timer) clearTimeout(timer);
    };
  }, [qc]);

  const value = useMemo<StreamValue>(
    () => ({
      connected,
      rate,
      subscribe: (fn) => {
        listeners.current.add(fn);
        return () => listeners.current.delete(fn);
      },
    }),
    [connected, rate],
  );
  return <StreamContext.Provider value={value}>{children}</StreamContext.Provider>;
}

export const useStream = () => useContext(StreamContext);
