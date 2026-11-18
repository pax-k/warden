import { useState } from "react";
import { usePackBacktest, usePacks, useSetPackMode } from "../api/queries";
import type { PackInfo } from "../api/types";
import { Simulation } from "./Drafts";
import { Badge, Button, ErrorNote, Panel, Spinner, TimeAgo } from "./kit";

/** Operator rule packs: mode, what each would have blocked, and Promote. */
export function PacksPanel() {
  const q = usePacks();
  const packs = (q.data ?? []).filter((p) => !p.builtin);
  const builtin = (q.data ?? []).filter((p) => p.builtin);
  if (q.error) return <ErrorNote error={q.error} />;
  if (!q.data) return <Spinner />;
  return (
    <Panel title={`Rule packs (${packs.length})`} bodyClassName="divide-y divide-border/60">
      {packs.length === 0 && (
        <p className="px-3 py-3 text-[12px] text-muted-foreground">
          No rule packs. Put pack files in a directory listed under <span className="mono">rules.dirs</span>;
          they load without a restart and start in monitor mode.
        </p>
      )}
      {packs.map((p) => (
        <PackRow key={p.source} pack={p} />
      ))}
      {builtin.length > 0 && (
        <p className="px-3 py-2 text-[11px] text-faint">
          Built in:{" "}
          {builtin.map((p) => (
            <span key={p.id} className="mr-2">
              <span className="mono">{p.id}</span> v{p.version} (data for {p.used_by})
            </span>
          ))}
        </p>
      )}
    </Panel>
  );
}

function PackRow({ pack: p }: { pack: PackInfo }) {
  const [open, setOpen] = useState(false);
  const setMode = useSetPackMode();
  const bt = usePackBacktest(p.id, open && !!p.backtest);
  const loaded = !p.error && !p.inactive;
  const b = p.backtest;
  return (
    <div className="px-3 py-2 text-[12px]">
      <div className="flex flex-wrap items-center gap-2">
        <button type="button" className="mono cursor-pointer font-medium" onClick={() => setOpen(!open)}>
          {p.id || "?"}
        </button>
        {p.version > 0 && <span className="text-muted-foreground">v{p.version}</span>}
        {loaded && (
          <Badge className={p.mode === "monitor" ? "" : "border-primary/50 text-primary"}>{p.mode}</Badge>
        )}
        {p.promoted && <span className="text-muted-foreground">(changed from {p.declared_mode})</span>}
        {p.error && <Badge className="border-destructive/50 text-destructive">failed</Badge>}
        {p.inactive && <Badge>inactive</Badge>}
        <span className="mono min-w-0 flex-1 truncate text-faint">{p.source}</span>
        {loaded && p.mode === "monitor" && (
          <Button
            size="sm"
            busy={setMode.isPending}
            onClick={() => setMode.mutate({ id: p.id, verb: "promote" })}
          >
            Promote to enforce
          </Button>
        )}
        {loaded && p.mode === "enforce" && (
          <Button
            size="sm"
            busy={setMode.isPending}
            onClick={() => setMode.mutate({ id: p.id, verb: "demote" })}
          >
            Back to monitor
          </Button>
        )}
      </div>
      {p.description && <p className="mt-0.5 text-muted-foreground">{p.description}</p>}
      {p.error && <p className="mono mt-1 whitespace-pre-wrap break-words text-destructive">{p.error}</p>}
      {p.inactive && <p className="mt-1 text-muted-foreground">{p.inactive}</p>}
      {loaded && (
        <p className="mt-1 text-muted-foreground">
          {!b ? (
            "Backtest pending…"
          ) : b.error ? (
            <span className="text-destructive">Backtest failed: {b.error}</span>
          ) : (
            <>
              In the last {Math.round((Date.parse(b.until) - Date.parse(b.since)) / 86_400_000)} days it would
              have blocked <span className="tnum text-foreground">{b.would_block}</span>
              {b.would_ask > 0 && <> and asked about {b.would_ask}</>} (fired {b.fires}× for {b.distinct_keys}{" "}
              sources
              {b.would_deny > 0 && (
                <span className="text-destructive">
                  ; refused {b.would_deny}, e.g. never_touch: maybe too broad
                </span>
              )}
              ). Backtested <TimeAgo time={b.at} />.{" "}
              <button
                type="button"
                className="cursor-pointer text-primary hover:underline"
                onClick={() => setOpen(!open)}
              >
                {open ? "hide matches" : "show matches"}
              </button>
            </>
          )}
        </p>
      )}
      {open && b && (
        <div className="mt-2">
          {bt.data?.result ? (
            <Simulation result={bt.data.result} />
          ) : bt.error ? (
            <ErrorNote error={bt.error} />
          ) : (
            <Spinner />
          )}
        </div>
      )}
      {loaded && p.rules && p.rules.length > 0 && (
        <p className="mt-1 text-faint">
          Rules: <span className="mono">{p.rules.join(", ")}</span>
        </p>
      )}
    </div>
  );
}
