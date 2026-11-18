import { Link } from "@tanstack/react-router";
import { Pause, Play } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { api } from "../api/client";
import {
  useActions,
  useBans,
  useGeo,
  useHistogram,
  useIncidents,
  useNow,
  useStatus,
  useTop,
  useUnban,
} from "../api/queries";
import { useStream } from "../api/stream";
import type { Event } from "../api/types";
import { ActionCard } from "../components/ActionCard";
import { EventChart, kindColor } from "../components/EventChart";
import {
  Button,
  cn,
  Empty,
  ErrorNote,
  IpChip,
  PageHeader,
  Panel,
  SeverityBadge,
  Spinner,
  Stat,
  StatusBadge,
  TimeAgo,
} from "../components/kit";
import { SourcesMap } from "../components/SourcesMap";
import { WatchesPanel } from "../components/Watches";
import { clockTime, compactNumber, countdown, ipFromKey } from "../lib/format";

const RANGES = ["1h", "6h", "24h", "7d"] as const;
const FEED_MAX = 200;

export function Live() {
  const [range, setRange] = useState<(typeof RANGES)[number]>("24h");
  const status = useStatus();
  const hist = useHistogram({ since: range });
  const top = useTop({ since: range, limit: 8 });
  const incidents = useIncidents({ since: range, limit: 100 });
  const pending = useActions({ status: "pending", limit: 5 });
  const total = hist.data?.buckets.reduce((s, b) => s + b.total, 0) ?? 0;
  const open = incidents.data?.filter((i) => i.state !== "closed").length ?? 0;
  const worst = incidents.data?.find((i) => i.severity === "critical" || i.severity === "high");

  return (
    <div className="mx-auto flex max-w-[1500px] flex-col gap-3">
      <PageHeader
        title="Live"
        sub={
          total === 0 && !hist.isLoading
            ? `Quiet: nothing seen in the last ${range}.`
            : `What happened in the last ${range}.`
        }
      >
        <div className="flex rounded-md border border-input" role="group" aria-label="Time range">
          {RANGES.map((r) => (
            <button
              key={r}
              type="button"
              onClick={() => setRange(r)}
              aria-pressed={r === range}
              className={cn(
                "tnum h-7 cursor-pointer px-2.5 text-[12px] first:rounded-l-md last:rounded-r-md",
                r === range ? "bg-muted text-foreground" : "text-muted-foreground hover:text-foreground",
              )}
            >
              {r}
            </button>
          ))}
        </div>
      </PageHeader>

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat
          label={`Events (${range})`}
          value={compactNumber(total)}
          hint={`${Object.keys(top.data?.kinds ?? {}).length} kinds, ${top.data?.sources.length ?? 0}+ sources`}
        />
        <Stat
          label={`Incidents (${range})`}
          value={incidents.data?.length ?? "…"}
          hint={worst ? `worst: ${worst.severity} ${worst.key}` : `${open} still open`}
          tone={worst ? "warn" : undefined}
        />
        <Stat
          label="Blocked now"
          value={status.data?.counts.bans_active ?? "…"}
          hint={status.data?.mode === "dryrun" ? "dry run: recorded only" : "active bans with a TTL"}
        />
        <Stat
          label="Awaiting approval"
          value={status.data?.counts.actions_pending ?? "…"}
          tone={(status.data?.counts.actions_pending ?? 0) > 0 ? "warn" : undefined}
          hint="proposals that need your decision"
        />
      </div>

      <Panel title="Events over time" bodyClassName="p-3">
        {hist.error ? <ErrorNote error={hist.error} /> : <EventChart data={hist.data} />}
      </Panel>

      <SourcesMap range={range} />

      {(pending.data?.length ?? 0) > 0 && (
        <Panel
          title="Needs your decision"
          actions={
            <Link to="/actions" className="text-[12px] text-primary hover:underline">
              all approvals
            </Link>
          }
          bodyClassName="grid gap-2 p-2 xl:grid-cols-2"
        >
          {pending.data!.map((a) => (
            <ActionCard key={a.id} action={a} compact />
          ))}
        </Panel>
      )}

      <div className="grid gap-3 xl:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
        <Feed />
        <div className="flex min-w-0 flex-col gap-3">
          <WatchesPanel />
          <TopSources range={range} />
          <ActiveBans />
          <Panel
            title="Recent incidents"
            actions={
              <Link to="/incidents" className="text-[12px] text-primary hover:underline">
                all
              </Link>
            }
          >
            {incidents.isLoading ? (
              <Spinner />
            ) : incidents.data?.length ? (
              <ul>
                {incidents.data.slice(0, 6).map((inc) => (
                  <li
                    key={inc.id}
                    className="flex items-center gap-2 border-b border-border/60 px-3 py-1.5 last:border-0"
                  >
                    <SeverityBadge severity={inc.severity} />
                    <Link
                      to="/incidents/$id"
                      params={{ id: inc.id }}
                      className="mono min-w-0 flex-1 truncate hover:text-primary"
                    >
                      {ipFromKey(inc.key) ?? inc.key}
                    </Link>
                    <StatusBadge status={inc.state} />
                    <TimeAgo time={inc.updated} className="text-[11px]" />
                  </li>
                ))}
              </ul>
            ) : (
              <Empty title="No incidents">Nothing crossed a rule threshold in this window.</Empty>
            )}
          </Panel>
        </div>
      </div>
    </div>
  );
}

/** The streaming event feed. Hovering or scrolling pauses it so rows hold still. */
function Feed() {
  const stream = useStream();
  const [rows, setRows] = useState<Event[]>([]);
  const [queued, setQueued] = useState(0);
  const [paused, setPaused] = useState(false);
  const [fresh, setFresh] = useState<Set<string>>(new Set());
  const buffer = useRef<Event[]>([]);
  const pausedRef = useRef(false);
  pausedRef.current = paused;

  useEffect(() => {
    let alive = true;
    api
      .events({ limit: 60 })
      .then((p) => alive && setRows((cur) => (cur.length ? cur : p.events)))
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    const flush = () => {
      if (!buffer.current.length) return;
      const add = buffer.current.reverse();
      buffer.current = [];
      setQueued(0);
      setFresh(new Set(add.map((e) => e.id)));
      setRows((cur) => [...add, ...cur].slice(0, FEED_MAX));
    };
    const unsub = stream.subscribe((u) => {
      if (u.type !== "event") return;
      buffer.current.push(u.data);
      if (buffer.current.length > FEED_MAX) buffer.current.shift();
      if (pausedRef.current) setQueued(buffer.current.length);
    });
    // Batch at a readable cadence instead of re-rendering per event.
    const id = setInterval(() => !pausedRef.current && flush(), 500);
    return () => {
      unsub();
      clearInterval(id);
    };
  }, [stream]);

  return (
    <Panel
      title="Event feed"
      className="max-h-[38rem]"
      bodyClassName="overflow-auto"
      actions={
        <>
          {paused && queued > 0 && (
            <span className="tnum rounded-full bg-primary/15 px-2 text-[11px] font-medium text-primary">
              {queued} new
            </span>
          )}
          <Button size="sm" variant="ghost" onClick={() => setPaused((p) => !p)} aria-pressed={paused}>
            {paused ? <Play className="size-3" /> : <Pause className="size-3" />}
            {paused ? "Resume" : "Pause"}
          </Button>
          <Link to="/events" className="text-[12px] text-primary hover:underline">
            search
          </Link>
        </>
      }
    >
      {rows.length === 0 ? (
        <Empty title="No events yet">Events appear here as the daemon parses log lines.</Empty>
      ) : (
        <ul onMouseEnter={() => setPaused(true)} onMouseLeave={() => setPaused(false)}>
          {rows.map((e) => (
            <li
              key={e.id}
              className={cn(
                "grid grid-cols-[4.5rem_10.5rem_9.5rem_1fr] items-baseline gap-2 border-b border-border/40 px-3 py-1 text-[12px]",
                fresh.has(e.id) && "row-in",
              )}
            >
              <time className="tnum mono text-faint" title={e.time}>
                {clockTime(e.time)}
              </time>
              <span className="mono inline-flex items-center gap-1.5 truncate">
                <span className="size-1.5 shrink-0 rounded-full" style={{ background: kindColor(e.kind) }} />
                {e.kind}
              </span>
              <span className="truncate">
                {e.src_ip ? <IpChip addr={e.src_ip} /> : <span className="text-faint">—</span>}
              </span>
              <span className="mono truncate text-muted-foreground" title={e.raw}>
                {e.raw}
              </span>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

function TopSources({ range }: { range: string }) {
  const top = useTop({ since: range, limit: 8 });
  const max = Math.max(1, ...(top.data?.sources.map((s) => s.count) ?? [1]));
  const geo = useGeo(top.data?.sources.map((s) => s.src_ip) ?? []);
  return (
    <Panel title={`Top sources (${range})`}>
      {top.isLoading ? (
        <Spinner />
      ) : top.data?.sources.length ? (
        <ul className="py-1">
          {top.data.sources.map((s) => (
            <li key={s.src_ip} className="grid grid-cols-[10rem_1fr_3rem] items-center gap-2 px-3 py-1">
              <span className="flex min-w-0 items-center gap-1">
                <IpChip addr={s.src_ip} className="truncate" />
                {geo.data?.results[s.src_ip]?.country && (
                  <span
                    className="mono text-[10px] text-faint"
                    title={geo.data.results[s.src_ip]?.country_name}
                  >
                    {geo.data.results[s.src_ip]?.country}
                  </span>
                )}
              </span>
              <div className="h-1.5 rounded-full bg-muted" aria-hidden>
                <div
                  className="h-full rounded-full bg-[#3987e5]"
                  style={{ width: `${(s.count / max) * 100}%` }}
                />
              </div>
              <span className="tnum text-right">{compactNumber(s.count)}</span>
            </li>
          ))}
        </ul>
      ) : (
        <Empty title="No sources" />
      )}
    </Panel>
  );
}

function ActiveBans() {
  const bans = useBans();
  const unban = useUnban();
  const now = useNow();
  const list = bans.data ?? [];
  return (
    <Panel
      title={`Active bans (${list.length})`}
      actions={
        <Link to="/actions" className="text-[12px] text-primary hover:underline">
          manage
        </Link>
      }
    >
      {bans.isLoading ? (
        <Spinner />
      ) : list.length ? (
        <ul>
          {list.slice(0, 8).map((b) => (
            <li
              key={b.action_id}
              className="flex items-center gap-2 border-b border-border/60 px-3 py-1.5 last:border-0"
            >
              <IpChip addr={b.target} />
              <span className="tnum ml-auto text-[12px] text-muted-foreground" title={b.expires}>
                {countdown(b.expires, now)}
              </span>
              <Button
                size="sm"
                variant="ghost"
                busy={unban.isPending && unban.variables === b.target}
                onClick={() => unban.mutate(b.target)}
              >
                Unban
              </Button>
            </li>
          ))}
        </ul>
      ) : (
        <Empty title="Nothing is blocked" />
      )}
      {unban.error && <ErrorNote error={unban.error} />}
    </Panel>
  );
}
