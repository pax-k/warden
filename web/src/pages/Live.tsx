import { Link } from "@tanstack/react-router";
import { Pause, Play } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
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
import type { Event, Histogram, Incident, Severity } from "../api/types";
import { ActionCard } from "../components/ActionCard";
import { EventChart, kindColor } from "../components/EventChart";
import { AttackGlobe } from "../components/Globe";
import {
  Button,
  cn,
  Empty,
  ErrorNote,
  IpChip,
  Panel,
  SeverityDot,
  Spinner,
  Stat,
  StatusBadge,
  TimeAgo,
} from "../components/kit";
import { WatchesPanel } from "../components/Watches";
import { clockTime, compactNumber, countdown, ipFromKey, severityRank } from "../lib/format";

const RANGES = ["1h", "6h", "24h", "7d"] as const;
const FEED_MAX = 200;

/** Threat level from the worst incident still open, raised while decisions wait. */
const LEVELS = [
  { name: "Quiet", text: "text-ok", bar: "bg-ok", ring: "shadow-[0_0_0_4px_rgba(127,217,154,0.15)]" },
  {
    name: "Low",
    text: "text-[#8cc8ff]",
    bar: "bg-sev-low",
    ring: "shadow-[0_0_0_4px_rgba(90,176,255,0.15)]",
  },
  {
    name: "Guarded",
    text: "text-[#f5d77a]",
    bar: "bg-sev-medium",
    ring: "shadow-[0_0_0_4px_rgba(242,201,76,0.15)]",
  },
  {
    name: "Elevated",
    text: "text-[#ffb870]",
    bar: "bg-sev-high",
    ring: "shadow-[0_0_0_4px_rgba(255,159,67,0.15)]",
  },
  {
    name: "Severe",
    text: "text-[#ff8a8a]",
    bar: "bg-sev-critical",
    ring: "shadow-[0_0_0_4px_rgba(255,107,107,0.18)]",
  },
] as const;
const LEVEL_OF: Record<Severity, number> = { info: 1, low: 1, medium: 2, high: 3, critical: 4 };

function threatLevel(open: Incident[], pending: number): number {
  let level = 0;
  for (const i of open) level = Math.max(level, LEVEL_OF[i.severity]);
  return pending > 0 ? Math.max(level, 2) : level;
}

/** Every bucket of a histogram, empty ones included, oldest first. */
function bucketTimes(h: Histogram): number[] {
  const step = h.bucket_seconds * 1000;
  const start = Math.floor(Date.parse(h.since) / step) * step;
  const n = Math.max(1, Math.min(2000, Math.ceil((Date.parse(h.until) - start) / step)));
  return Array.from({ length: n }, (_, i) => start + i * step);
}

function eventSpark(h: Histogram | undefined): number[] | undefined {
  if (!h) return undefined;
  const byTime = new Map(h.buckets.map((b) => [Date.parse(b.time), b.total]));
  return bucketTimes(h).map((t) => byTime.get(t) ?? 0);
}

function incidentSpark(h: Histogram | undefined, incidents: Incident[] | undefined): number[] | undefined {
  if (!h || !incidents) return undefined;
  const times = bucketTimes(h);
  const step = h.bucket_seconds * 1000;
  const counts = times.map(() => 0);
  for (const inc of incidents) {
    const i = Math.floor((Date.parse(inc.opened) - times[0]!) / step);
    if (i >= 0 && i < counts.length) counts[i]! += 1;
  }
  return counts;
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

export function Live() {
  const [range, setRange] = useState<(typeof RANGES)[number]>("24h");
  const status = useStatus();
  const hist = useHistogram({ since: range });
  const top = useTop({ since: range, limit: 100 });
  const incidents = useIncidents({ since: range, limit: 100 });
  const pending = useActions({ status: "pending", limit: 5 });
  const total = hist.data?.buckets.reduce((s, b) => s + b.total, 0) ?? 0;
  const openList = (incidents.data ?? []).filter((i) => i.state === "open");
  const worst = [...(incidents.data ?? [])].sort(
    (a, b) => severityRank[b.severity] - severityRank[a.severity],
  )[0];
  const waiting = status.data?.counts.actions_pending ?? 0;
  const blocked = status.data?.counts.bans_active ?? 0;
  const sourceCount = top.data?.sources.length ?? 0;
  const level = LEVELS[threatLevel(openList, waiting)]!;
  const levelIndex = LEVELS.indexOf(level);
  const sparkEvents = useMemo(() => eventSpark(hist.data), [hist.data]);
  const sparkIncidents = useMemo(() => incidentSpark(hist.data, incidents.data), [hist.data, incidents.data]);

  const headline =
    waiting > 0
      ? `${plural(waiting, "decision is", "decisions are")} waiting for you.`
      : openList.length > 0
        ? `${plural(openList.length, "open incident", "open incidents")}, nothing waiting for you.`
        : "All quiet.";
  const sub =
    total === 0 && !hist.isLoading
      ? `Nothing seen in the last ${range}.`
      : `${compactNumber(total)} events from ${sourceCount}${sourceCount >= 100 ? "+" : ""} ${sourceCount === 1 ? "source" : "sources"} in the last ${range}${blocked ? `; ${blocked} ${blocked === 1 ? "address" : "addresses"} blocked now` : ""}.`;

  return (
    <div className="mx-auto flex max-w-[1440px] flex-col gap-6">
      <header className="flex flex-wrap items-start gap-6">
        <div className="flex min-w-0 flex-[1_1_520px] flex-col gap-2">
          <div className="flex items-center gap-2 text-[12px] text-muted-foreground">
            <h1 className="text-[12px] font-medium text-muted-foreground">Live</h1>
            <span aria-hidden>·</span>
            <span className={cn("size-[7px] rounded-full", level.bar, level.ring)} aria-hidden />
            <span className={cn("font-medium", level.text)}>{level.name}</span>
            {openList.length > 0 && (
              <>
                <span aria-hidden>·</span>
                <Link to="/incidents" search={{ state: "open" }} className="hover:text-foreground">
                  {plural(openList.length, "open incident", "open incidents")}
                </Link>
              </>
            )}
          </div>
          <p className="text-[30px] leading-[1.15] font-semibold tracking-[-0.025em]">{headline}</p>
          <p className="max-w-[680px] text-[14px] text-muted-foreground">{sub}</p>
        </div>
        <div className="flex flex-col items-end gap-3">
          <div className="flex rounded-lg bg-card p-[3px]" role="group" aria-label="Time range">
            {RANGES.map((r) => (
              <button
                key={r}
                type="button"
                onClick={() => setRange(r)}
                aria-pressed={r === range}
                className={cn(
                  "tnum h-7 cursor-pointer rounded-md px-3 text-[12px] transition-colors",
                  r === range ? "bg-accent text-foreground" : "text-muted-foreground hover:text-foreground",
                )}
              >
                {r}
              </button>
            ))}
          </div>
          <div className="flex items-center gap-2.5">
            <span className="text-[11px] tracking-[0.08em] text-faint uppercase">Threat level</span>
            <div
              role="img"
              aria-label={`Threat level ${levelIndex} of 4: ${level.name}`}
              className="flex gap-[3px]"
            >
              {[1, 2, 3, 4].map((i) => (
                <span
                  key={i}
                  className={cn("h-1.5 w-[18px] rounded-sm", i <= levelIndex ? level.bar : "bg-accent")}
                />
              ))}
            </div>
            <span className={cn("text-[12px] font-medium", level.text)}>{level.name}</span>
          </div>
        </div>
      </header>

      <section
        aria-label={`Totals for the last ${range}`}
        className="grid grid-cols-2 overflow-hidden rounded-xl bg-card lg:grid-cols-4 lg:divide-x lg:divide-border"
      >
        <Stat
          bare
          label="Events"
          value={compactNumber(total)}
          spark={sparkEvents}
          sparkColor="#7aa2ff"
          hint={`${Object.keys(top.data?.kinds ?? {}).length} kinds from ${sourceCount} sources`}
        />
        <Stat
          bare
          label="Incidents"
          value={incidents.data?.length ?? "…"}
          spark={sparkIncidents}
          sparkColor="#ff9f43"
          hint={
            worst
              ? `worst: ${worst.severity}, ${ipFromKey(worst.key) ?? worst.key}`
              : "nothing crossed a threshold"
          }
        />
        <Stat
          bare
          label="Blocked now"
          value={status.data ? blocked : "…"}
          tone={blocked > 0 ? "bad" : undefined}
          hint={status.data?.mode === "dryrun" ? "dry run: recorded only" : "active bans with a TTL"}
        />
        <Stat
          bare
          label="Waiting for you"
          value={status.data ? waiting : "…"}
          tone={waiting > 0 ? "warn" : undefined}
          hint={waiting > 0 ? "proposals that need your decision" : "nothing to decide"}
        />
      </section>

      <div className="grid items-start gap-6 xl:grid-cols-[minmax(0,1.65fr)_minmax(0,1fr)]">
        <div className="flex min-w-0 flex-col gap-6">
          {(pending.data?.length ?? 0) > 0 && (
            <section aria-labelledby="needs-you" className="flex flex-col gap-3">
              <div className="flex items-baseline gap-3">
                <h2 id="needs-you" className="text-[15px] font-semibold tracking-[-0.01em]">
                  Needs you
                </h2>
                <span className="text-[12px] text-faint">
                  Proposals that policy sent to you for a decision.
                </span>
                <Link to="/actions" className="ml-auto text-[12px] text-primary hover:underline">
                  All approvals
                </Link>
              </div>
              <div className="flex flex-col gap-2.5">
                {pending.data!.map((a) => (
                  <ActionCard key={a.id} action={a} compact />
                ))}
              </div>
            </section>
          )}

          <Panel title="Activity" bodyClassName="px-4 pb-4">
            {hist.error ? <ErrorNote error={hist.error} /> : <EventChart data={hist.data} height={170} />}
          </Panel>

          <Feed />
        </div>

        <aside className="flex min-w-0 flex-col gap-6">
          <AttackGlobe range={range} />
          <ActiveBans />
          <TopSources range={range} />
          <RecentIncidents incidents={incidents.data} loading={incidents.isLoading} />
          <WatchesPanel />
        </aside>
      </div>
    </div>
  );
}

function RecentIncidents({ incidents, loading }: { incidents?: Incident[]; loading: boolean }) {
  return (
    <Panel
      title="Recent incidents"
      actions={
        <Link to="/incidents" className="text-[12px] text-primary hover:underline">
          All
        </Link>
      }
      bodyClassName="px-2 pb-2"
    >
      {loading ? (
        <Spinner />
      ) : incidents?.length ? (
        <ul>
          {incidents.slice(0, 6).map((inc) => (
            <li key={inc.id}>
              <Link
                to="/incidents/$id"
                params={{ id: inc.id }}
                className="grid grid-cols-[10px_minmax(0,1fr)_auto_auto] items-center gap-2.5 rounded-lg px-2 py-2 transition-colors hover:bg-muted/60"
              >
                <SeverityDot severity={inc.severity} />
                <span className="flex min-w-0 flex-col">
                  <span className="mono truncate text-[12px]">{ipFromKey(inc.key) ?? inc.key}</span>
                  <span className="truncate text-[11px] text-faint">
                    {[...new Set((inc.signals ?? []).map((s) => s.rule_id))].join(", ")}
                  </span>
                </span>
                <StatusBadge status={inc.state} />
                <TimeAgo time={inc.updated} className="text-[11px]" />
              </Link>
            </li>
          ))}
        </ul>
      ) : (
        <Empty title="No incidents">Nothing crossed a rule threshold in this window.</Empty>
      )}
    </Panel>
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
      title={
        <span className="inline-flex items-center gap-2">
          Live feed
          <span
            className={cn("size-1.5 rounded-full", stream.connected ? "pulse-dot bg-ok" : "bg-destructive")}
            aria-hidden
          />
        </span>
      }
      className="max-h-[38rem]"
      bodyClassName="overflow-auto px-2 pb-2"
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
            Search events
          </Link>
        </>
      }
    >
      {rows.length === 0 ? (
        <Empty title="No events yet">Events appear here as the daemon parses log lines.</Empty>
      ) : (
        <ul
          className="rounded-lg bg-sunken py-1"
          onMouseEnter={() => setPaused(true)}
          onMouseLeave={() => setPaused(false)}
        >
          {rows.map((e) => (
            <li
              key={e.id}
              className={cn(
                "grid grid-cols-[4.5rem_11rem_9.5rem_1fr] items-baseline gap-3 px-3 py-[5px] text-[12px] transition-colors hover:bg-muted/50",
                fresh.has(e.id) && "row-in",
              )}
            >
              <time className="tnum mono text-faint" title={e.time}>
                {clockTime(e.time)}
              </time>
              <span className="mono inline-flex items-center gap-2 truncate text-[#c9cbd1]">
                <span className="size-1.5 shrink-0 rounded-[2px]" style={{ background: kindColor(e.kind) }} />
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
  const bans = useBans();
  const blocked = new Set((bans.data ?? []).map((b) => b.target));
  const max = Math.max(1, ...(top.data?.sources.map((s) => s.count) ?? [1]));
  const geo = useGeo(top.data?.sources.map((s) => s.src_ip) ?? []);
  return (
    <Panel
      title="Top sources"
      actions={<span className="text-[12px] text-faint">events, {range}</span>}
      bodyClassName="px-4 pb-3"
    >
      {top.isLoading ? (
        <Spinner />
      ) : top.data?.sources.length ? (
        <ul>
          {top.data.sources.map((s) => {
            const isBlocked = blocked.has(s.src_ip);
            const cc = geo.data?.results[s.src_ip]?.country;
            return (
              <li
                key={s.src_ip}
                className="grid grid-cols-[minmax(0,1fr)_2rem_2.5rem] items-center gap-3 border-b border-border/70 py-2 last:border-0"
              >
                <span className="flex min-w-0 flex-col gap-1.5">
                  <span className="flex min-w-0 items-center gap-2">
                    <IpChip addr={s.src_ip} className="-ml-1 truncate" />
                    {isBlocked && (
                      <span className="rounded-md bg-destructive/12 px-1.5 text-[10px] leading-4 text-[#ff8a8a]">
                        blocked
                      </span>
                    )}
                  </span>
                  <span className="h-[3px] rounded-full bg-muted" aria-hidden>
                    <span
                      className={cn(
                        "block h-full rounded-full",
                        isBlocked ? "bg-destructive" : "bg-[#4a4d57]",
                      )}
                      style={{ width: `${(s.count / max) * 100}%` }}
                    />
                  </span>
                </span>
                <span
                  className="mono text-[11px] text-faint"
                  title={geo.data?.results[s.src_ip]?.country_name}
                >
                  {cc ?? ""}
                </span>
                <span className="tnum text-right text-[#c9cbd1]">{compactNumber(s.count)}</span>
              </li>
            );
          })}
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
      title={`Blocked now${list.length ? ` (${list.length})` : ""}`}
      actions={
        <Link to="/actions" className="text-[12px] text-primary hover:underline">
          All bans
        </Link>
      }
      bodyClassName="px-4 pb-3"
    >
      {bans.isLoading ? (
        <Spinner />
      ) : list.length ? (
        <ul className="flex flex-col gap-3">
          {list.slice(0, 6).map((b) => {
            const span = Date.parse(b.expires) - Date.parse(b.applied);
            const left = Math.max(0, Date.parse(b.expires) - now);
            const pct = span > 0 ? Math.min(100, (left / span) * 100) : 0;
            return (
              <li key={b.action_id} className="flex flex-col gap-1.5">
                <div className="flex items-center gap-2">
                  <IpChip addr={b.target} className="-ml-1 text-[13px] font-medium" />
                  <Button
                    size="sm"
                    variant="ghost"
                    className="ml-auto"
                    busy={unban.isPending && unban.variables === b.target}
                    onClick={() => unban.mutate(b.target)}
                  >
                    Unban
                  </Button>
                </div>
                <div className="h-1 overflow-hidden rounded-full bg-muted" aria-hidden>
                  <div className="h-full rounded-full bg-destructive" style={{ width: `${pct}%` }} />
                </div>
                <div className="mono flex justify-between text-[11px] text-faint">
                  <span>applied {clockTime(b.applied)}</span>
                  <span title={b.expires}>{countdown(b.expires, now)} left</span>
                </div>
              </li>
            );
          })}
        </ul>
      ) : (
        <Empty title="Nothing is blocked" />
      )}
      {unban.error && <ErrorNote error={unban.error} />}
    </Panel>
  );
}
