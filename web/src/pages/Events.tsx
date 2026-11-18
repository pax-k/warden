import { useInfiniteQuery } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { useVirtualizer } from "@tanstack/react-virtual";
import { Search } from "lucide-react";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { api } from "../api/client";
import { useHistogram } from "../api/queries";
import { EventChart, kindColor } from "../components/EventChart";
import {
  Button,
  cn,
  Empty,
  ErrorNote,
  IpChip,
  inputClass,
  PageHeader,
  Panel,
  Spinner,
} from "../components/ui";
import { clockTime, fullTime } from "../lib/format";

export interface EventSearch {
  q?: string;
  src_ip?: string;
  user?: string;
  kind?: string;
  since?: string;
}

const KINDS = ["auth.fail", "auth.invalid_user", "auth.preauth_disconnect", "auth.ok", "http.req"];
const RANGES = ["15m", "1h", "6h", "24h", "7d"];

export function Events({ search }: { search: EventSearch }) {
  const navigate = useNavigate();
  const [draft, setDraft] = useState(search);
  useEffect(() => setDraft(search), [search]);
  const since = search.since ?? "24h";
  const filter = { q: search.q, src_ip: search.src_ip, user: search.user, kind: search.kind, since };

  const apply = (next: EventSearch) => {
    const clean = Object.fromEntries(Object.entries(next).filter(([, v]) => v)) as EventSearch;
    navigate({ to: "/events", search: clean, replace: true });
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    apply(draft);
  };

  const hist = useHistogram(filter, 60_000);
  const q = useInfiniteQuery({
    queryKey: ["events", filter],
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam }) => api.events({ ...filter, limit: 200, cursor: pageParam }),
    getNextPageParam: (last) => last.next_cursor,
  });
  const rows = q.data?.pages.flatMap((p) => p.events) ?? [];
  const [openId, setOpenId] = useState<string>();

  const parent = useRef<HTMLDivElement>(null);
  const virt = useVirtualizer({
    count: rows.length + (q.hasNextPage ? 1 : 0),
    getScrollElement: () => parent.current,
    estimateSize: () => 26,
    overscan: 20,
    measureElement: (el) => el.getBoundingClientRect().height,
  });
  const items = virt.getVirtualItems();
  const lastIndex = items.at(-1)?.index ?? 0;
  useEffect(() => {
    if (lastIndex >= rows.length - 1 && q.hasNextPage && !q.isFetchingNextPage) q.fetchNextPage();
  }, [lastIndex, rows.length, q.hasNextPage, q.isFetchingNextPage, q.fetchNextPage]);

  return (
    <div className="mx-auto flex h-full max-w-[1500px] flex-col gap-3">
      <PageHeader title="Events" sub="Every parsed log line within retention." />
      <form onSubmit={submit} className="flex flex-wrap items-center gap-2" role="search">
        <div className="relative min-w-56 flex-1">
          <Search className="pointer-events-none absolute top-2 left-2 size-4 text-faint" />
          <input
            aria-label="Search raw log text"
            placeholder="Search raw log text…"
            className={`${inputClass} w-full pl-8`}
            value={draft.q ?? ""}
            onChange={(e) => setDraft({ ...draft, q: e.target.value })}
          />
        </div>
        <input
          aria-label="Source address"
          placeholder="Source IP"
          className={`${inputClass} mono w-40`}
          value={draft.src_ip ?? ""}
          onChange={(e) => setDraft({ ...draft, src_ip: e.target.value.trim() })}
        />
        <input
          aria-label="User"
          placeholder="User"
          className={`${inputClass} w-28`}
          value={draft.user ?? ""}
          onChange={(e) => setDraft({ ...draft, user: e.target.value.trim() })}
        />
        <select
          aria-label="Kind"
          className={inputClass}
          value={search.kind ?? ""}
          onChange={(e) => apply({ ...draft, kind: e.target.value })}
        >
          <option value="">Any kind</option>
          {KINDS.map((k) => (
            <option key={k} value={k}>
              {k}
            </option>
          ))}
        </select>
        <select
          aria-label="Time range"
          className={inputClass}
          value={since}
          onChange={(e) => apply({ ...draft, since: e.target.value })}
        >
          {RANGES.map((r) => (
            <option key={r} value={r}>
              last {r}
            </option>
          ))}
        </select>
        <Button type="submit" variant="primary">
          Search
        </Button>
        {Object.values(search).some(Boolean) && (
          <Button variant="ghost" onClick={() => apply({})}>
            Clear
          </Button>
        )}
      </form>

      <Panel bodyClassName="p-3">
        {hist.error ? <ErrorNote error={hist.error} /> : <EventChart data={hist.data} height={90} />}
      </Panel>

      <Panel className="min-h-64 flex-1" bodyClassName="flex flex-col">
        <div className="grid shrink-0 grid-cols-[9.5rem_11rem_10rem_6rem_1fr] gap-2 border-b border-line px-3 py-1.5 text-[11px] font-medium tracking-wide text-muted uppercase">
          <span>Time</span>
          <span>Kind</span>
          <span>Source</span>
          <span>User</span>
          <span>Raw line</span>
        </div>
        {q.error ? (
          <ErrorNote error={q.error} />
        ) : q.isLoading ? (
          <Spinner />
        ) : rows.length === 0 ? (
          <Empty title="No events match">Try a longer time range or fewer filters.</Empty>
        ) : (
          <div ref={parent} className="min-h-0 flex-1 overflow-auto">
            <div style={{ height: virt.getTotalSize(), position: "relative" }}>
              {items.map((v) => {
                const e = rows[v.index];
                return (
                  <div
                    key={v.key}
                    data-index={v.index}
                    ref={virt.measureElement}
                    className="absolute top-0 left-0 w-full"
                    style={{ transform: `translateY(${v.start}px)` }}
                  >
                    {e ? (
                      <div
                        className={cn(
                          "cursor-pointer border-b border-line/40 px-3 py-1 text-[12px] hover:bg-raised/60",
                          openId === e.id && "bg-raised",
                        )}
                        onClick={() => setOpenId(openId === e.id ? undefined : e.id)}
                      >
                        <div className="grid grid-cols-[9.5rem_11rem_10rem_6rem_1fr] items-baseline gap-2">
                          <time className="tnum mono text-faint" title={fullTime(e.time)}>
                            {e.time.slice(5, 10)} {clockTime(e.time)}
                          </time>
                          <span className="mono inline-flex items-center gap-1.5 truncate">
                            <span
                              className="size-1.5 shrink-0 rounded-full"
                              style={{ background: kindColor(e.kind) }}
                            />
                            {e.kind}
                          </span>
                          <span className="truncate">
                            {e.src_ip ? <IpChip addr={e.src_ip} /> : <span className="text-faint">—</span>}
                          </span>
                          <span className="mono truncate">
                            {e.user || <span className="text-faint">—</span>}
                          </span>
                          <span
                            className={cn(
                              "mono text-muted",
                              openId === e.id ? "break-all whitespace-pre-wrap" : "truncate",
                            )}
                          >
                            {e.raw}
                          </span>
                        </div>
                        {openId === e.id && (
                          <dl className="mono mt-1.5 grid grid-cols-[9.5rem_1fr] gap-x-2 gap-y-0.5 pb-1 text-[11px]">
                            <dt className="text-faint">id</dt>
                            <dd>{e.id}</dd>
                            <dt className="text-faint">source</dt>
                            <dd>{e.source}</dd>
                            {Object.entries(e.fields ?? {}).map(([k, val]) => (
                              <div key={k} className="contents">
                                <dt className="text-faint">{k}</dt>
                                <dd className="break-all">{val}</dd>
                              </div>
                            ))}
                          </dl>
                        )}
                      </div>
                    ) : (
                      <div className="px-3 py-1 text-[12px] text-faint">Loading more…</div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </Panel>
    </div>
  );
}
