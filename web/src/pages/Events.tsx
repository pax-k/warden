import { useInfiniteQuery } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { useTable } from "@tanstack/react-table";
import { useVirtualizer } from "@tanstack/react-virtual";
import { Search } from "lucide-react";
import { type FormEvent, useEffect, useMemo, useRef, useState } from "react";
import { Input } from "@/components/ui/input";
import { api } from "../api/client";
import {
  type Kind,
  KindAuthFail,
  KindAuthInvalid,
  KindAuthOK,
  KindAuthPreauth,
  KindFileCreated,
  KindFileYara,
  KindHarden,
  KindHTTPRequest,
  KindIntegrationFinding,
  KindProcExec,
  KindServiceFault,
} from "../api/gen/model";
import { useHistogram } from "../api/queries";
import type { Event } from "../api/types";
import { type Column, columnHelper, features } from "../components/DataTable";
import { EventChart, kindColor } from "../components/EventChart";
import {
  Button,
  Choice,
  cn,
  Empty,
  ErrorNote,
  IpChip,
  inputClass,
  PageHeader,
  Panel,
  Spinner,
} from "../components/kit";
import { dayClock, fullTime } from "../lib/format";

export interface EventSearch {
  q?: string;
  src_ip?: string;
  user?: string;
  kind?: string;
  container?: string;
  since?: string;
}

/** Every event kind the daemon declares (pkg/model), from the generated types. */
const KINDS: Kind[] = [
  KindAuthFail,
  KindAuthInvalid,
  KindAuthPreauth,
  KindAuthOK,
  KindHTTPRequest,
  KindServiceFault,
  KindProcExec,
  KindFileCreated,
  KindFileYara,
  KindHarden,
  KindIntegrationFinding,
];
const RANGES = ["15m", "1h", "6h", "24h", "7d"];

const GRID = "grid grid-cols-[9.5rem_11rem_10rem_6rem_1fr] gap-2";

const col = columnHelper<Event>();
const eventColumns: Column<Event>[] = [
  col.accessor("time", {
    header: "Time",
    enableSorting: false,
    cell: (c) => (
      <time className="tnum mono text-faint" title={fullTime(c.getValue())}>
        {dayClock(c.getValue())}
      </time>
    ),
  }),
  col.accessor("kind", {
    header: "Kind",
    enableSorting: false,
    cell: (c) => (
      <span className="mono inline-flex items-center gap-1.5">
        <span className="size-1.5 shrink-0 rounded-full" style={{ background: kindColor(c.getValue()) }} />
        {c.getValue()}
      </span>
    ),
  }),
  col.accessor((e) => e.src_ip ?? "", {
    id: "src_ip",
    header: "Source",
    enableSorting: false,
    cell: (c) => (c.getValue() ? <IpChip addr={c.getValue()} /> : <span className="text-faint">—</span>),
  }),
  col.accessor((e) => e.user ?? "", {
    id: "user",
    header: "User",
    enableSorting: false,
    cell: (c) =>
      c.getValue() ? <span className="mono">{c.getValue()}</span> : <span className="text-faint">—</span>,
  }),
  // Container names come from the Docker daemon's journal fields (R7).
  col.accessor((e) => e.fields?.container ?? "", {
    id: "container",
    header: "Container",
    enableSorting: false,
    cell: (c) =>
      c.getValue() ? <span className="mono">{c.getValue()}</span> : <span className="text-faint">—</span>,
  }),
  // Attacker-controlled text: rendered as plain text only.
  col.accessor("raw", {
    header: "Raw line",
    enableSorting: false,
    cell: (c) => <span className="mono text-muted-foreground">{c.getValue()}</span>,
  }),
];

export function Events({ search }: { search: EventSearch }) {
  const navigate = useNavigate();
  const [draft, setDraft] = useState(search);
  useEffect(() => setDraft(search), [search]);
  const since = search.since ?? "24h";
  const filter = {
    q: search.q,
    src_ip: search.src_ip,
    user: search.user,
    kind: search.kind,
    container: search.container,
    since,
  };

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
  const rows = useMemo(() => q.data?.pages.flatMap((p) => p.events) ?? [], [q.data]);
  const [openId, setOpenId] = useState<string>();
  // Rows arrive newest-first from the server, a page at a time; the table
  // supplies the column model and the virtualizer decides what is mounted.
  const table = useTable({ features, data: rows, columns: eventColumns, getRowId: (e) => e.id });
  const tableRows = table.getRowModel().rows;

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
          <Input
            aria-label="Search raw log text"
            placeholder="Search raw log text…"
            className={`${inputClass} w-full pl-8`}
            value={draft.q ?? ""}
            onChange={(e) => setDraft({ ...draft, q: e.target.value })}
          />
        </div>
        <Input
          aria-label="Source address"
          placeholder="Source IP"
          className={`${inputClass} mono w-40`}
          value={draft.src_ip ?? ""}
          onChange={(e) => setDraft({ ...draft, src_ip: e.target.value.trim() })}
        />
        <Input
          aria-label="User"
          placeholder="User"
          className={`${inputClass} w-28`}
          value={draft.user ?? ""}
          onChange={(e) => setDraft({ ...draft, user: e.target.value.trim() })}
        />
        <Input
          aria-label="Container"
          placeholder="Container"
          className={`${inputClass} mono w-32`}
          value={draft.container ?? ""}
          onChange={(e) => setDraft({ ...draft, container: e.target.value.trim() })}
        />
        <Choice
          label="Kind"
          value={search.kind ?? ""}
          onChange={(v) => apply({ ...draft, kind: v })}
          options={[{ value: "", label: "Any kind" }, ...KINDS.map((k) => ({ value: k, label: k }))]}
        />
        <Choice
          label="Time range"
          value={since}
          onChange={(v) => apply({ ...draft, since: v })}
          options={RANGES.map((r) => ({ value: r, label: `last ${r}` }))}
        />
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
        {table.getHeaderGroups().map((group) => (
          <div
            key={group.id}
            className={cn(
              GRID,
              "shrink-0 border-b border-border px-4 py-2 text-[12px] text-muted-foreground",
            )}
          >
            {group.headers.map((header) => (
              <span key={header.id}>
                <table.FlexRender header={header} />
              </span>
            ))}
          </div>
        ))}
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
                const row = tableRows[v.index];
                const e = row?.original;
                return (
                  <div
                    key={v.key}
                    data-index={v.index}
                    ref={virt.measureElement}
                    className="absolute top-0 left-0 w-full"
                    style={{ transform: `translateY(${v.start}px)` }}
                  >
                    {row && e ? (
                      <div
                        className={cn(
                          "cursor-pointer border-b border-border/40 px-3 py-1 text-[12px] hover:bg-muted/60",
                          openId === e.id && "bg-muted",
                        )}
                        onClick={() => setOpenId(openId === e.id ? undefined : e.id)}
                      >
                        <div className={cn(GRID, "items-baseline")}>
                          {row.getAllCells().map((cell) => (
                            <span
                              key={cell.id}
                              className={cn(
                                "min-w-0",
                                cell.column.id === "raw" && openId === e.id
                                  ? "break-all whitespace-pre-wrap"
                                  : "truncate",
                              )}
                            >
                              <table.FlexRender cell={cell} />
                            </span>
                          ))}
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
