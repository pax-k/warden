import { Link, useNavigate } from "@tanstack/react-router";
import { type FormEvent, useState } from "react";
import { useIntelCheck, useIntelLists, useNow } from "../api/queries";
import type { IntelCheck, IntelList } from "../api/types";
import {
  Badge,
  Button,
  Empty,
  ErrorNote,
  Hint,
  inputClass,
  LEVEL,
  PageHeader,
  Panel,
  Spinner,
  TimeAgo,
} from "../components/kit";
import { fullTime, relativeTime, shortDate } from "../lib/format";

const hour = 3_600_000_000_000;

function every(ns: number): string {
  if (!ns) return "—";
  const h = ns / hour;
  return h >= 24 ? `${Math.round(h / 24)}d` : `${Math.round(h)}h`;
}

const STATE: Record<string, { text: string; tone: string; hint: string }> = {
  ok: { text: "in use", tone: "border-ok/40 bg-ok/10 text-ok", hint: "Loaded and used for enrichment." },
  missing: {
    text: "not downloaded",
    tone: "border-warn/40 bg-warn/10 text-warn",
    hint: "Run `warden intel update`, or enable warden-intel.timer.",
  },
  expired: {
    text: "too old",
    tone: "border-destructive/40 bg-destructive/10 text-destructive",
    hint: "Older than its max_age, so warden stopped using it.",
  },
  broken: {
    text: "does not load",
    tone: "border-destructive/40 bg-destructive/10 text-destructive",
    hint: "The file is unreadable and there is no last good copy.",
  },
  kept: {
    text: "last good copy",
    tone: "border-warn/40 bg-warn/10 text-warn",
    hint: "The latest download did not load; the previous copy is still used.",
  },
};

function StateBadge({ l }: { l: IntelList }) {
  const s = STATE[l.state] ?? { text: l.state, tone: "", hint: "" };
  return (
    <Hint text={l.problem || s.hint}>
      <span className="inline-flex gap-1">
        <Badge className={s.tone}>{s.text}</Badge>
        {l.late && <Badge className="border-warn/40 bg-warn/10 text-warn">late</Badge>}
      </span>
    </Hint>
  );
}

function host(url: string): string {
  try {
    const u = new URL(url);
    return u.protocol === "file:" ? u.pathname : u.host;
  } catch {
    return url;
  }
}

/** Where warden's IP intelligence comes from, and what it says about one address now. */
export function Intel() {
  const q = useIntelLists();
  const now = useNow();
  const lists = q.data ?? [];
  const inUse = lists.filter((l) => l.state === "ok" || l.state === "kept").length;
  const problems = lists.filter((l) => l.state !== "ok" || l.late).length;
  const newest =
    lists
      .map((l) => l.updated)
      .filter((u) => u && !u.startsWith("0001"))
      .sort()
      .at(-1) ?? "";

  return (
    <div className="mx-auto flex max-w-[1300px] flex-col gap-3">
      <PageHeader
        title="Intel"
        sub="The IP reputation lists that enrich every event: who publishes each one, its licence and how fresh the copy in use is. warden-intel.timer refreshes them; warden intel lists shows the other datasets (GeoIP, CDN ranges, KEV and EPSS, warninglists)."
      />
      <div className="grid grid-cols-2 gap-2 lg:grid-cols-4">
        <div className="rounded-xl bg-card px-4 py-3">
          <div className="text-[11px] text-muted-foreground">Lists configured</div>
          <div className="tnum mt-1 text-2xl font-semibold">{lists.length}</div>
        </div>
        <div className="rounded-xl bg-card px-4 py-3">
          <div className="text-[11px] text-muted-foreground">In use</div>
          <div className="tnum mt-1 text-2xl font-semibold">{inUse}</div>
        </div>
        <div className="rounded-xl bg-card px-4 py-3">
          <div className="text-[11px] text-muted-foreground">Need attention</div>
          <div className={`tnum mt-1 text-2xl font-semibold ${problems ? "text-warn" : "text-faint"}`}>
            {problems}
          </div>
        </div>
        <div className="rounded-xl bg-card px-4 py-3">
          <div className="text-[11px] text-muted-foreground">Newest download</div>
          <div className="mt-1 text-2xl font-semibold">{newest ? relativeTime(newest, now) : "—"}</div>
        </div>
      </div>

      <CheckPanel />

      <Panel title="IP lists" bodyClassName="overflow-x-auto">
        {q.error ? (
          <ErrorNote error={q.error} />
        ) : !q.data ? (
          <Spinner />
        ) : lists.length === 0 ? (
          <Empty title="No IP lists configured">
            Add lists under <span className="mono">enricher.iplist</span> in warden.yaml, then run{" "}
            <span className="mono">warden intel update</span>.
          </Empty>
        ) : (
          <table className="w-full text-[12px]">
            <thead className="text-left text-[11px] text-muted-foreground">
              <tr className="border-b border-border">
                <th className="px-3 py-2 font-medium">List</th>
                <th className="px-3 py-2 font-medium">Provider</th>
                <th className="px-3 py-2 font-medium">Weight</th>
                <th className="px-3 py-2 font-medium">State</th>
                <th className="px-3 py-2 text-right font-medium">Prefixes</th>
                <th className="px-3 py-2 font-medium">Downloaded</th>
                <th className="px-3 py-2 font-medium">Source</th>
                <th className="px-3 py-2 font-medium">Licence</th>
              </tr>
            </thead>
            <tbody>
              {lists.map((l) => (
                <tr key={l.name} className="border-b border-border/60 align-top last:border-0">
                  <td className="mono px-3 py-2">
                    {l.name}
                    {l.block_set && (
                      <Hint text="Also a feed set: it can block the whole list in the kernel (Rules → Feeds).">
                        <span className="ml-1.5">
                          <Badge>feed set</Badge>
                        </span>
                      </Hint>
                    )}
                  </td>
                  <td className="px-3 py-2">{l.provider}</td>
                  <td className="px-3 py-2">
                    {l.anon ? (
                      <Hint
                        text={`An anonymiser list: listed addresses get net.anon=${l.anon}, not a reputation hit.`}
                      >
                        <span className="mono">net.anon={l.anon}</span>
                      </Hint>
                    ) : (
                      <Hint text="How sure a listed address is hostile (0-3). Policy and rules can match it.">
                        <span>
                          {LEVEL[l.confidence] ?? l.confidence} ({l.confidence}/3)
                        </span>
                      </Hint>
                    )}
                  </td>
                  <td className="px-3 py-2">
                    <StateBadge l={l} />
                  </td>
                  <td className="tnum px-3 py-2 text-right">{l.prefixes.toLocaleString("en-US")}</td>
                  <td className="px-3 py-2 whitespace-nowrap">
                    {l.updated && !l.updated.startsWith("0001") ? (
                      <TimeAgo time={l.updated} />
                    ) : (
                      <span className="text-faint">never</span>
                    )}
                    <div className="text-[11px] text-faint">every {every(l.refresh)}</div>
                  </td>
                  <td className="mono max-w-[16rem] truncate px-3 py-2 text-muted-foreground" title={l.url}>
                    {host(l.url)}
                  </td>
                  <td className="max-w-[18rem] px-3 py-2 text-muted-foreground">{l.licence || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
    </div>
  );
}

function CheckPanel() {
  const [input, setInput] = useState("");
  const [addr, setAddr] = useState("");
  const q = useIntelCheck(addr);
  const navigate = useNavigate();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setAddr(input.trim());
  };
  return (
    <Panel title="Check an address" bodyClassName="space-y-2 p-3">
      <form onSubmit={submit} className="flex flex-wrap gap-2">
        <input
          id="intel-check"
          aria-label="IP address"
          className={`${inputClass} mono w-64`}
          placeholder="198.51.100.23"
          value={input}
          onChange={(e) => setInput(e.target.value)}
        />
        <Button type="submit" variant="primary" disabled={!input.trim()}>
          Check
        </Button>
        {addr && (
          <Button type="button" onClick={() => navigate({ to: "/ips/$addr", params: { addr } })}>
            Open its page
          </Button>
        )}
      </form>
      {addr && q.error && <ErrorNote error={q.error} />}
      {addr && q.data && <IntelNow check={q.data} />}
    </Panel>
  );
}

/** What the lists say about one address now, as of each copy's download. */
export function IntelNow({ check }: { check: IntelCheck }) {
  if (check.lists.length === 0 && !check.benign?.length) {
    return (
      <p className="text-[12px] text-muted-foreground">Not on any configured list or warninglist now.</p>
    );
  }
  return (
    <ul className="space-y-1 text-[12px]">
      {check.lists.map((h) => (
        <li key={h.list} className="flex flex-wrap items-center gap-2">
          <Badge
            className={
              h.anon ? "text-muted-foreground" : "border-destructive/40 bg-destructive/10 text-destructive"
            }
          >
            {h.list}
          </Badge>
          <span className="text-muted-foreground">
            {h.provider}
            {h.anon ? ` · anonymiser (${h.anon})` : ` · confidence ${h.confidence}/3`}
          </span>
          <span className="text-faint" title={fullTime(h.updated)}>
            · per the copy downloaded {shortDate(h.updated)}
          </span>
        </li>
      ))}
      {check.benign?.map((b) => (
        <li key={b} className="flex flex-wrap items-center gap-2">
          <Badge className="text-muted-foreground">{b}</Badge>
          <span className="text-muted-foreground">warninglist: a CDN, crawler or research scanner</span>
        </li>
      ))}
      <li className="pt-1 text-[11px] text-faint">
        Events keep the lists they matched when stored; this is the state of the lists now.{" "}
        <Link to="/intel" className="text-primary hover:underline">
          All lists
        </Link>
      </li>
    </ul>
  );
}
