import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { api } from "../api/client";
import { useActions, useIncident, useIncidents } from "../api/queries";
import { type Event, type Incident, SEVERITIES, type Severity } from "../api/types";
import { ActionCard } from "../components/ActionCard";
import { useAsk } from "../components/chat-context";
import {
  Button,
  cn,
  Empty,
  ErrorNote,
  Field,
  IpChip,
  inputClass,
  PageHeader,
  Panel,
  SeverityBadge,
  Spinner,
  StatusBadge,
  TimeAgo,
} from "../components/ui";
import { clockTime, fullTime, ipFromKey } from "../lib/format";

export interface IncidentSearch {
  state?: string;
  min_severity?: Severity;
}

function isTyping(e: KeyboardEvent) {
  const el = e.target as HTMLElement | null;
  return !!el && ["INPUT", "TEXTAREA", "SELECT"].includes(el.tagName);
}

export function Incidents({ search }: { search: IncidentSearch }) {
  const navigate = useNavigate();
  const q = useIncidents({ state: search.state, min_severity: search.min_severity, limit: 200 });
  const [cursor, setCursor] = useState(0);
  const list = q.data ?? [];
  const setSearch = (patch: IncidentSearch) =>
    navigate({ to: "/incidents", search: { ...search, ...patch }, replace: true });

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (isTyping(e) || e.metaKey || e.ctrlKey) return;
      if (e.key === "j") setCursor((c) => Math.min(c + 1, Math.max(0, list.length - 1)));
      if (e.key === "k") setCursor((c) => Math.max(c - 1, 0));
      if (e.key === "Enter" && list[cursor])
        navigate({ to: "/incidents/$id", params: { id: list[cursor].id } });
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [list, cursor, navigate]);

  return (
    <div className="mx-auto max-w-[1300px]">
      <PageHeader title="Incidents" sub="Signals correlated by source. j / k to move, Enter to open.">
        <select
          aria-label="State"
          className={inputClass}
          value={search.state ?? ""}
          onChange={(e) => setSearch({ state: e.target.value || undefined })}
        >
          <option value="">Any state</option>
          <option value="open">Open</option>
          <option value="actioned">Actioned</option>
          <option value="closed">Closed</option>
        </select>
        <select
          aria-label="Minimum severity"
          className={inputClass}
          value={search.min_severity ?? ""}
          onChange={(e) => setSearch({ min_severity: (e.target.value || undefined) as Severity | undefined })}
        >
          <option value="">Any severity</option>
          {SEVERITIES.slice(1).map((s) => (
            <option key={s} value={s}>
              {s} and above
            </option>
          ))}
        </select>
      </PageHeader>
      <Panel>
        {q.error ? (
          <ErrorNote error={q.error} />
        ) : q.isLoading ? (
          <Spinner />
        ) : list.length === 0 ? (
          <Empty title="No incidents match">Incidents open when a detection rule fires.</Empty>
        ) : (
          <table className="w-full text-left">
            <thead className="text-[11px] tracking-wide text-muted uppercase">
              <tr className="border-b border-line">
                <th className="px-3 py-2 font-medium">Severity</th>
                <th className="px-3 py-2 font-medium">Source</th>
                <th className="px-3 py-2 font-medium">Rules</th>
                <th className="px-3 py-2 font-medium">Verdict</th>
                <th className="px-3 py-2 font-medium">State</th>
                <th className="px-3 py-2 text-right font-medium">Updated</th>
              </tr>
            </thead>
            <tbody>
              {list.map((inc, i) => (
                <IncidentRow key={inc.id} inc={inc} selected={i === cursor} onHover={() => setCursor(i)} />
              ))}
            </tbody>
          </table>
        )}
      </Panel>
    </div>
  );
}

function ruleSummary(inc: Incident): string {
  const counts = new Map<string, number>();
  for (const s of inc.signals ?? []) counts.set(s.rule_id, (counts.get(s.rule_id) ?? 0) + 1);
  return [...counts].map(([r, n]) => (n > 1 ? `${r} ×${n}` : r)).join(", ");
}

function IncidentRow({ inc, selected, onHover }: { inc: Incident; selected: boolean; onHover: () => void }) {
  const navigate = useNavigate();
  const ip = ipFromKey(inc.key);
  return (
    <tr
      className={cn(
        "cursor-pointer border-b border-line/60 last:border-0",
        selected ? "bg-raised" : "hover:bg-raised/60",
      )}
      onMouseEnter={onHover}
      onClick={() => navigate({ to: "/incidents/$id", params: { id: inc.id } })}
    >
      <td className="px-3 py-1.5">
        <SeverityBadge severity={inc.severity} />
      </td>
      <td className="px-3 py-1.5">{ip ? <IpChip addr={ip} /> : <span className="mono">{inc.key}</span>}</td>
      <td className="mono max-w-[26rem] truncate px-3 py-1.5 text-[12px] text-muted">{ruleSummary(inc)}</td>
      <td className="px-3 py-1.5 text-[12px]">
        {inc.assessment ? (
          <span>
            {inc.assessment.verdict}{" "}
            <span className="tnum text-faint">{Math.round(inc.assessment.confidence * 100)}%</span>
          </span>
        ) : (
          <span className="text-faint">—</span>
        )}
      </td>
      <td className="px-3 py-1.5">
        <StatusBadge status={inc.state} />
      </td>
      <td className="px-3 py-1.5 text-right">
        <TimeAgo time={inc.updated} />
      </td>
    </tr>
  );
}

export function IncidentDetail({ id }: { id: string }) {
  const q = useIncident(id);
  const actions = useActions({ incident: id, limit: 50 });
  const ask = useAsk();
  const inc = q.data;
  const ids = (inc?.signals ?? []).flatMap((s) => s.event_ids ?? []);
  const ip = inc ? ipFromKey(inc.key) : undefined;
  // Evidence: the events of this source around the incident.
  const evidence = useQuery({
    queryKey: ["incident-events", id, ip],
    enabled: !!inc && !!ip,
    queryFn: () =>
      api.events({
        src_ip: ip,
        since: new Date(Date.parse(inc!.opened) - 3600_000).toISOString(),
        limit: 200,
      }),
  });

  if (q.error) return <ErrorNote error={q.error} />;
  if (!inc) return <Spinner />;
  const cited = new Set(ids);

  return (
    <div className="mx-auto flex max-w-[1300px] flex-col gap-3">
      <PageHeader
        title={
          <span className="flex items-center gap-2">
            <SeverityBadge severity={inc.severity} />
            {ip ? <IpChip addr={ip} className="text-lg" /> : <span className="mono">{inc.key}</span>}
            <StatusBadge status={inc.state} />
          </span>
        }
        sub={
          <span>
            <Link to="/incidents" className="text-accent hover:underline">
              Incidents
            </Link>{" "}
            / <span className="mono text-[12px]">{inc.id}</span>
          </span>
        }
      >
        {ask && (
          <Button
            onClick={() =>
              ask(
                { route: "incident", entity_id: inc.id },
                "What happened in this incident, and what should I do about it?",
              )
            }
          >
            Ask about this
          </Button>
        )}
      </PageHeader>

      <div className="grid gap-3 lg:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]">
        <div className="flex min-w-0 flex-col gap-3">
          <Panel title={`Signals (${inc.signals?.length ?? 0})`}>
            <ol>
              {(inc.signals ?? []).map((s) => (
                <li
                  key={s.id}
                  className="grid grid-cols-[4.5rem_1fr] gap-2 border-b border-line/60 px-3 py-2 last:border-0"
                >
                  <time className="tnum mono text-[12px] text-faint" title={fullTime(s.time)}>
                    {clockTime(s.time)}
                  </time>
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={s.severity} />
                      <Link to="/rules" className="mono font-medium hover:text-accent">
                        {s.rule_id}
                      </Link>
                      <span className="tnum text-[11px] text-faint">{s.event_ids?.length ?? 0} events</span>
                    </div>
                    <div className="mt-0.5 break-words text-muted">{s.summary}</div>
                  </div>
                </li>
              ))}
            </ol>
          </Panel>
          <Panel title="Evidence" bodyClassName="max-h-[28rem] overflow-auto">
            {!ip ? (
              <Empty title="No source address">This incident is not keyed by an address.</Empty>
            ) : evidence.isLoading ? (
              <Spinner />
            ) : (
              <EventLines events={evidence.data?.events ?? []} cited={cited} />
            )}
          </Panel>
        </div>

        <div className="flex min-w-0 flex-col gap-3">
          <Panel title="Summary">
            <dl>
              <Field label="Opened">
                <TimeAgo time={inc.opened} className="text-fg" />
              </Field>
              <Field label="Last signal">
                <TimeAgo time={inc.updated} className="text-fg" />
              </Field>
              <Field label="Correlation key">
                <span className="mono">{inc.key}</span>
              </Field>
            </dl>
          </Panel>
          <Panel title="Analyst">
            {inc.assessment ? (
              <div className="space-y-1.5 p-3">
                <div className="flex items-center gap-2">
                  <span className="font-semibold capitalize">{inc.assessment.verdict}</span>
                  <span className="tnum text-muted">
                    {Math.round(inc.assessment.confidence * 100)}% confidence
                  </span>
                  <span className="mono ml-auto text-[11px] text-faint">{inc.assessment.by}</span>
                </div>
                {/* Model-written text: rendered as plain text, never as markup. */}
                <p className="break-words whitespace-pre-wrap text-muted">{inc.assessment.summary}</p>
              </div>
            ) : (
              <Empty title="Not assessed">
                The analyst is off, or this incident was below its severity threshold.
              </Empty>
            )}
          </Panel>
          <Panel title="Actions" bodyClassName="space-y-2 p-2">
            {actions.data?.length ? (
              actions.data.map((a) => <ActionCard key={a.id} action={a} compact />)
            ) : (
              <Empty title="No actions">No rule proposed anything for this incident.</Empty>
            )}
          </Panel>
        </div>
      </div>
    </div>
  );
}

/** Raw log lines. Attacker-controlled text: always plain text, never markup. */
export function EventLines({ events, cited }: { events: Event[]; cited?: Set<string> }) {
  if (events.length === 0)
    return <Empty title="No events stored">They may have aged out of retention.</Empty>;
  return (
    <ul>
      {events.map((e) => (
        <li
          key={e.id}
          className={cn(
            "grid grid-cols-[8.5rem_10rem_1fr] gap-2 border-b border-line/40 px-3 py-1 text-[12px]",
            cited?.has(e.id) && "bg-accent/5",
          )}
        >
          <time className="tnum mono text-faint" title={fullTime(e.time)}>
            {e.time.slice(5, 10)} {clockTime(e.time)}
          </time>
          <span className="mono truncate">{e.kind}</span>
          <span className="mono break-all whitespace-pre-wrap text-muted">{e.raw}</span>
        </li>
      ))}
    </ul>
  );
}
