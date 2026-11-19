import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate } from "@tanstack/react-router";
import { useCallback, useEffect, useState } from "react";
import { Input } from "@/components/ui/input";
import { api } from "../api/client";
import { useActions, useDecisionLog, useIncident, useIncidents, useLabels } from "../api/queries";
import {
  type Event,
  type Incident,
  type Link as IncidentLink,
  SEVERITIES,
  type Severity,
} from "../api/types";
import { ActionCard } from "../components/ActionCard";
import { useAsk } from "../components/chat-context";
import { columnHelper, DataTable } from "../components/DataTable";
import { EvidencePanel } from "../components/Evidence";
import {
  Button,
  Choice,
  cn,
  Empty,
  ErrorNote,
  Field,
  IpChip,
  inputClass,
  LabelBadges,
  PageHeader,
  Panel,
  SeverityBadge,
  Spinner,
  StatusBadge,
  TimeAgo,
} from "../components/kit";
import { LabelControls } from "../components/LabelControls";
import { ScoresPanel } from "../components/Scores";
import { clockTime, dayClock, fullTime, ipFromKey, severityRank } from "../lib/format";
import { latestLabel, rowFor } from "../lib/labels";

export interface IncidentSearch {
  state?: string;
  min_severity?: Severity;
  container?: string;
}

const col = columnHelper<Incident>();
const incidentColumns = [
  col.accessor((inc) => severityRank[inc.severity], {
    id: "severity",
    header: "Severity",
    sortFn: "basic",
    cell: (c) => <SeverityBadge severity={c.row.original.severity} />,
  }),
  col.accessor("key", {
    header: "Source",
    sortFn: "alphanumeric",
    cell: (c) => {
      const ip = ipFromKey(c.getValue());
      return ip ? <IpChip addr={ip} /> : <span className="mono">{c.getValue()}</span>;
    },
  }),
  col.accessor((inc) => (inc.containers ?? []).join(", "), {
    id: "containers",
    header: "Container",
    enableSorting: false,
    meta: { className: "mono max-w-[12rem] truncate text-[12px]" },
  }),
  col.accessor(ruleSummary, {
    id: "rules",
    header: "Rules",
    enableSorting: false,
    meta: { className: "mono max-w-[26rem] truncate text-[12px] text-muted-foreground" },
  }),
  col.accessor((inc) => inc.assessment?.verdict ?? "", {
    id: "verdict",
    header: "Verdict",
    sortFn: "alphanumeric",
    cell: (c) => {
      const a = c.row.original.assessment;
      return a ? (
        <span className="text-[12px]">
          {a.verdict} <span className="tnum text-faint">{Math.round(a.confidence * 100)}%</span>
        </span>
      ) : (
        <span className="text-faint">—</span>
      );
    },
  }),
  col.accessor("state", {
    header: "State",
    sortFn: "alphanumeric",
    cell: (c) => <StatusBadge status={c.getValue()} />,
  }),
  col.accessor("updated", {
    header: "Updated",
    sortFn: "alphanumeric",
    meta: { align: "right" },
    cell: (c) => <TimeAgo time={c.getValue()} />,
  }),
];

const NO_INCIDENTS: Incident[] = [];

export function Incidents({ search }: { search: IncidentSearch }) {
  const navigate = useNavigate();
  const q = useIncidents({
    state: search.state,
    min_severity: search.min_severity,
    container: search.container,
    limit: 200,
  });
  const [container, setContainer] = useState(search.container ?? "");
  useEffect(() => setContainer(search.container ?? ""), [search.container]);
  const list = q.data ?? NO_INCIDENTS;
  const setSearch = (patch: IncidentSearch) =>
    navigate({ to: "/incidents", search: { ...search, ...patch }, replace: true });
  const open = useCallback(
    (inc: Incident) => navigate({ to: "/incidents/$id", params: { id: inc.id } }),
    [navigate],
  );

  return (
    <div className="mx-auto max-w-[1300px]">
      <PageHeader
        title="Incidents"
        sub="Signals correlated by source. Click a column to sort; j / k to move, Enter to open."
      >
        <Choice
          label="State"
          value={search.state ?? ""}
          onChange={(v) => setSearch({ state: v || undefined })}
          options={[
            { value: "", label: "Any state" },
            { value: "open", label: "Open" },
            { value: "actioned", label: "Actioned" },
            { value: "closed", label: "Closed" },
          ]}
        />
        <Choice
          label="Minimum severity"
          value={search.min_severity ?? ""}
          onChange={(v) => setSearch({ min_severity: (v || undefined) as Severity | undefined })}
          options={[
            { value: "", label: "Any severity" },
            ...SEVERITIES.slice(1).map((x) => ({ value: x, label: `${x} and above` })),
          ]}
        />
        <form
          role="search"
          onSubmit={(e) => {
            e.preventDefault();
            setSearch({ container: container.trim() || undefined });
          }}
        >
          <Input
            aria-label="Container"
            placeholder="Container"
            className={`${inputClass} mono w-32`}
            value={container}
            onChange={(e) => setContainer(e.target.value)}
            onBlur={() => setSearch({ container: container.trim() || undefined })}
          />
        </form>
      </PageHeader>
      <Panel>
        {q.error ? (
          <ErrorNote error={q.error} />
        ) : q.isLoading ? (
          <Spinner />
        ) : list.length === 0 ? (
          <Empty title="No incidents match">Incidents open when a detection rule fires.</Empty>
        ) : (
          <DataTable data={list} columns={incidentColumns} getRowId={(inc) => inc.id} onOpen={open} />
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

export function IncidentDetail({ id }: { id: string }) {
  const q = useIncident(id);
  const actions = useActions({ incident: id, limit: 50 });
  const ask = useAsk();
  const labels = useLabels(id);
  const decisions = useDecisionLog(id);
  const inc = q.data;
  const ids = (inc?.signals ?? []).flatMap((s) => s.event_ids ?? []);
  const ip = inc ? ipFromKey(inc.key) : undefined;
  // Log lines: the raw events of this source around the incident.
  const lines = useQuery({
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
  // The decision-log row of the assessment the panel shows, if the log has it.
  const decision = rowFor(decisions.data, inc.assessment);

  return (
    <div className="mx-auto flex max-w-[1300px] flex-col gap-3">
      <PageHeader
        title={
          <span className="flex items-center gap-2">
            <SeverityBadge severity={inc.severity} />
            {ip ? <IpChip addr={ip} className="text-lg" /> : <span className="mono">{inc.key}</span>}
            <StatusBadge status={inc.state} />
            <LabelBadges labels={inc.labels} className="text-sm font-normal" />
          </span>
        }
        sub={
          <span>
            <Link to="/incidents" className="text-primary hover:underline">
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
                  className="grid grid-cols-[4.5rem_1fr] gap-2 border-b border-border/60 px-3 py-2 last:border-0"
                >
                  <time className="tnum mono text-[12px] text-faint" title={fullTime(s.time)}>
                    {clockTime(s.time)}
                  </time>
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={s.severity} />
                      <Link to="/rules" className="mono font-medium hover:text-primary">
                        {s.rule_id}
                      </Link>
                      <span className="tnum text-[11px] text-faint">{s.event_ids?.length ?? 0} events</span>
                      <LabelBadges labels={s.labels} />
                    </div>
                    <div className="mt-0.5 break-words text-muted-foreground">{s.summary}</div>
                  </div>
                </li>
              ))}
            </ol>
          </Panel>
          <LinksPanel links={inc.links} />
          <Panel title="Log lines" bodyClassName="max-h-[28rem] overflow-auto">
            {!ip ? (
              <Empty title="No source address">This incident is not keyed by an address.</Empty>
            ) : lines.isLoading ? (
              <Spinner />
            ) : (
              <EventLines events={lines.data?.events ?? []} cited={cited} />
            )}
          </Panel>
        </div>

        <div className="flex min-w-0 flex-col gap-3">
          <Panel title="Summary">
            <dl>
              <Field label="Opened">
                <TimeAgo time={inc.opened} className="text-foreground" />
              </Field>
              <Field label="Last signal">
                <TimeAgo time={inc.updated} className="text-foreground" />
              </Field>
              <Field label="Correlation key">
                <span className="mono">{inc.key}</span>
              </Field>
              {inc.containers?.length ? (
                <Field label="Containers">
                  <span className="mono">{inc.containers.join(", ")}</span>
                </Field>
              ) : null}
            </dl>
          </Panel>
          <Panel title="Your call" bodyClassName="space-y-1.5 p-3">
            <p className="text-[12px] text-muted-foreground">
              What this incident really was. Labels go into the decision log, to measure rules and models.
            </p>
            <LabelControls
              id={inc.id}
              choices={[
                { value: "malicious", text: "Malicious" },
                { value: "benign", text: "Benign" },
              ]}
              current={latestLabel(labels.data, (l) => l.incident_id === inc.id)}
            />
          </Panel>
          <EvidencePanel id={inc.id} />
          <Panel title="Analyst">
            {inc.assessment ? (
              <div className="space-y-1.5 p-3">
                <div className="flex items-center gap-2">
                  <span className="font-semibold capitalize">{inc.assessment.verdict}</span>
                  <span className="tnum text-muted-foreground">
                    {Math.round(inc.assessment.confidence * 100)}% confidence
                  </span>
                  <span className="mono ml-auto text-[11px] text-faint">{inc.assessment.by}</span>
                </div>
                {/* Model-written text: rendered as plain text, never as markup. */}
                <p className="break-words whitespace-pre-wrap text-muted-foreground">
                  {inc.assessment.summary}
                </p>
                {decision && (
                  <div className="pt-1">
                    <LabelControls
                      id={decision.id}
                      choices={[
                        { value: "confirm", text: "Right" },
                        { value: "reject", text: "Wrong" },
                      ]}
                      current={latestLabel(decision.labels, (l) => l.decision_id === decision.id)}
                    />
                  </div>
                )}
              </div>
            ) : (
              <Empty title="Not assessed">
                The analyst is off, or this incident was below its severity threshold.
              </Empty>
            )}
          </Panel>
          <ScoresPanel scores={inc.scores} />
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

const VIA_TEXT: Record<string, string> = { file: "the file", dir: "the folder", pid: "process" };

/**
 * Why signals with another key joined this incident: the file, folder
 * or pid they share with a signal already here. Paths and pids are ones warden
 * derived itself, but a path names an attacker's file: plain text only.
 */
function LinksPanel({ links }: { links?: IncidentLink[] }) {
  if (!links?.length) return null;
  return (
    <Panel title={`Linked signals (${links.length})`}>
      <p className="px-3 pt-2 text-[12px] text-muted-foreground">
        These signals have a different key but share something with a signal already in this incident.
      </p>
      <ol>
        {links.map((l) => (
          <li
            key={`${l.signal}-${l.via}-${l.value}`}
            className="grid grid-cols-[4.5rem_1fr] gap-2 border-b border-border/60 px-3 py-2 last:border-0"
          >
            <time className="tnum mono text-[12px] text-faint" title={fullTime(l.time)}>
              {clockTime(l.time)}
            </time>
            <div className="min-w-0 space-y-0.5">
              <div className="flex flex-wrap items-baseline gap-x-1.5">
                <span className="mono font-medium">{l.rule}</span>
                <span className="text-muted-foreground">joined through {VIA_TEXT[l.via] ?? l.via}</span>
                <span className="mono break-all">{l.value}</span>
                <span className="text-muted-foreground">held by</span>
                <span className="mono font-medium">{l.anchor}</span>
              </div>
              <div className="mono text-[11px] break-all text-faint">{l.key}</div>
              {l.reason && <div className="text-[12px] break-words text-muted-foreground">{l.reason}</div>}
            </div>
          </li>
        ))}
      </ol>
    </Panel>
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
            "grid grid-cols-[8.5rem_10rem_1fr] gap-2 border-b border-border/40 px-3 py-1 text-[12px]",
            cited?.has(e.id) && "bg-primary/5",
          )}
        >
          <time className="tnum mono text-faint" title={fullTime(e.time)}>
            {dayClock(e.time)}
          </time>
          <span className="mono truncate">{e.kind}</span>
          <span className="mono break-all whitespace-pre-wrap text-muted-foreground">{e.raw}</span>
        </li>
      ))}
    </ul>
  );
}
