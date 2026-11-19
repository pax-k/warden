import { Link } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import { useAgent, useAllLabels, useConfig, useDecisions } from "../api/queries";
import type { DecisionLabel, DecisionRecord } from "../api/types";
import { columnHelper, DataTable } from "../components/DataTable";
import {
  Badge,
  Choice,
  cn,
  Empty,
  ErrorNote,
  PageHeader,
  Panel,
  Spinner,
  Stat,
  TimeAgo,
} from "../components/kit";
import { analystRole, cascadeState, summarizeDecisions } from "../lib/decisions";
import { compactNumber } from "../lib/format";
import { latestLabel } from "../lib/labels";

const RANGES = ["24h", "7d", "30d", "90d"];

const labelTone: Record<string, string> = {
  confirm: "bg-ok/15 text-ok",
  benign: "bg-ok/15 text-ok",
  reject: "bg-warn/15 text-warn",
  malicious: "bg-warn/15 text-warn",
};

const col = columnHelper<DecisionRecord>();
const columns = [
  col.accessor("time", {
    header: "Time",
    sortFn: "alphanumeric",
    cell: (c) => <TimeAgo time={c.getValue()} />,
  }),
  col.accessor("by", { header: "By", sortFn: "alphanumeric", meta: { className: "mono text-[12px]" } }),
  col.accessor("incident_id", {
    header: "Incident",
    enableSorting: false,
    cell: (c) => (
      <Link
        to="/incidents/$id"
        params={{ id: c.getValue() }}
        className="mono text-[12px] text-primary hover:underline"
      >
        {c.getValue().slice(-8)}
      </Link>
    ),
  }),
  col.accessor("verdict", {
    header: "Verdict",
    sortFn: "alphanumeric",
    cell: (c) => <span className="capitalize">{c.getValue()}</span>,
  }),
  col.accessor("confidence", {
    header: "Confidence",
    sortFn: "basic",
    meta: { align: "right", className: "tnum" },
    cell: (c) => `${Math.round(c.getValue() * 100)}%`,
  }),
  col.accessor((r) => r.action_ids?.length ?? 0, {
    id: "actions",
    header: "Proposed",
    sortFn: "basic",
    meta: { align: "right", className: "tnum" },
  }),
  col.accessor((r) => (r.tokens_in ?? 0) + (r.tokens_out ?? 0), {
    id: "tokens",
    header: "Tokens",
    sortFn: "basic",
    meta: { align: "right", className: "tnum" },
    cell: (c) => (c.getValue() ? compactNumber(c.getValue()) : "—"),
  }),
  col.accessor((r) => r.latency_ms ?? 0, {
    id: "latency",
    header: "Latency",
    sortFn: "basic",
    meta: { align: "right", className: "tnum" },
    cell: (c) => (c.getValue() ? `${(c.getValue() / 1000).toFixed(1)}s` : "—"),
  }),
  col.accessor((r) => latestLabel(r.labels, (l) => l.decision_id === r.id)?.label ?? "", {
    id: "label",
    header: "Your call",
    sortFn: "alphanumeric",
    cell: (c) =>
      c.getValue() ? (
        <Badge className={labelTone[c.getValue()]}>{c.getValue() === "confirm" ? "right" : "wrong"}</Badge>
      ) : (
        <span className="text-faint">—</span>
      ),
  }),
  col.accessor((r) => r.error ?? r.model ?? "", {
    id: "note",
    header: "Model or error",
    enableSorting: false,
    meta: { className: "max-w-[20rem] truncate text-[12px] text-muted-foreground" },
    cell: (c) => (
      <span title={c.getValue()} className={cn(c.row.original.error && "text-warn")}>
        {c.getValue()}
      </span>
    ),
  }),
];

/**
 * The decision log (P0c) and operator labels (P0d) across incidents: every
 * assessment the analyst, the agent and the scorer made, and how you judged
 * them. `warden eval --from` measures models on the same rows.
 */
export function Decisions() {
  const [by, setBy] = useState("");
  const [since, setSince] = useState("7d");
  const cfg = useConfig().data;
  const all = useDecisions({ since, limit: 1000 });
  const rows = useMemo(() => (all.data ?? []).filter((r) => !by || r.by === by), [all.data, by]);
  const labels = useAllLabels(100);
  const summary = useMemo(() => summarizeDecisions(rows), [rows]);
  const deciders = useMemo(() => [...new Set((all.data ?? []).map((r) => r.by))].sort(), [all.data]);
  const cascade = cascadeState(cfg?.scorer);
  const agent = useAgent().data;
  const analyst = cfg ? analystRole(cfg.analyst, agent, cfg.audit.summarize) : undefined;

  return (
    <div className="mx-auto flex max-w-[1300px] flex-col gap-3">
      <PageHeader
        title="Decisions"
        sub="Every assessment a model made, and your labels on them. Labels change nothing on their own; warden eval --from measures models with them."
      />
      {(all.error || labels.error) && <ErrorNote error={all.error ?? labels.error} />}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat label="Analyst" value={analyst?.value ?? "…"} hint={analyst?.hint} />
        <Stat label="Scorer" value={cfg ? (cfg.scorer.enabled ? cfg.scorer.module || "on" : "off") : "…"} />
        <Stat
          label="Cascade"
          value={cascade}
          hint={
            cascade === "on"
              ? "confident scores skip the LLM"
              : cascade === "shadow"
                ? "scores are recorded, nothing acts on them"
                : "needs the scorer"
          }
        />
        <Stat label="Rows" value={String(rows.length)} />
      </div>

      {summary.length > 0 && (
        <Panel title="By decision maker">
          <table className="w-full text-[12px]">
            <thead className="text-left text-faint">
              <tr>
                <th className="px-3 py-1.5 font-medium">By</th>
                <th className="px-2 py-1.5 text-right font-medium">Rows</th>
                <th className="px-2 py-1.5 text-right font-medium">Failed</th>
                <th className="px-2 py-1.5 text-right font-medium">Tokens</th>
                <th className="px-2 py-1.5 text-right font-medium">Mean latency</th>
                <th className="px-3 py-1.5 text-right font-medium">You said right / wrong</th>
              </tr>
            </thead>
            <tbody>
              {summary.map((s) => (
                <tr key={s.by} className="border-t border-border/60">
                  <td className="mono px-3 py-1.5">{s.by}</td>
                  <td className="tnum px-2 py-1.5 text-right">{s.rows}</td>
                  <td className={cn("tnum px-2 py-1.5 text-right", s.errors > 0 && "text-warn")}>
                    {s.errors}
                  </td>
                  <td className="tnum px-2 py-1.5 text-right">{compactNumber(s.tokens)}</td>
                  <td className="tnum px-2 py-1.5 text-right">
                    {s.latencyMs === undefined ? "—" : `${(s.latencyMs / 1000).toFixed(1)}s`}
                  </td>
                  <td className="tnum px-3 py-1.5 text-right">
                    {s.right} / {s.wrong}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      )}

      <Panel
        title="Decision log"
        actions={
          <>
            <Choice
              label="Decision maker"
              value={by}
              onChange={setBy}
              options={[{ value: "", label: "Anyone" }, ...deciders.map((d) => ({ value: d, label: d }))]}
            />
            <Choice
              label="Time range"
              value={since}
              onChange={setSince}
              options={RANGES.map((r) => ({ value: r, label: `last ${r}` }))}
            />
          </>
        }
      >
        {all.isLoading ? (
          <Spinner />
        ) : rows.length ? (
          <DataTable data={rows} columns={columns} getRowId={(r) => r.id} />
        ) : (
          <Empty title="No decisions in this range">
            Rows appear when the analyst, the agent or the scorer judges an incident.
          </Empty>
        )}
      </Panel>

      <Panel title={`Your labels (${labels.data?.length ?? 0})`}>
        {labels.isLoading ? (
          <Spinner />
        ) : labels.data?.length ? (
          <ul>
            {labels.data.map((l) => (
              <LabelRow key={l.id} label={l} />
            ))}
          </ul>
        ) : (
          <Empty title="No labels yet">
            Mark an incident malicious or benign, or an assessment right or wrong, on its incident page.
          </Empty>
        )}
      </Panel>
    </div>
  );
}

function LabelRow({ label: l }: { label: DecisionLabel }) {
  const what = l.decision_id ? "assessment" : l.action_id ? "action" : "incident";
  const text = l.label === "confirm" ? "right" : l.label === "reject" ? "wrong" : l.label;
  return (
    <li className="flex flex-wrap items-baseline gap-2 border-b border-border/60 px-3 py-1.5 text-[12px] last:border-0">
      <TimeAgo time={l.time} />
      <Badge className={labelTone[l.label]}>{text}</Badge>
      <span className="text-muted-foreground">{what}</span>
      {l.incident_id ? (
        <Link
          to="/incidents/$id"
          params={{ id: l.incident_id }}
          className="mono text-primary hover:underline"
        >
          {l.incident_id.slice(-8)}
        </Link>
      ) : (
        <span className="mono text-faint">{(l.action_id ?? l.decision_id ?? "").slice(-8)}</span>
      )}
      {/* Operator-written note: plain text. */}
      {l.note && <span className="min-w-0 flex-1 truncate text-muted-foreground">{l.note}</span>}
      <span className="mono ml-auto text-faint">{l.actor}</span>
    </li>
  );
}
