import { Link } from "@tanstack/react-router";
import { useAgent, useAgentRuns, useInbox, usePauseAgent } from "../api/queries";
import type { AgentRun } from "../api/types";
import { columnHelper, DataTable } from "../components/DataTable";
import {
  Badge,
  Button,
  cn,
  Empty,
  ErrorNote,
  Field,
  PageHeader,
  Panel,
  Spinner,
  Stat,
  TimeAgo,
} from "../components/kit";
import { agentTokensToday } from "../lib/agent";
import { compactNumber } from "../lib/format";

const col = columnHelper<AgentRun>();
const columns = [
  col.accessor("started", {
    header: "Started",
    sortFn: "alphanumeric",
    cell: (c) => <TimeAgo time={c.getValue()} />,
  }),
  col.accessor("job", { header: "Job", sortFn: "alphanumeric", meta: { className: "mono text-[12px]" } }),
  col.accessor("trigger", {
    header: "Trigger",
    sortFn: "alphanumeric",
    meta: { className: "text-[12px] text-muted-foreground" },
  }),
  col.accessor("status", {
    header: "Status",
    sortFn: "alphanumeric",
    cell: (c) => <Badge>{c.getValue()}</Badge>,
  }),
  col.accessor((r) => r.trace?.map((s) => (s.ok ? s.tool : `${s.tool} ✗`)).join(", ") ?? "", {
    id: "tools",
    header: "Tools",
    enableSorting: false,
    meta: { className: "max-w-[24rem] truncate mono text-[12px] text-muted-foreground" },
  }),
  col.accessor((r) => r.tokens_in + r.tokens_out, {
    id: "tokens",
    header: "Tokens",
    sortFn: "basic",
    meta: { align: "right", className: "tnum" },
    cell: (c) => compactNumber(c.getValue()),
  }),
  col.accessor("error", {
    header: "Note",
    enableSorting: false,
    meta: { className: "max-w-[24rem] truncate text-[12px] text-muted-foreground" },
    cell: (c) => <span title={c.getValue()}>{c.getValue()}</span>,
  }),
];

/** Agent activity (A1b): every run with its trigger, tools, tokens and outcome; a run opens its trace. */
export function Agent({ run, onRun }: { run?: string; onRun: (id: string | undefined) => void }) {
  const agent = useAgent();
  const runs = useAgentRuns();
  const pause = usePauseAgent();
  if (agent.isLoading || runs.isLoading) return <Spinner />;
  const a = agent.data;
  const agentTokens = agentTokensToday(a?.tokens_by);
  const open = runs.data?.find((r) => r.id === run);
  return (
    <div className="space-y-4">
      <PageHeader
        title="Agent activity"
        sub={a?.configured ? `Level ${a.level}` : `Not running (${a?.why || "off"})`}
      >
        {a?.configured && (
          <Button busy={pause.isPending} onClick={() => pause.mutate(!a.paused)}>
            {a.paused ? "Resume" : "Pause"}
          </Button>
        )}
      </PageHeader>
      {(agent.error || runs.error || pause.error) && (
        <ErrorNote error={agent.error ?? runs.error ?? pause.error} />
      )}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat
          label="Agent tokens today"
          value={compactNumber(agentTokens)}
          hint={`${compactNumber(a?.tokens_today ?? 0)} for all models (UTC day)`}
        />
        <Stat
          label="Agent budget"
          value={a?.daily_token_budget ? compactNumber(a.daily_token_budget) : "llm.daily_tokens only"}
        />
        <Stat label="Paused" value={a?.paused ? "yes" : "no"} />
        <Stat label="Runs listed" value={String(runs.data?.length ?? 0)} />
      </div>
      {open && <RunDetail run={open} onClose={() => onRun(undefined)} />}
      <Panel title="Runs">
        {runs.data?.length ? (
          <DataTable data={runs.data} columns={columns} getRowId={(r) => r.id} onOpen={(r) => onRun(r.id)} />
        ) : (
          <Empty title="No runs yet" />
        )}
      </Panel>
    </div>
  );
}

/** Jobs whose ref is an incident id. */
const INCIDENT_JOBS = new Set(["investigate", "compromise"]);

function RunRef({ run }: { run: AgentRun }) {
  if (!run.ref) return <span className="text-faint">—</span>;
  if (INCIDENT_JOBS.has(run.job))
    return (
      <Link to="/incidents/$id" params={{ id: run.ref }} className="mono text-primary hover:underline">
        incident {run.ref}
      </Link>
    );
  if (run.job === "posture")
    return (
      <Link to="/posture" className="mono text-primary hover:underline">
        audit {run.ref}
      </Link>
    );
  return <span className="mono">{run.ref}</span>;
}

function RunDetail({ run, onClose }: { run: AgentRun; onClose: () => void }) {
  // The inbox item this run left, if any (items name their run).
  const inbox = useInbox("all");
  const item = inbox.data?.find((i) => i.run_id === run.id);
  const secs = run.finished ? (Date.parse(run.finished) - Date.parse(run.started)) / 1000 : undefined;
  return (
    <Panel
      title={
        <span className="flex items-center gap-2">
          <span className="mono">{run.job}</span>
          <Badge>{run.status}</Badge>
        </span>
      }
      actions={
        <Button variant="ghost" onClick={onClose}>
          Close
        </Button>
      }
    >
      <dl>
        <Field label="About">
          <RunRef run={run} />
        </Field>
        <Field label="Started by">{run.trigger || "—"}</Field>
        <Field label="Model">
          <span className="mono">{run.model || "—"}</span>
        </Field>
        <Field label="When">
          <TimeAgo time={run.started} className="text-foreground" />
          {secs !== undefined && <span className="text-muted-foreground">, took {secs.toFixed(1)}s</span>}
        </Field>
        <Field label="Tokens">
          <span className="tnum">
            {compactNumber(run.tokens_in)} in, {compactNumber(run.tokens_out)} out
          </span>
        </Field>
        {run.error && (
          <Field label="Note">
            <span className="break-words whitespace-pre-wrap text-warn">{run.error}</span>
          </Field>
        )}
        <Field label={`Tools (${run.trace?.length ?? 0})`}>
          {run.trace?.length ? (
            <ol className="space-y-1">
              {run.trace.map((s, i) => (
                // biome-ignore lint/suspicious/noArrayIndexKey: trace steps are ordered and have no id
                <li key={i} className="grid grid-cols-[1.5rem_9rem_1fr] gap-2 text-[12px]">
                  <span className="tnum text-faint">{i + 1}</span>
                  <span className={cn("mono", !s.ok && "text-warn")}>
                    {s.tool}
                    {!s.ok && " ✗"}
                  </span>
                  <span className="break-words text-muted-foreground">{s.summary}</span>
                </li>
              ))}
            </ol>
          ) : (
            <span className="text-faint">none</span>
          )}
        </Field>
        <Field label="Left in the inbox">
          {item ? (
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <Badge>{item.kind}</Badge>
                <span className="font-medium">{item.title}</span>
                <span className="text-[11px] text-faint">{item.state}</span>
              </div>
              {/* Model-written text: plain text, never markup. */}
              {item.body && (
                <p className="break-words whitespace-pre-wrap text-muted-foreground">{item.body}</p>
              )}
            </div>
          ) : (
            <span className="text-faint">nothing</span>
          )}
        </Field>
      </dl>
    </Panel>
  );
}
