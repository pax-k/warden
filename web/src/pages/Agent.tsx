import { useAgent, useAgentRuns, usePauseAgent } from "../api/queries";
import type { AgentRun } from "../api/types";
import { columnHelper, DataTable } from "../components/DataTable";
import {
  Badge,
  Button,
  Empty,
  ErrorNote,
  PageHeader,
  Panel,
  Spinner,
  Stat,
  TimeAgo,
} from "../components/kit";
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

/** Agent activity (A1b): every run with its trigger, tools, tokens and outcome. */
export function Agent() {
  const agent = useAgent();
  const runs = useAgentRuns();
  const pause = usePauseAgent();
  if (agent.isLoading || runs.isLoading) return <Spinner />;
  const a = agent.data;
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
        <Stat label="Tokens today" value={compactNumber(a?.tokens_today ?? 0)} />
        <Stat
          label="Agent budget"
          value={a?.daily_token_budget ? compactNumber(a.daily_token_budget) : "llm.daily_tokens only"}
        />
        <Stat label="Paused" value={a?.paused ? "yes" : "no"} />
        <Stat label="Runs listed" value={String(runs.data?.length ?? 0)} />
      </div>
      <Panel title="Runs">
        {runs.data?.length ? (
          <DataTable data={runs.data} columns={columns} getRowId={(r) => r.id} />
        ) : (
          <Empty title="No runs yet" />
        )}
      </Panel>
    </div>
  );
}
