import { useEffect, useState } from "react";
import { useActions, useApprove, useBans, useNow, useReject, useUnban } from "../api/queries";
import type { ActionStatus } from "../api/types";
import { ActionCard } from "../components/ActionCard";
import {
  Button,
  cn,
  Empty,
  ErrorNote,
  IpChip,
  inputClass,
  Kbd,
  PageHeader,
  Panel,
  Spinner,
  StatusBadge,
  TimeAgo,
} from "../components/ui";
import { countdown, formatDuration } from "../lib/format";

const STATUSES: ActionStatus[] = [
  "applied",
  "dryrun",
  "denied",
  "rejected",
  "reverted",
  "expired",
  "failed",
  "pending",
];

export function Actions() {
  const pending = useActions({ status: "pending", limit: 100 });
  const bans = useBans();
  const unban = useUnban();
  const approve = useApprove();
  const reject = useReject();
  const now = useNow();
  const [status, setStatus] = useState<string>("");
  const history = useActions({ status, limit: 200 });
  const [cursor, setCursor] = useState(0);
  const queue = pending.data ?? [];

  // a / r act on the highlighted proposal; j / k move.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const el = e.target as HTMLElement | null;
      if ((el && ["INPUT", "TEXTAREA", "SELECT"].includes(el.tagName)) || e.metaKey || e.ctrlKey || e.altKey)
        return;
      const cur = queue[Math.min(cursor, queue.length - 1)];
      if (e.key === "j") setCursor((c) => Math.min(c + 1, Math.max(0, queue.length - 1)));
      if (e.key === "k") setCursor((c) => Math.max(c - 1, 0));
      if (!cur || approve.isPending || reject.isPending) return;
      if (e.key === "a") approve.mutate(cur.id);
      if (e.key === "r") reject.mutate(cur.id);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [queue, cursor, approve, reject]);

  return (
    <div className="mx-auto flex max-w-[1300px] flex-col gap-3">
      <PageHeader
        title="Approvals & bans"
        sub={
          <span className="inline-flex items-center gap-1">
            <Kbd>j</Kbd>
            <Kbd>k</Kbd> move, <Kbd>a</Kbd> approve, <Kbd>r</Kbd> reject
          </span>
        }
      />
      <div className="grid gap-3 lg:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)]">
        <Panel title={`Awaiting approval (${queue.length})`} bodyClassName="space-y-2 p-2">
          {pending.isLoading ? (
            <Spinner />
          ) : queue.length === 0 ? (
            <Empty title="Nothing to approve">
              Proposals from the analyst, the chat agent, or rules your policy sets to “ask” wait here.
            </Empty>
          ) : (
            queue.map((a, i) => (
              <div
                key={a.id}
                className={cn(
                  "rounded-lg",
                  i === Math.min(cursor, queue.length - 1) && "ring-1 ring-accent/60",
                )}
                onMouseEnter={() => setCursor(i)}
              >
                <ActionCard action={a} />
              </div>
            ))
          )}
        </Panel>

        <Panel title={`Active bans (${bans.data?.length ?? 0})`} bodyClassName="max-h-[32rem] overflow-auto">
          {bans.isLoading ? (
            <Spinner />
          ) : bans.data?.length ? (
            <ul>
              {bans.data.map((b) => (
                <li
                  key={b.action_id}
                  className="flex items-center gap-2 border-b border-line/60 px-3 py-1.5 last:border-0"
                >
                  <IpChip addr={b.target} />
                  <span className="tnum ml-auto text-[12px] text-muted" title={`expires ${b.expires}`}>
                    {countdown(b.expires, now)} left
                  </span>
                  <Button
                    size="sm"
                    busy={unban.isPending && unban.variables === b.target}
                    onClick={() => unban.mutate(b.target)}
                  >
                    Unban
                  </Button>
                </li>
              ))}
            </ul>
          ) : (
            <Empty title="Nothing is blocked">
              Every ban has a TTL and disappears from here when it expires.
            </Empty>
          )}
          {unban.error && <ErrorNote error={unban.error} />}
        </Panel>
      </div>

      <Panel
        title="Decision history"
        actions={
          <select
            aria-label="Status"
            className={`${inputClass} h-6 text-[12px]`}
            value={status}
            onChange={(e) => setStatus(e.target.value)}
          >
            <option value="">All statuses</option>
            {STATUSES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        }
      >
        {history.isLoading ? (
          <Spinner />
        ) : history.data?.length ? (
          <table className="w-full text-left">
            <thead className="text-[11px] tracking-wide text-muted uppercase">
              <tr className="border-b border-line">
                <th className="px-3 py-2 font-medium">Status</th>
                <th className="px-3 py-2 font-medium">Target</th>
                <th className="px-3 py-2 font-medium">TTL</th>
                <th className="px-3 py-2 font-medium">By</th>
                <th className="px-3 py-2 font-medium">Why policy decided this</th>
                <th className="px-3 py-2 text-right font-medium">When</th>
              </tr>
            </thead>
            <tbody>
              {history.data.map((a) => (
                <tr key={a.id} className="border-b border-line/60 last:border-0">
                  <td className="px-3 py-1.5">
                    <StatusBadge status={a.status} />
                  </td>
                  <td className="px-3 py-1.5">
                    {a.kind === "block_ip" ? (
                      <IpChip addr={a.target} />
                    ) : (
                      <span className="mono">{a.target}</span>
                    )}
                  </td>
                  <td className="tnum px-3 py-1.5">{formatDuration(a.ttl)}</td>
                  <td className="mono px-3 py-1.5 text-[12px] text-muted">{a.by}</td>
                  <td
                    className="max-w-[28rem] truncate px-3 py-1.5 text-[12px] text-muted"
                    title={a.decision}
                  >
                    {a.decision}
                  </td>
                  <td className="px-3 py-1.5 text-right">
                    <TimeAgo time={a.created} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty title="No decisions yet" />
        )}
      </Panel>
    </div>
  );
}
