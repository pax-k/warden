import { Link } from "@tanstack/react-router";
import { Check, Clock, X } from "lucide-react";
import { useApprove, useNow, useReject, useStatus } from "../api/queries";
import type { ActionRow } from "../api/types";
import { countdown, formatDuration, splitBy } from "../lib/format";
import { Button, cn, IpChip, StatusBadge, TimeAgo } from "./ui";

const byLabel: Record<string, string> = {
  rule: "Rule",
  analyst: "Analyst",
  chat: "Chat agent",
  operator: "Operator",
};

/**
 * One proposed or decided action. Everything shown comes from the stored
 * action record, never from model-written text, so what you approve is exactly
 * what will be applied.
 */
export function ActionCard({ action, compact }: { action: ActionRow; compact?: boolean }) {
  const approve = useApprove();
  const reject = useReject();
  const status = useStatus();
  const now = useNow();
  const [byKind, byName] = splitBy(action.by);
  const pending = action.status === "pending";
  const dry = status.data?.mode === "dryrun";
  const err = approve.error ?? reject.error;

  return (
    <article
      className={cn(
        "rounded-lg border bg-panel",
        pending ? "border-warn/40" : "border-line",
        compact ? "px-3 py-2" : "px-3.5 py-3",
      )}
      data-testid="action-card"
    >
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <span className="font-semibold">{action.kind === "block_ip" ? "Block" : action.kind}</span>
        {action.kind === "block_ip" ? (
          <IpChip addr={action.target} className="text-[13px]" />
        ) : (
          <span className="mono">{action.target}</span>
        )}
        <span className="text-muted">for</span>
        <span className="tnum font-medium">{formatDuration(action.ttl)}</span>
        <StatusBadge status={action.status} />
        <TimeAgo time={action.created} className="ml-auto text-[11px]" />
      </div>

      <dl className="mt-2 grid grid-cols-[5.5rem_1fr] gap-x-2 gap-y-0.5 text-[12px]">
        <dt className="text-muted">Proposed by</dt>
        <dd>
          {byLabel[byKind] ?? byKind}
          {byName && <span className="mono text-muted"> {byName}</span>}
        </dd>
        <dt className="text-muted">Reason</dt>
        <dd className="break-words whitespace-pre-wrap">{action.reason || "—"}</dd>
        <dt className="text-muted">Policy</dt>
        <dd className="break-words text-muted">{action.decision || "—"}</dd>
        {action.receipt && action.status === "applied" && (
          <>
            <dt className="text-muted">Expires</dt>
            <dd className="tnum inline-flex items-center gap-1">
              <Clock className="size-3 text-muted" />
              {countdown(action.receipt.expires, now)}
            </dd>
          </>
        )}
        {action.incident_id && (
          <>
            <dt className="text-muted">Incident</dt>
            <dd>
              <Link
                to="/incidents/$id"
                params={{ id: action.incident_id }}
                className="mono text-[11px] text-accent hover:underline"
              >
                {action.incident_id}
              </Link>
            </dd>
          </>
        )}
      </dl>

      {pending && (
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Button
            variant="primary"
            busy={approve.isPending}
            disabled={reject.isPending}
            onClick={() => approve.mutate(action.id)}
          >
            <Check className="size-3.5" />
            {dry ? "Approve (dry run)" : "Approve and block"}
          </Button>
          <Button
            busy={reject.isPending}
            disabled={approve.isPending}
            onClick={() => reject.mutate(action.id)}
          >
            <X className="size-3.5" />
            Reject
          </Button>
          {dry && (
            <span className="text-[11px] text-muted">
              Policy is in dry-run mode: approving records the decision without blocking.
            </span>
          )}
        </div>
      )}
      {err && (
        <div role="alert" className="mt-2 text-[12px] text-bad">
          {err.message}
        </div>
      )}
    </article>
  );
}
