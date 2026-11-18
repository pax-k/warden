import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { Check, Clock, X } from "lucide-react";
import { api } from "../api/client";
import { useApprove, useNow, useReject, useStatus } from "../api/queries";
import type { ActionRow, Labels } from "../api/types";
import { countdown, formatDuration, splitBy } from "../lib/format";
import { Button, cn, IpChip, LabelBadges, StatusBadge, TimeAgo } from "./kit";

const byLabel: Record<string, string> = {
  rule: "Rule",
  analyst: "Analyst",
  chat: "Chat agent",
  operator: "Operator",
};

/**
 * The labels of the rule that proposed an action. Actions do not store them;
 * the proposal does, on its incident's signals (shared cache with the incident
 * page).
 */
function useProposalLabels(a: ActionRow): Labels | undefined {
  const inc = useQuery({
    queryKey: ["incident", a.incident_id ?? ""],
    queryFn: () => api.incident(a.incident_id ?? ""),
    enabled: !!a.incident_id && a.by.startsWith("rule:"),
    staleTime: 60_000,
  });
  for (const s of inc.data?.signals ?? []) {
    for (const p of s.proposes ?? []) {
      if (p.kind === a.kind && p.target === a.target && p.by === a.by && p.labels) return p.labels;
    }
  }
  return undefined;
}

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
  const labels = useProposalLabels(action);

  return (
    <article
      className={cn(
        "rounded-lg border bg-card",
        pending ? "border-warn/40" : "border-border",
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
        <span className="text-muted-foreground">for</span>
        <span className="tnum font-medium">{formatDuration(action.ttl)}</span>
        <StatusBadge status={action.status} />
        <TimeAgo time={action.created} className="ml-auto text-[11px]" />
      </div>

      <dl className="mt-2 grid grid-cols-[5.5rem_1fr] gap-x-2 gap-y-0.5 text-[12px]">
        <dt className="text-muted-foreground">Proposed by</dt>
        <dd>
          {byLabel[byKind] ?? byKind}
          {byName && <span className="mono text-muted-foreground"> {byName}</span>}
        </dd>
        {labels && (
          <>
            <dt className="text-muted-foreground">Labels</dt>
            <dd>
              <LabelBadges labels={labels} />
            </dd>
          </>
        )}
        <dt className="text-muted-foreground">Reason</dt>
        <dd className="break-words whitespace-pre-wrap">{action.reason || "—"}</dd>
        <dt className="text-muted-foreground">Policy</dt>
        <dd className="break-words text-muted-foreground">{action.decision || "—"}</dd>
        {action.receipt && action.status === "applied" && (
          <>
            <dt className="text-muted-foreground">Expires</dt>
            <dd className="tnum inline-flex items-center gap-1">
              <Clock className="size-3 text-muted-foreground" />
              {countdown(action.receipt.expires, now)}
            </dd>
          </>
        )}
        {action.incident_id && (
          <>
            <dt className="text-muted-foreground">Incident</dt>
            <dd>
              <Link
                to="/incidents/$id"
                params={{ id: action.incident_id }}
                className="mono text-[11px] text-primary hover:underline"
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
            <span className="text-[11px] text-muted-foreground">
              Policy is in dry-run mode: approving records the decision without blocking.
            </span>
          )}
        </div>
      )}
      {err && (
        <div role="alert" className="mt-2 text-[12px] text-destructive">
          {err.message}
        </div>
      )}
    </article>
  );
}
