import { Link } from "@tanstack/react-router";
import { Inbox as InboxIcon } from "lucide-react";
import { useActions, useAgent, useApprove, useDismissItem, useInbox, useReject } from "../api/queries";
import type { ActionRow, AgentItem, DismissReason } from "../api/types";
import {
  Badge,
  Button,
  cn,
  Empty,
  ErrorNote,
  IpChip,
  PageHeader,
  Panel,
  Spinner,
  TimeAgo,
} from "../components/kit";

const REASONS: DismissReason[] = ["not relevant", "wrong", "already handled"];

/**
 * The agent's inbox (A1b): what needs the operator first, then the
 * investigations, suggestions and briefings the agent left. Everything is
 * rendered from stored records; model-written text is shown as plain text.
 */
export function Inbox() {
  const agent = useAgent();
  const items = useInbox("open");
  const pending = useActions({ status: "pending", limit: 100 });
  const approve = useApprove();
  const reject = useReject();
  const dismiss = useDismissItem();

  if (items.isLoading || pending.isLoading) return <Spinner />;
  const all = items.data ?? [];
  const cases = all.filter((i) => i.kind === "case");
  const suggestions = all.filter((i) => i.kind === "suggestion");
  const fyi = all.filter((i) => i.kind !== "case" && i.kind !== "suggestion");
  const caseFor = new Map(cases.filter((c) => c.ref).map((c) => [c.ref as string, c]));

  return (
    <div className="space-y-4">
      <PageHeader
        title="Inbox"
        sub={
          agent.data?.configured
            ? agent.data.paused
              ? "The agent is paused. Chat keeps working."
              : "What the agent found and what needs you."
            : `The agent is not running (${agent.data?.why || "off"}).`
        }
      >
        <Link to="/agent" className="text-[13px] text-muted-foreground hover:text-foreground">
          Agent activity
        </Link>
      </PageHeader>
      <ErrorNote error={items.error ?? pending.error ?? dismiss.error ?? approve.error ?? reject.error} />

      <Panel title={`Needs you (${pending.data?.length ?? 0})`}>
        {pending.data?.length ? (
          <ul className="divide-y divide-border">
            {pending.data.map((a) => (
              <Approval
                key={a.id}
                action={a}
                summary={a.incident_id ? caseFor.get(a.incident_id) : undefined}
                busy={approve.isPending || reject.isPending}
                onApprove={() => approve.mutate(a.id)}
                onReject={() => reject.mutate(a.id)}
              />
            ))}
          </ul>
        ) : (
          <Empty title="Nothing waits for your approval" />
        )}
      </Panel>

      <Panel title={`Investigations (${cases.length})`}>
        {cases.length ? (
          <ul className="divide-y divide-border">
            {cases.map((it) => (
              <ItemRow key={it.id} item={it} onDismiss={(reason) => dismiss.mutate({ id: it.id, reason })} />
            ))}
          </ul>
        ) : (
          <Empty title="No open investigations" icon={<InboxIcon className="size-5" />} />
        )}
      </Panel>

      <Panel title={`Suggestions (${suggestions.length})`}>
        {suggestions.length ? (
          <ul className="divide-y divide-border">
            {suggestions.map((it) => (
              <ItemRow key={it.id} item={it} onDismiss={(reason) => dismiss.mutate({ id: it.id, reason })} />
            ))}
          </ul>
        ) : (
          <Empty title="No suggestions">
            After you reject a rule's proposal or unban an address, the agent drafts a narrower rule here.
          </Empty>
        )}
      </Panel>

      <Panel title={`Briefings and FYI (${fyi.length})`}>
        {fyi.length ? (
          <ul className="divide-y divide-border">
            {fyi.map((it) => (
              <ItemRow key={it.id} item={it} onDismiss={(reason) => dismiss.mutate({ id: it.id, reason })} />
            ))}
          </ul>
        ) : (
          <Empty title="No briefing yet" />
        )}
      </Panel>
    </div>
  );
}

function Approval({
  action,
  summary,
  busy,
  onApprove,
  onReject,
}: {
  action: ActionRow;
  summary?: AgentItem;
  busy: boolean;
  onApprove: () => void;
  onReject: () => void;
}) {
  return (
    <li className="flex flex-wrap items-start justify-between gap-3 px-4 py-3" data-testid="inbox-approval">
      <div className="min-w-0 space-y-1">
        <div className="flex flex-wrap items-center gap-2 text-[13px]">
          <span className="font-medium">{action.kind}</span>
          {action.kind === "block_ip" ? (
            <IpChip addr={action.target} />
          ) : (
            <span className="mono">{action.target}</span>
          )}
          <span className="mono text-[12px] text-muted-foreground">{action.by}</span>
          <TimeAgo time={action.created} className="text-[12px] text-muted-foreground" />
        </div>
        <p className="text-[12px] text-muted-foreground">{action.reason}</p>
        {summary?.body && (
          <p className="whitespace-pre-wrap text-[12px]">
            <span className="text-muted-foreground">Agent: </span>
            {summary.body}
          </p>
        )}
      </div>
      <div className="flex gap-2">
        <Button variant="primary" busy={busy} onClick={onApprove}>
          Approve
        </Button>
        <Button busy={busy} onClick={onReject}>
          Reject
        </Button>
      </div>
    </li>
  );
}

function ItemRow({ item, onDismiss }: { item: AgentItem; onDismiss: (reason: DismissReason) => void }) {
  return (
    <li className="space-y-1.5 px-4 py-3" data-testid="inbox-item">
      <div className="flex flex-wrap items-center gap-2 text-[13px]">
        {item.priority === "urgent" && <Badge className="bg-sev-critical/20 text-[#ff8a8a]">urgent</Badge>}
        <span className="font-medium">{item.title}</span>
        <TimeAgo time={item.updated} className="text-[12px] text-muted-foreground" />
        {item.kind === "suggestion" && (
          <Link to="/rules" className="text-[12px] text-muted-foreground underline-offset-2 hover:underline">
            review the draft
          </Link>
        )}
        {item.kind === "case" && item.ref && (
          <Link
            to="/incidents/$id"
            params={{ id: item.ref }}
            className="text-[12px] text-muted-foreground underline-offset-2 hover:underline"
          >
            incident
          </Link>
        )}
      </div>
      {item.body && <p className="whitespace-pre-wrap text-[12px] text-muted-foreground">{item.body}</p>}
      <div className={cn("flex flex-wrap items-center gap-1.5")}>
        <span className="text-[12px] text-muted-foreground">Dismiss:</span>
        {REASONS.map((r) => (
          <Button key={r} size="sm" variant="ghost" onClick={() => onDismiss(r)}>
            {r}
          </Button>
        ))}
      </div>
    </li>
  );
}
