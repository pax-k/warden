import { useFeeds, useSetFeedMode } from "../api/queries";
import type { FeedStatus } from "../api/types";
import { Badge, Button, ErrorNote, Panel, Spinner, TimeAgo } from "./kit";

/** Feed sets (ADR 0007): IP lists marked block_set. Monitor reports what a
 * feed would drop; promoting it makes the enforcer drop its addresses. */
export function FeedsPanel() {
  const q = useFeeds();
  if (q.error) return <ErrorNote error={q.error} />;
  if (!q.data) return <Spinner />;
  if (q.data.length === 0) return null;
  return (
    <Panel title={`Feed sets (${q.data.length})`} bodyClassName="divide-y divide-border/60">
      {q.data.map((f) => (
        <FeedRow key={f.name} feed={f} />
      ))}
    </Panel>
  );
}

function FeedRow({ feed: f }: { feed: FeedStatus }) {
  const setMode = useSetFeedMode();
  const verb = f.mode === "monitor" ? "promote" : "demote";
  return (
    <div className="px-3 py-2 text-[12px]">
      <div className="flex flex-wrap items-center gap-2">
        <span className="mono font-medium">{f.name}</span>
        <Badge className={f.mode === "monitor" ? "" : "border-primary/50 text-primary"}>{f.mode}</Badge>
        {f.status && <Badge>{f.status}</Badge>}
        {f.problem && <Badge className="border-destructive/50 text-destructive">problem</Badge>}
        <span className="mono min-w-0 flex-1 truncate text-faint">{f.url}</span>
        <Button
          size="sm"
          busy={setMode.isPending}
          onClick={() => {
            if (
              verb === "promote" &&
              !window.confirm(`Drop every address in ${f.name} (${f.blocked} prefixes) in the firewall?`)
            )
              return;
            setMode.mutate({ name: f.name, verb });
          }}
        >
          {verb === "promote" ? "Promote to enforce" : "Back to monitor"}
        </Button>
      </div>
      {f.problem && <p className="mono mt-1 whitespace-pre-wrap break-words text-destructive">{f.problem}</p>}
      <p className="mt-1 text-muted-foreground">
        <span className="tnum text-foreground">{f.blocked}</span> of {f.listed} prefixes
        {f.cut > 0 && <> ({f.cut} cut around never_touch and benign ranges)</>}
        {f.updated && (
          <>
            , downloaded <TimeAgo time={f.updated} />
          </>
        )}
        .{" "}
        {f.mode === "monitor" ? (
          <>
            In the last 24h it would have dropped <span className="tnum text-foreground">{f.would_drop}</span>{" "}
            events from <span className="tnum text-foreground">{f.would_drop_sources}</span> sources.
          </>
        ) : (
          f.expires && (
            <>
              In the firewall. Expires <TimeAgo time={f.expires} /> unless renewed by the next download.
            </>
          )
        )}
      </p>
    </div>
  );
}
