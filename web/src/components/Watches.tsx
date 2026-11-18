import { Bell, BellOff, Eye, Trash2 } from "lucide-react";
import { useDeleteWatch, usePatchWatch, useWatches } from "../api/queries";
import type { Watch } from "../api/types";
import { formatDuration, splitBy } from "../lib/format";
import { Button, cn, Empty, Panel, Spinner, TimeAgo } from "./kit";

function summarize(w: Watch): string {
  const parts = [
    w.query.kind,
    w.query.src_ip && `from ${w.query.src_ip}`,
    w.query.user && `user ${w.query.user}`,
    w.query.text && `containing "${w.query.text}"`,
  ].filter(Boolean);
  return `${w.threshold}+ ${parts.join(" ") || "events"} in ${formatDuration(w.window)}`;
}

export function WatchRow({ watch }: { watch: Watch }) {
  const patch = usePatchWatch();
  const del = useDeleteWatch();
  const over = watch.current >= watch.threshold;
  const pct = Math.min(100, (watch.current / watch.threshold) * 100);
  const [byKind] = splitBy(watch.by);
  return (
    <li
      className={cn("border-b border-border/60 px-3 py-2 last:border-0", !watch.enabled && "opacity-60")}
      data-testid="watch-row"
    >
      <div className="flex items-center gap-2">
        <Eye className={cn("size-3.5 shrink-0", over && watch.enabled ? "text-warn" : "text-faint")} />
        <span className="min-w-0 flex-1 truncate font-medium" title={watch.name}>
          {watch.name}
        </span>
        <span className={cn("tnum text-[12px]", over ? "font-semibold text-warn" : "text-muted-foreground")}>
          {watch.current} / {watch.threshold}
        </span>
        <Button
          size="sm"
          variant="ghost"
          aria-pressed={watch.notify}
          title={
            watch.notify
              ? "Notifications on: firing also goes to your notifiers. Click to turn off."
              : "Notifications off: shown here only. Click to also send to your notifiers."
          }
          onClick={() => patch.mutate({ id: watch.id, notify: !watch.notify })}
        >
          {watch.notify ? <Bell className="size-3.5 text-primary" /> : <BellOff className="size-3.5" />}
        </Button>
        <Button
          size="sm"
          variant="ghost"
          onClick={() => patch.mutate({ id: watch.id, enabled: !watch.enabled })}
        >
          {watch.enabled ? "Pause" : "Resume"}
        </Button>
        <Button
          size="sm"
          variant="ghost"
          aria-label={`Delete watch ${watch.name}`}
          onClick={() => del.mutate(watch.id)}
        >
          <Trash2 className="size-3.5" />
        </Button>
      </div>
      <div className="mt-1 h-1 rounded-full bg-muted" aria-hidden>
        <div
          className={cn("h-full rounded-full", over ? "bg-warn" : "bg-[#3987e5]")}
          style={{ width: `${pct}%` }}
        />
      </div>
      <div className="mt-1 flex items-center gap-2 text-[11px] text-faint">
        <span className="truncate">{summarize(watch)}</span>
        <span className="ml-auto shrink-0">
          {byKind === "chat" ? "by chat agent" : "by you"}
          {watch.last_fired && (
            <>
              {" · fired "}
              <TimeAgo time={watch.last_fired} className="text-[11px] text-faint" />
            </>
          )}
        </span>
      </div>
    </li>
  );
}

export function WatchesPanel() {
  const q = useWatches();
  const list = q.data ?? [];
  if (!q.isLoading && list.length === 0) return null; // nothing to show until a watch exists
  return (
    <Panel title={`Watches (${list.length})`}>
      {q.isLoading ? (
        <Spinner />
      ) : (
        <ul>
          {list.map((w) => (
            <WatchRow key={w.id} watch={w} />
          ))}
        </ul>
      )}
    </Panel>
  );
}

export function WatchById({ id }: { id: string }) {
  const q = useWatches();
  const w = q.data?.find((x) => x.id === id);
  if (q.isLoading) return <div className="h-14 animate-pulse rounded-lg bg-muted/50" />;
  if (!w) return <Empty title="Watch deleted" />;
  return (
    <ul className="rounded-lg border border-border bg-card">
      <WatchRow watch={w} />
    </ul>
  );
}
