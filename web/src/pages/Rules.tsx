import { useState } from "react";
import { useDecideDraft, useDrafts, useReloadRules, useRuleReloads, useRules } from "../api/queries";
import { DraftCard, DraftEditor } from "../components/Drafts";
import { FeedsPanel } from "../components/Feeds";
import {
  Button,
  cn,
  Empty,
  ErrorNote,
  PageHeader,
  Panel,
  SeverityBadge,
  Spinner,
  TimeAgo,
} from "../components/kit";
import { PacksPanel } from "../components/Packs";
import { compactNumber } from "../lib/format";

export function Rules() {
  const q = useRules("7d");
  const pending = useDrafts("draft");
  const approved = useDrafts("approved");
  const decide = useDecideDraft();
  const reloads = useRuleReloads(1);
  const reload = useReloadRules();
  const last = reloads.data?.[0];
  const approvedByRule = new Map((approved.data ?? []).map((d) => [d.rule_id, d.id]));
  const [open, setOpen] = useState<string>();
  const rules = [...(q.data ?? [])].sort((a, b) => b.hits - a.hits || a.id.localeCompare(b.id));
  const max = Math.max(1, ...rules.map((r) => r.hits));

  return (
    <div className="mx-auto flex max-w-[1100px] flex-col gap-3">
      <PageHeader
        title="Rules"
        sub="Deterministic detection rules and how often each fired in the last 7 days."
      >
        {last?.ok && (
          <span className="text-[12px] text-muted-foreground">
            rule packs loaded <TimeAgo time={last.time} /> ({last.trigger})
          </span>
        )}
        <Button busy={reload.isPending} onClick={() => reload.mutate(undefined)}>
          Reload rules
        </Button>
      </PageHeader>
      {last && !last.ok && (
        <div
          role="alert"
          className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-[13px]"
        >
          <p className="font-medium text-destructive">
            Rule pack reload failed (<TimeAgo time={last.time} />, {last.trigger}). The previous rules are
            still active.
          </p>
          <p className="mono mt-1 whitespace-pre-wrap break-words text-[12px] text-muted-foreground">
            {last.error}
          </p>
        </div>
      )}
      {(pending.data?.length ?? 0) > 0 && (
        <Panel title={`Drafts awaiting review (${pending.data!.length})`} bodyClassName="space-y-2 p-2">
          {pending.data!.map((d) => (
            <DraftCard key={d.id} draft={d} />
          ))}
        </Panel>
      )}
      <PacksPanel />
      <FeedsPanel />
      <Panel title={`Loaded rules (${rules.length})`}>
        {q.error ? (
          <ErrorNote error={q.error} />
        ) : q.isLoading ? (
          <Spinner />
        ) : rules.length === 0 ? (
          <Empty title="No rules loaded">Check the detectors section of the config.</Empty>
        ) : (
          <ul>
            {rules.map((r) => {
              const isOpen = open === r.id;
              return (
                <li key={r.id} className="border-b border-border/60 last:border-0">
                  <button
                    type="button"
                    className="grid w-full cursor-pointer grid-cols-[5rem_minmax(0,1fr)_8rem_3rem_6rem] items-center gap-3 px-3 py-2 text-left hover:bg-muted/60"
                    aria-expanded={isOpen}
                    onClick={() => setOpen(isOpen ? undefined : r.id)}
                  >
                    <SeverityBadge severity={r.severity} />
                    <span className="min-w-0">
                      <span className="mono font-medium">{r.id}</span>
                      {r.mode === "monitor" && (
                        <span
                          className="ml-2 rounded-sm border border-border px-1 text-[11px] text-muted-foreground"
                          title="Monitor mode: decides as usual but only records what it would have done"
                        >
                          monitor
                        </span>
                      )}
                      <span className="block truncate text-[12px] text-muted-foreground">{r.summary}</span>
                    </span>
                    <span className="h-1.5 rounded-full bg-muted" aria-hidden>
                      <span
                        className="block h-full rounded-full bg-[#3987e5]"
                        style={{ width: `${(r.hits / max) * 100}%` }}
                      />
                    </span>
                    <span className={cn("tnum text-right", r.hits === 0 && "text-faint")}>
                      {compactNumber(r.hits)}
                    </span>
                    <span className="text-right text-[12px]">
                      {r.last_fired ? (
                        <TimeAgo time={r.last_fired} />
                      ) : (
                        <span className="text-faint">never</span>
                      )}
                    </span>
                  </button>
                  {isOpen && (
                    <div className="space-y-2 px-3 pb-3 text-[12px]">
                      {r.description && <p className="text-muted-foreground">{r.description}</p>}
                      {r.pack && (
                        <p className="text-muted-foreground">
                          Rule pack <span className="mono text-foreground">{r.pack}</span> v{r.pack_version} (
                          <span className="mono">{r.source}</span>),{" "}
                          {r.mode === "monitor" ? "monitor" : "enforce"} mode.
                        </p>
                      )}
                      <p className="text-muted-foreground">
                        Detector <span className="mono text-foreground">{r.detector}</span>
                        {r.proposes ? (
                          <>
                            ; proposes <span className="mono text-foreground">{r.proposes}</span> when it
                            fires (policy decides whether that happens).
                          </>
                        ) : (
                          "; alerts only."
                        )}
                      </p>
                      {approvedByRule.has(r.id) && (
                        <div className="flex items-center gap-2">
                          <span className="text-muted-foreground">Loaded from an approved draft.</span>
                          <Button
                            size="sm"
                            busy={decide.isPending}
                            onClick={() => decide.mutate({ id: approvedByRule.get(r.id)!, verb: "retire" })}
                          >
                            Unload this rule
                          </Button>
                        </div>
                      )}
                      {r.yaml && (
                        <pre className="overflow-auto rounded-md border border-border bg-background p-2 text-[11.5px] leading-relaxed">
                          {r.yaml}
                        </pre>
                      )}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </Panel>
      <DraftEditor />
    </div>
  );
}
