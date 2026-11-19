import { RefreshCw } from "lucide-react";
import { useState } from "react";
import { useConfig, useFindings, useRunAudit } from "../api/queries";
import { type Finding, SEVERITIES, type Severity } from "../api/types";
import { useAsk } from "../components/chat-context";
import { HardenPanel, RuntimesPanel, ScanPanel } from "../components/HostChecks";
import { Button, cn, Empty, ErrorNote, PageHeader, Panel, SeverityBadge, Spinner } from "../components/kit";
import { relativeTime, severityRank, ulidTime } from "../lib/format";

const fkey = (f: Finding) => `${f.auditor}/${f.check_id}/${f.title}`;

export function Posture() {
  const q = useFindings();
  const run = useRunAudit();
  const cfg = useConfig().data;
  const noAuditors = cfg !== undefined && cfg.auditors.length === 0;
  const ask = useAsk();
  const [open, setOpen] = useState<string>();
  const data = q.data;
  const findings = [...(data?.findings ?? [])].sort(
    (a, b) => severityRank[b.severity] - severityRank[a.severity],
  );
  const counts = Object.fromEntries(
    SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length]),
  ) as Record<Severity, number>;
  const added = new Set((data?.added ?? []).map(fkey));
  const ranAt = data?.run_id ? ulidTime(data.run_id) : undefined;

  return (
    <div className="mx-auto flex max-w-[1100px] flex-col gap-3">
      <PageHeader
        title="Posture"
        sub={
          ranAt
            ? `Last host audit ${relativeTime(ranAt.toISOString(), Date.now())}. Findings are read-only observations; only sudo warden harden apply changes settings, on the host.`
            : "Host audit findings."
        }
      >
        {ask && findings.length > 0 && (
          <Button
            onClick={() => ask({ route: "posture" }, "Which audit findings should I fix first, and how?")}
          >
            Ask what to fix first
          </Button>
        )}
        <Button variant="primary" busy={run.isPending} onClick={() => run.mutate(undefined)}>
          <RefreshCw className="size-3.5" />
          {run.isPending ? "Auditing…" : "Run audit now"}
        </Button>
      </PageHeader>
      {run.error && <ErrorNote error={run.error} />}

      <div className="grid grid-cols-5 gap-2">
        {[...SEVERITIES].reverse().map((s) => (
          <div key={s} className="rounded-xl bg-card px-4 py-3">
            <SeverityBadge severity={s} />
            <div className={cn("tnum mt-1 text-2xl font-semibold", counts[s] === 0 && "text-faint")}>
              {counts[s]}
            </div>
          </div>
        ))}
      </div>

      {data?.summary && (
        <Panel
          title="Analyst summary"
          actions={<span className="mono text-[11px] font-normal text-faint">{data.summary.by}</span>}
        >
          {/* Model-written text: rendered as plain text, never as markup. */}
          <p className="px-3 py-2 break-words whitespace-pre-wrap text-muted-foreground">
            {data.summary.summary}
          </p>
        </Panel>
      )}

      {(data?.added?.length || data?.resolved?.length) && (
        <Panel title="Changed since the previous audit" bodyClassName="grid gap-3 p-3 md:grid-cols-2">
          <ChangeList title="New" tone="text-warn" items={data?.added ?? []} />
          <ChangeList title="Resolved" tone="text-ok" items={data?.resolved ?? []} />
        </Panel>
      )}

      <Panel title={`Findings (${findings.length})`}>
        {q.error ? (
          <ErrorNote error={q.error} />
        ) : q.isLoading ? (
          <Spinner />
        ) : !data?.run_id ? (
          <Empty title="No audit has run yet">Run one now, or wait for the scheduled audit.</Empty>
        ) : findings.length === 0 ? (
          noAuditors ? (
            <Empty title="No auditors configured">
              Add auditors (auditor.sshd, auditor.sysctl, auditor.updates, …) to the config to audit this
              host.
            </Empty>
          ) : (
            <Empty title="No findings">The configured auditors found nothing to report.</Empty>
          )
        ) : (
          <ul>
            {findings.map((f) => {
              const k = fkey(f);
              const isOpen = open === k;
              return (
                <li key={k} className="border-b border-border/60 last:border-0">
                  <button
                    type="button"
                    className="flex w-full cursor-pointer items-center gap-2 px-3 py-2 text-left hover:bg-muted/60"
                    aria-expanded={isOpen}
                    onClick={() => setOpen(isOpen ? undefined : k)}
                  >
                    <SeverityBadge severity={f.severity} />
                    <span className="min-w-0 flex-1 truncate font-medium">{f.title}</span>
                    {added.has(k) && <span className="text-[11px] font-medium text-warn">new</span>}
                    <span className="mono text-[11px] text-faint">
                      {f.auditor}/{f.check_id}
                    </span>
                  </button>
                  {isOpen && (
                    <div className="space-y-2 px-3 pb-3 text-[12px]">
                      {f.detail && (
                        <p className="mono break-words whitespace-pre-wrap text-muted-foreground">
                          {f.detail}
                        </p>
                      )}
                      {f.remediation && (
                        <div>
                          <div className="mb-0.5 text-[12px] font-medium text-muted-foreground">
                            How to fix
                          </div>
                          <p className="mono break-words whitespace-pre-wrap">{f.remediation}</p>
                        </div>
                      )}
                      {!f.detail && !f.remediation && <p className="text-faint">No further detail.</p>}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </Panel>

      <HardenPanel />
      <div className="grid gap-3 lg:grid-cols-2">
        <ScanPanel />
        <RuntimesPanel />
      </div>
    </div>
  );
}

function ChangeList({ title, tone, items }: { title: string; tone: string; items: Finding[] }) {
  return (
    <div>
      <div className={cn("mb-1 text-[12px] font-semibold", tone)}>
        {title} ({items.length})
      </div>
      {items.length === 0 ? (
        <div className="text-faint">None</div>
      ) : (
        <ul className="space-y-1">
          {items.map((f) => (
            <li key={fkey(f)} className="flex items-center gap-2">
              <SeverityBadge severity={f.severity} />
              <span className="truncate">{f.title}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
