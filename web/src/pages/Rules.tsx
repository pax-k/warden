import { useState } from "react";
import { useRules } from "../api/queries";
import { cn, Empty, ErrorNote, PageHeader, Panel, SeverityBadge, Spinner, TimeAgo } from "../components/ui";
import { compactNumber } from "../lib/format";

export function Rules({ extra }: { extra?: React.ReactNode }) {
  const q = useRules("7d");
  const [open, setOpen] = useState<string>();
  const rules = [...(q.data ?? [])].sort((a, b) => b.hits - a.hits || a.id.localeCompare(b.id));
  const max = Math.max(1, ...rules.map((r) => r.hits));

  return (
    <div className="mx-auto flex max-w-[1100px] flex-col gap-3">
      <PageHeader
        title="Rules"
        sub="Deterministic detection rules and how often each fired in the last 7 days."
      />
      {extra}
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
                <li key={r.id} className="border-b border-line/60 last:border-0">
                  <button
                    type="button"
                    className="grid w-full cursor-pointer grid-cols-[5rem_minmax(0,1fr)_8rem_3rem_6rem] items-center gap-3 px-3 py-2 text-left hover:bg-raised/60"
                    aria-expanded={isOpen}
                    onClick={() => setOpen(isOpen ? undefined : r.id)}
                  >
                    <SeverityBadge severity={r.severity} />
                    <span className="min-w-0">
                      <span className="mono font-medium">{r.id}</span>
                      <span className="block truncate text-[12px] text-muted">{r.summary}</span>
                    </span>
                    <span className="h-1.5 rounded-full bg-raised" aria-hidden>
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
                      {r.description && <p className="text-muted">{r.description}</p>}
                      <p className="text-muted">
                        Detector <span className="mono text-fg">{r.detector}</span>
                        {r.proposes ? (
                          <>
                            ; proposes <span className="mono text-fg">{r.proposes}</span> when it fires
                            (policy decides whether that happens).
                          </>
                        ) : (
                          "; alerts only."
                        )}
                      </p>
                      {r.yaml && (
                        <pre className="overflow-auto rounded-md border border-line bg-bg p-2 text-[11.5px] leading-relaxed">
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
    </div>
  );
}
