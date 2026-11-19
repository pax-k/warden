import { useQuery } from "@tanstack/react-query";
import { api } from "../api/client";
import { KindHarden } from "../api/gen/model";
import { useHardenPlan, useRuntimes, useScanStatus } from "../api/queries";
import type { HardenEntry } from "../api/types";
import { Badge, Button, cn, Empty, ErrorNote, Field, Panel, Spinner, TimeAgo } from "./kit";

/** auditor.runtime's inventory (E1a): long-running programs and whether they run replaced code. */
export function RuntimesPanel() {
  const q = useRuntimes();
  const rs = q.data?.runtimes ?? [];
  if (q.isLoading) return null;
  if (q.error) return <ErrorNote error={q.error} />;
  // Nothing to show until warden-runtime.service has sent an inventory.
  if (!q.data?.time && rs.length === 0) return null;
  const stale = rs.filter((r) => r.stale).length;
  return (
    <Panel
      title={`Running services (${rs.length})`}
      actions={
        q.data?.time && (
          <span className="text-[11px] font-normal text-faint">
            inventory <TimeAgo time={q.data.time} className="text-faint" />
          </span>
        )
      }
    >
      <p className="px-3 pt-2 text-[12px] text-muted-foreground">
        {stale > 0
          ? `${stale} still run code that an update replaced. Restart them to load the fixed code.`
          : "None runs code that an update replaced."}
      </p>
      <div className="overflow-x-auto">
        <table className="w-full text-[12px]">
          <thead className="text-left text-faint">
            <tr>
              <th className="px-3 py-1.5 font-medium">Kind</th>
              <th className="px-2 py-1.5 font-medium">Unit</th>
              <th className="px-2 py-1.5 font-medium">Package</th>
              <th className="px-2 py-1.5 font-medium">Version</th>
              <th className="px-2 py-1.5 font-medium">Started</th>
              <th className="px-3 py-1.5 font-medium">State</th>
            </tr>
          </thead>
          <tbody>
            {rs.map((r) => (
              <tr key={`${r.unit ?? ""}-${r.pid}`} className="border-t border-border/60">
                <td className="mono px-3 py-1.5">{r.kind}</td>
                <td className="mono px-2 py-1.5" title={r.exe}>
                  {r.unit || <span className="text-faint">pid {r.pid}</span>}
                </td>
                <td className="mono px-2 py-1.5">
                  {r.bundled ? <span className="text-muted-foreground">bundled</span> : r.package || "—"}
                </td>
                <td className="mono px-2 py-1.5">{r.version || "—"}</td>
                <td className="px-2 py-1.5">
                  <TimeAgo time={r.started} />
                </td>
                <td className="px-3 py-1.5">
                  {r.stale ? (
                    <Badge className="bg-warn/15 text-warn">restart needed</Badge>
                  ) : (
                    <span className="text-faint">current</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}

const statusTone: Record<HardenEntry["status"], string> = {
  apply: "bg-ok/15 text-ok",
  risky: "bg-warn/15 text-warn",
  overridden: "bg-muted text-muted-foreground",
  skipped: "bg-muted text-faint",
};

/**
 * What `sudo warden harden apply` would write for the sshd and sysctl findings
 * (F1). The dashboard only shows the plan: applying stays a root command on
 * the host, with its own confirm window and rollback.
 */
export function HardenPanel() {
  const plan = useHardenPlan(true);
  const results = useQuery({
    queryKey: ["findings", "harden", "events"],
    queryFn: () => api.events({ kind: KindHarden, limit: 10 }),
  });
  const p = plan.data?.plan;
  if (plan.data && !plan.data.auditors && !results.data?.events.length) return null;
  return (
    <Panel
      title="Hardening plan"
      actions={
        <Button busy={plan.isFetching} onClick={() => plan.refetch()}>
          Check again
        </Button>
      }
    >
      {plan.error ? (
        <ErrorNote error={plan.error} />
      ) : plan.isLoading ? (
        <Spinner />
      ) : !plan.data?.auditors ? (
        <Empty title="No sshd or sysctl auditor">Add auditor.sshd or auditor.sysctl to plan fixes.</Empty>
      ) : !p?.entries.length ? (
        <Empty title="Nothing to fix">The sshd and sysctl auditors found nothing warden can fix.</Empty>
      ) : (
        <div className="space-y-2 p-3 text-[12px]">
          <p className="text-muted-foreground">
            warden writes only <span className="mono">/etc/ssh/sshd_config.d/10-warden.conf</span> and{" "}
            <span className="mono">/etc/sysctl.d/99-warden.conf</span>. Nothing changes until you run{" "}
            <span className="mono text-foreground">sudo warden harden apply</span> on the host. Risky fixes
            need <span className="mono">--only CHECK</span>.
          </p>
          {p.partial?.length ? (
            <p className="text-warn">
              The daemon could not read {p.partial.join(", ")}; the plan may miss an override. Run{" "}
              <span className="mono">sudo warden harden plan</span> to see all of it.
            </p>
          ) : null}
          <ul className="divide-y divide-border/60 rounded-lg border border-border/60">
            {p.entries.map((e) => (
              <li key={`${e.check}-${e.fix.key}`} className="space-y-0.5 px-3 py-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge className={statusTone[e.status]}>{e.status}</Badge>
                  <span className="mono font-medium">{e.line}</span>
                  <span className="mono ml-auto text-[11px] text-faint">{e.check}</span>
                </div>
                {(e.reason || e.fix.risk) && (
                  <div className="text-muted-foreground">{e.reason || e.fix.risk}</div>
                )}
              </li>
            ))}
          </ul>
          {Object.entries(p.diffs ?? {}).map(([file, diff]) => (
            <details key={file}>
              <summary className="cursor-pointer text-muted-foreground">
                Diff of <span className="mono">{file}</span>
              </summary>
              <pre className="mono mt-1 overflow-x-auto rounded-lg bg-sunken p-2 text-[11px]">{diff}</pre>
            </details>
          ))}
        </div>
      )}
      {results.data?.events.length ? (
        <div className="border-t border-border/60">
          <div className="px-3 pt-2 text-[12px] font-medium text-muted-foreground">Applied on this host</div>
          <ul>
            {results.data.events.map((ev) => (
              <li key={ev.id} className="flex items-baseline gap-2 px-3 py-1 text-[12px]">
                <TimeAgo time={ev.time} />
                <span className="mono">{ev.fields?.result ?? "?"}</span>
                <span className="min-w-0 flex-1 truncate text-muted-foreground">{ev.fields?.title}</span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </Panel>
  );
}

/** YARA file scanning (warden-scan.service, I7a): the last run, unrun packs and the queue. */
export function ScanPanel() {
  const q = useScanStatus();
  const s = q.data;
  if (q.error) return <ErrorNote error={q.error} />;
  if (!s?.enabled) return null;
  const notRun = Object.entries(s.not_run ?? {});
  return (
    <Panel title="File scan">
      <dl>
        <Field label="Roots">
          <span className="mono">{s.roots.join(", ")}</span>
        </Field>
        <Field label="Last full run">
          {s.last_run ? (
            <TimeAgo time={s.last_run} className="text-foreground" />
          ) : (
            <span className="text-faint">not yet: is warden-scan.timer enabled?</span>
          )}
        </Field>
        {s.last_run && (
          <Field label="Files">
            <span className="tnum">
              {s.files} seen, {s.scanned} read, {s.cached} unchanged
              {s.skipped ? `, ${s.skipped} too large` : ""}
              {s.errors ? `, ${s.errors} unreadable` : ""}
            </span>
          </Field>
        )}
        {s.last_run && (
          <Field label="Findings">
            <span className={cn("tnum", s.findings > 0 && "font-semibold text-warn")}>{s.findings}</span>
            {s.partial && <span className="ml-2 text-warn">ran out of time; the next run continues</span>}
            {s.dropped_hits || s.rejected ? (
              <span className="ml-2 text-warn">
                {s.dropped_hits ?? 0} hits over the limit, {s.rejected ?? 0} refused
              </span>
            ) : null}
          </Field>
        )}
        <Field label="Engine">
          {s.yr ? "yargo and yr (scan.yr)" : "yargo; packs that need yr do not run"}
        </Field>
        {notRun.length > 0 && (
          <Field label="Packs not run">
            <ul className="space-y-0.5">
              {notRun.map(([id, why]) => (
                <li key={id}>
                  <span className="mono">{id}</span> <span className="text-muted-foreground">{why}</span>
                </li>
              ))}
            </ul>
          </Field>
        )}
        {s.queued > 0 && (
          <Field label="Queued">
            {s.queued} written files wait for warden-scan-queue
            {s.queued_since && (
              <>
                {" "}
                since <TimeAgo time={s.queued_since} />
              </>
            )}
          </Field>
        )}
      </dl>
    </Panel>
  );
}
