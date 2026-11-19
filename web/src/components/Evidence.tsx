import type { ReactNode } from "react";
import { useEvidence } from "../api/queries";
import type { Evidence } from "../api/types";
import { fullTime, shortDate } from "../lib/format";
import { Badge, cn, ErrorNote, Field, Hint, LEVEL, Panel, Spinner, TimeAgo } from "./kit";

/**
 * The code-computed evidence for an incident (internal/evidence): the same
 * facts the analyst is given. Counts are bucketed ("10+") and times rounded to
 * the minute, so the hash only changes when the facts do.
 */
export function EvidencePanel({ id, className }: { id: string; className?: string }) {
  const q = useEvidence(id);
  const d = q.data;
  const stale = d?.assessed_hash !== undefined && d.assessed_hash !== d.hash;
  return (
    <Panel
      title="Evidence"
      className={className}
      actions={
        d && (
          <>
            {d.assessed_hash !== undefined && (
              <Hint
                text={
                  stale
                    ? "The facts changed after the analyst's last assessment."
                    : "The analyst's assessment was made on exactly these facts."
                }
              >
                <span>
                  <Badge className={stale ? "border-warn/40 bg-warn/10 text-warn" : "text-muted-foreground"}>
                    {stale ? "changed since assessed" : "assessed"}
                  </Badge>
                </span>
              </Hint>
            )}
            <Hint text={`Evidence hash ${d.hash}`}>
              <span className="mono text-[11px] font-normal text-faint normal-case">
                {d.hash.slice(0, 12)}
              </span>
            </Hint>
          </>
        )
      }
    >
      {q.error ? <ErrorNote error={q.error} /> : !d ? <Spinner /> : <EvidenceFacts ev={d.evidence} />}
    </Panel>
  );
}

function EvidenceFacts({ ev }: { ev: Evidence }) {
  const { incident: inc, source: src, network: net, intel, history: hist } = ev;
  const [from = "", to = ""] = ev.window;
  return (
    <div>
      <Section title="Incident">
        <Field label="Rules">
          <List items={inc.rules} mono />
        </Field>
        <Field label="Signals">
          <span className="tnum">{inc.signals}</span>
        </Field>
        {!!inc.confidence && <Field label="Rule confidence">{LEVEL[inc.confidence] ?? inc.confidence}</Field>}
        {!!inc.spoofable && <Field label="Spoofable">{LEVEL[inc.spoofable] ?? inc.spoofable}</Field>}
        {!!inc.attack?.length && (
          <Field label="ATT&CK">
            <List items={inc.attack} mono />
          </Field>
        )}
        {!!inc.cve?.length && (
          <Field label="CVE probed">
            <List items={inc.cve} mono />
          </Field>
        )}
        {!!inc.exploits?.length && (
          <Field label="Exploitation">
            <ul className="space-y-0.5">
              {inc.exploits.map((x) => (
                <li key={x.id} className="flex flex-wrap items-center gap-1.5">
                  <span className="mono">{x.id}</span>
                  {x.kev && (
                    <Hint
                      text={`On the CISA Known Exploited Vulnerabilities catalogue${x.kev_added ? ` since ${x.kev_added}` : ""}: attackers use it in the wild.`}
                    >
                      <span>
                        <Badge className="border-destructive/40 bg-destructive/10 text-destructive">
                          KEV
                        </Badge>
                      </span>
                    </Hint>
                  )}
                  {x.ransomware && (
                    <Badge className="border-destructive/40 text-destructive">used by ransomware</Badge>
                  )}
                  {x.epss !== undefined && x.epss > 0 && (
                    <Hint
                      text={`FIRST EPSS${x.epss_date ? ` (${x.epss_date})` : ""}: probability of exploitation in the next 30 days${x.percentile ? `, higher than ${Math.round(x.percentile * 100)}% of CVEs` : ""}.`}
                    >
                      <span className="tnum text-muted-foreground">EPSS {(x.epss * 100).toFixed(1)}%</span>
                    </Hint>
                  )}
                </li>
              ))}
            </ul>
          </Field>
        )}
      </Section>

      {src ? (
        <Section title="Source">
          <Field label="Events">
            <span className="tnum">{src.events}</span>
            {Object.keys(src.by_kind).length > 0 && (
              <span className="ml-2 text-muted-foreground">
                (
                {Object.entries(src.by_kind)
                  .sort(([a], [b]) => a.localeCompare(b))
                  .map(([k, n]) => `${k} ${n}`)
                  .join(", ")}
                )
              </span>
            )}
            {src.truncated && <span className="ml-2 text-warn">truncated</span>}
          </Field>
          <Field label="First / last seen">
            <TimeAgo time={src.first_seen} className="text-foreground" /> –{" "}
            <TimeAgo time={src.last_seen} className="text-foreground" />
          </Field>
          {!!src.services?.length && (
            <Field label="Services">
              <List items={src.services} />
            </Field>
          )}
          {src.distinct_users && <Field label="Distinct users">{src.distinct_users}</Field>}
          {src.failed_logins && <Field label="Failed logins">{src.failed_logins}</Field>}
          {(src.failed_logins || src.success_after_failures) && (
            <Field label="Success after failures">
              {src.success_after_failures ? (
                <span className="font-semibold text-destructive">
                  yes
                  {src.first_success_after_failures && (
                    <span className="font-normal">
                      {", first at "}
                      <time
                        dateTime={src.first_success_after_failures}
                        title={fullTime(src.first_success_after_failures)}
                      >
                        {shortDate(src.first_success_after_failures)}
                      </time>
                    </span>
                  )}
                </span>
              ) : (
                <span className="text-muted-foreground">no</span>
              )}
            </Field>
          )}
          {src.http_status && (
            <Field label="HTTP status">
              <span className="tnum">
                {Object.entries(src.http_status)
                  .sort(([a], [b]) => a.localeCompare(b))
                  .map(([k, n]) => `${k} ${n}`)
                  .join(", ")}
              </span>
            </Field>
          )}
          {!!src.path_classes?.length && (
            <Field label="Paths probed">
              <List items={src.path_classes} />
            </Field>
          )}
          {!!src.ua_classes?.length && (
            <Field label="User agents">
              <List items={src.ua_classes} />
            </Field>
          )}
        </Section>
      ) : (
        ev.incident.key.startsWith("src_ip:") && (
          <Section title="Source">
            <div className="px-3 py-1.5 text-muted-foreground">No stored events in the window.</div>
          </Section>
        )
      )}

      {net && (
        <Section title="Network">
          {net.country && <Field label="Country">{net.country}</Field>}
          {net.asn && (
            <Field label="ASN">
              <span className="mono">AS{net.asn}</span>
              {net.org && <span className="ml-2 text-muted-foreground">{net.org}</span>}
            </Field>
          )}
          <Field label="Hosting">
            {net.hosting ? (
              <span>
                yes{net.provider && <span className="text-muted-foreground"> ({net.provider})</span>}
              </span>
            ) : (
              <span className="text-muted-foreground">no</span>
            )}
          </Field>
          {net.edge && (
            <Field label="CDN / WAF edge">
              <Badge className="border-warn/40 bg-warn/10 text-warn">{net.edge}</Badge>
              <span className="ml-2 text-[12px] text-muted-foreground">
                blocking it would cut off everyone behind the edge
              </span>
            </Field>
          )}
          {!!net.anon?.length && (
            <Field label="Anonymiser exit">
              <List items={net.anon} mono />
              <span className="ml-2 text-[12px] text-muted-foreground">
                the real client is unknown; the next attempt may come from another exit
              </span>
            </Field>
          )}
        </Section>
      )}

      {intel && (
        <Section title="Intel">
          {!!intel.lists?.length && (
            <Field label="Reputation lists">
              <List items={intel.lists} mono />
              {!!intel.confidence && (
                <span className="ml-2 text-muted-foreground">
                  confidence {LEVEL[intel.confidence] ?? intel.confidence}
                </span>
              )}
              {(intel.count ?? 0) > 1 && (
                <span className="ml-2 text-muted-foreground">{intel.count} independent providers</span>
              )}
            </Field>
          )}
          {!!intel.benign?.length && (
            <Field label="Warninglists">
              <List items={intel.benign} mono />
              <span className="ml-2 text-[12px] text-muted-foreground">known CDN, crawler or scanner</span>
            </Field>
          )}
        </Section>
      )}

      <Section title="History">
        <Field label="Past incidents">
          <span className="tnum">{hist.past_incidents}</span>
        </Field>
        <Field label="Banned now">
          {hist.banned_now ? (
            <span className="text-destructive">
              yes
              {hist.ban_expires && (
                <span className="text-muted-foreground">
                  , until <TimeAgo time={hist.ban_expires} />
                </span>
              )}
            </span>
          ) : (
            <span className="text-muted-foreground">no</span>
          )}
        </Field>
        {hist.never_touch && (
          <Field label="never_touch">
            <span className="text-ok">protected: warden will not act on it</span>
          </Field>
        )}
      </Section>
      <div className="border-t border-border/60 px-3 py-1.5 text-[11px] text-faint">
        Events from{" "}
        <time dateTime={from} title={fullTime(from)}>
          {shortDate(from)}
        </time>{" "}
        to{" "}
        <time dateTime={to} title={fullTime(to)}>
          {shortDate(to)}
        </time>
        . Counts above 10 are bucketed.
      </div>
    </div>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section aria-label={title} className="border-b border-border/60 last:border-0">
      <h3 className="px-4 pt-3 pb-1 text-[12px] font-semibold text-muted-foreground">{title}</h3>
      <dl>{children}</dl>
    </section>
  );
}

function List({ items, mono }: { items: string[]; mono?: boolean }) {
  return <span className={cn("break-words", mono && "mono text-[12px]")}>{items.join(", ")}</span>;
}
