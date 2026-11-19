import { useAgent, useConfig, useHealth, useStatus } from "../api/queries";
import type { ModuleView, PolicyRule, Sends } from "../api/types";
import { KeysPanel } from "../components/Keys";
import { Badge, cn, Empty, ErrorNote, Field, PageHeader, Panel, Spinner, TimeAgo } from "../components/kit";
import { analystRole } from "../lib/decisions";
import { compactNumber, formatDuration } from "../lib/format";

export function System() {
  const status = useStatus();
  const agent = useAgent().data;
  const config = useConfig();
  const health = useHealth().data;
  const s = status.data;
  const c = config.data;
  if (status.error || config.error) return <ErrorNote error={status.error ?? config.error} />;
  if (!s || !c) return <Spinner />;

  const counters = Object.entries(s.counters).sort(([a], [b]) => a.localeCompare(b));
  const dropped = counters.filter(([k, v]) => k.includes("dropped") && v > 0);

  return (
    <div className="mx-auto flex max-w-[1300px] flex-col gap-3">
      <PageHeader
        title="System"
        sub="What is loaded and how it is configured. Policy reloads with systemctl reload warden; other settings need a restart. Pack and feed modes are changed on the Rules page."
      />
      {dropped.length > 0 && (
        <div role="alert" className="rounded-xl bg-warn/10 px-4 py-3 text-[#f5d77a]">
          Records were dropped because the pipeline was behind:{" "}
          {dropped.map(([k, v]) => `${k} = ${v}`).join(", ")}
        </div>
      )}
      <div className="grid gap-3 lg:grid-cols-2">
        {health && (
          <Panel title="Health">
            <ul className="divide-y divide-border/60 text-[12px]">
              {health.items.map((i) => (
                <li key={i.component} className="flex items-baseline gap-3 px-3 py-1.5">
                  <span className="mono w-20 shrink-0">{i.component}</span>
                  <span
                    className={cn(
                      "mono w-10 shrink-0 font-medium",
                      i.status === "fail" && "text-destructive",
                      i.status === "warn" && "text-warn",
                      i.status === "ok" && "text-ok",
                      i.status === "off" && "text-faint",
                    )}
                  >
                    {i.status}
                  </span>
                  <span className="min-w-0 break-words text-muted-foreground">
                    {i.reason}
                    {i.since && (
                      <>
                        {" "}
                        (since <TimeAgo time={i.since} />)
                      </>
                    )}
                  </span>
                </li>
              ))}
            </ul>
          </Panel>
        )}
        <Panel title="Daemon">
          <dl>
            <Field label="Host">{s.host}</Field>
            <Field label="Version">{s.version || "—"}</Field>
            <Field label="Uptime">{s.uptime}</Field>
            <Field label="Data directory">
              <span className="mono">{c.data_dir}</span>
            </Field>
            <Field label="Config">
              <ol className="space-y-0.5">
                {c.layers.map((l) => (
                  <li key={l} className="mono text-[12px]">
                    {l}
                  </li>
                ))}
              </ol>
              {c.layers.length > 1 && (
                <div className="text-[11px] text-faint">
                  Merged in this order; later files win. warden config explain shows where each value came
                  from.
                </div>
              )}
            </Field>
            <Field label="Event retention">{formatDuration(c.pipeline.retention)}</Field>
            <Field label="Pipeline queue">
              <span className="tnum">{c.pipeline.queue_size}</span> records per stage
            </Field>
            <Field label="Correlation window">{formatDuration(c.correlation_window)}</Field>
            <Field label="Stored">
              {compactNumber(s.counts.events ?? 0)} events, {s.counts.incidents ?? 0} incidents
            </Field>
          </dl>
        </Panel>

        <Panel title="Policy">
          <dl>
            <Field label="Mode">
              <span className={c.policy.mode === "enforce" ? "text-ok" : "text-sev-low"}>
                {c.policy.mode}
              </span>
            </Field>
            <Field label="Default verdict">{c.policy.default}</Field>
            <Field label="Rate limit">
              {c.policy.rate_limit.max_actions} automatic actions per{" "}
              {formatDuration(c.policy.rate_limit.per)}
            </Field>
            <Field label="Maximum TTL">{formatDuration(c.policy.max_ttl)}</Field>
            <Field label="Escalation">
              {Object.entries(c.policy.escalation ?? {}).map(([k, v]) => (
                <div key={k}>
                  <span className="mono">{k}</span>: {v.map(formatDuration).join(" → ")}
                </div>
              ))}
            </Field>
            <Field label="Never touch">
              <span className="mono">{c.policy.never_touch.join(", ") || "—"}</span>
              <div className="text-[11px] text-faint">Loopback is always protected.</div>
            </Field>
            <Field label="Rules">
              <ol className="space-y-0.5">
                {c.policy.rules.map((r, i) => (
                  // biome-ignore lint/suspicious/noArrayIndexKey: policy rules are ordered and have no id
                  <li key={i} className="mono text-[12px]">
                    {r.kind || "*"} by {r.by || "*"}
                    {r.max_ttl ? ` ≤ ${formatDuration(r.max_ttl)}` : ""}
                    {ruleConditions(r).map((c) => (
                      <span key={c} className="text-muted-foreground">
                        , {c}
                      </span>
                    ))}{" "}
                    → <span className="text-foreground">{r.decide}</span>
                  </li>
                ))}
                {c.policy.rules.length === 0 && <li className="text-faint">none</li>}
              </ol>
            </Field>
          </dl>
        </Panel>

        <Panel title="Modules">
          <dl>
            <Mods label="Sources" items={c.sources} />
            <Mods label="Parsers" items={c.parsers} />
            <Mods label="Enrichers" items={c.enrichers} />
            <Mods label="Detectors" items={c.detectors} />
            <Mods label="Actuators" items={c.actuators} />
            <Mods label="Auditors" items={c.auditors} />
            <Mods label="Notifiers" items={c.notifiers} />
            <Mods label="Exporters" items={c.exporters} />
            <Field label="Analyst">
              {c.analyst.enabled ? (
                <span>
                  <span className="mono">{c.analyst.module}</span>, {c.analyst.daily_budget} calls/day
                </span>
              ) : (
                <span className="text-faint">off</span>
              )}
              <div className="text-[11px] text-faint">
                {analystRole(c.analyst, agent, c.audit.summarize).hint}
              </div>
            </Field>
            <Field label="Scorer">
              {c.scorer.enabled ? (
                <span>
                  <span className="mono">{c.scorer.module}</span>, {c.scorer.min_severity}+ incidents,{" "}
                  {c.scorer.shadow ? "shadow (recorded only)" : "cascade on"}
                </span>
              ) : (
                <span className="text-faint">off</span>
              )}
            </Field>
          </dl>
        </Panel>

        <OutboundPanel items={c.outbound} />

        <Panel title="Enforcement and reporting">
          <dl>
            <Field label="Enforcer">
              {c.enforcer.embedded ? "embedded (development only)" : "separate process"}
            </Field>
            <Field label="If unreachable">
              {c.enforcer.on_unreachable === "drop"
                ? "drop automatic actions at once (and alert)"
                : `queue automatic actions and retry (up to ${c.enforcer.queue_size}, for ${formatDuration(c.enforcer.queue_timeout)})`}
            </Field>
            <Field label="Rule pack errors">
              {c.rules.on_error === "fail" ? (
                <span>refuse to start when a pack fails to load</span>
              ) : (
                <span>keep: log, alert and load the other packs</span>
              )}
              {c.rules.dirs.length > 0 && (
                <div className="mono text-[11px] text-faint">{c.rules.dirs.join(", ")}</div>
              )}
            </Field>
            <Field label="Host audit">
              {c.audit.every > 0 ? (
                `every ${formatDuration(c.audit.every)}`
              ) : (
                <span className="text-faint">on demand</span>
              )}
              {c.audit.summarize && (
                <span className="text-muted-foreground">
                  {c.analyst.enabled ? ", summarized by the analyst" : ", no summary (the analyst is off)"}
                </span>
              )}
            </Field>
            <Field label="Alerts">{c.reporting.alert_min_severity} and above</Field>
            <Field label="Digest">
              {c.reporting.digest_every > 0 ? (
                `every ${formatDuration(c.reporting.digest_every)}`
              ) : (
                <span className="text-faint">off</span>
              )}
            </Field>
          </dl>
        </Panel>

        <KeysPanel />

        <Panel title="Counters" bodyClassName="max-h-96 overflow-auto">
          <table className="w-full">
            <tbody>
              {counters.map(([k, v]) => (
                <tr key={k} className="border-b border-border/50 last:border-0">
                  <td className="mono px-3 py-1 text-[12px] break-all text-muted-foreground">{k}</td>
                  <td className="tnum px-3 py-1 text-right">{v}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      </div>
    </div>
  );
}

/** The label and edge matchers of a policy rule, as written in the config. */
function ruleConditions(r: PolicyRule): string[] {
  const out: string[] = [];
  if (r.confidence) out.push(`confidence ${r.confidence}`);
  if (r.spoofable) out.push(`spoofable ${r.spoofable}`);
  if (r.attack) out.push(`attack ${r.attack}`);
  if (r.edge) out.push(`edge ${r.edge}`);
  if (r.kev !== undefined) out.push(r.kev ? "known exploited CVE" : "no known exploited CVE");
  return out;
}

function Mods({ label, items }: { label: string; items: ModuleView[] }) {
  return (
    <Field label={label}>
      {items.length === 0 ? (
        <span className="text-faint">none</span>
      ) : (
        <ul className="space-y-0.5">
          {items.map((m) => (
            <li key={m.name} className="mono text-[12px]">
              {m.module}
              {m.name !== m.module && <span className="text-muted-foreground"> ({m.name})</span>}
              {m.tag && <span className="text-faint"> tag={m.tag}</span>}
              {m.sends && m.sends !== "nothing" && <SendsBadge sends={m.sends} />}
            </li>
          ))}
        </ul>
      )}
    </Field>
  );
}

const SENDS_TEXT: Record<Sends, string> = {
  nothing: "nothing",
  own: "own requests",
  attacker: "attacker data",
  host: "host data",
};

const SENDS_HINT: Record<Sends, string> = {
  nothing: "No outbound traffic.",
  own: "Only this host's own requests, such as feed and GeoIP downloads.",
  attacker: "Attacker addresses or text they sent: log lines, user agents, paths.",
  host: "Facts about this host: evidence, audit findings, config.",
};

function SendsBadge({ sends }: { sends: Sends }) {
  return (
    <Badge
      title={SENDS_HINT[sends]}
      className={cn(
        "ml-1.5 font-sans",
        sends === "host" || sends === "attacker" ? "bg-warn/15 text-warn" : "",
      )}
    >
      sends {SENDS_TEXT[sends]}
    </Badge>
  );
}

/** Every enabled module that sends data off the host, with where it goes (ADR 0011). */
function OutboundPanel({ items }: { items: ModuleView[] }) {
  return (
    <Panel title="What leaves this host">
      {items.length === 0 ? (
        <Empty title="Nothing">No enabled module sends data off this host.</Empty>
      ) : (
        <ul>
          {items.map((m) => (
            <li
              key={m.name}
              className="grid grid-cols-[minmax(0,1fr)_auto] gap-x-2 border-b border-border/60 px-3 py-2 last:border-0"
            >
              <span className="mono text-[12px]">{m.name}</span>
              {m.sends ? (
                <SendsBadge sends={m.sends} />
              ) : (
                <Badge className="bg-warn/15 text-warn">undeclared</Badge>
              )}
              <span className="col-span-2 text-[12px] text-muted-foreground">
                {m.sends ? (
                  <>
                    to <span className="mono">{m.to}</span>. {SENDS_HINT[m.sends]}
                  </>
                ) : (
                  "This module declares no sends label: what it sends is unknown."
                )}
              </span>
            </li>
          ))}
        </ul>
      )}
      <p className="border-t border-border/60 px-3 py-2 text-[11px] text-faint">
        A module that needs an API key sends nothing until the key is set. warden doctor says which are idle.
      </p>
    </Panel>
  );
}
