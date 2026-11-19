import { useMutation } from "@tanstack/react-query";
import { Check, FlaskConical, TriangleAlert, X } from "lucide-react";
import { useState } from "react";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { api, type DraftVerb } from "../api/client";
import { useCreateDraft, useDecideDraft, useDraft } from "../api/queries";
import type { RuleDraft, SimResult } from "../api/types";
import { formatDuration, ipFromKey, shortDate, splitBy } from "../lib/format";
import { Badge, Button, cn, ErrorNote, IpChip, inputClass, Panel, TimeAgo } from "./kit";

const verdictText: Record<string, string> = {
  auto: "block automatically",
  ask: "ask you first",
  deny: "refuse",
  dryrun: "record only",
};
const verdictTone: Record<string, string> = {
  auto: "text-destructive",
  ask: "text-warn",
  deny: "text-muted-foreground",
  dryrun: "text-sev-low",
};

/** A YARA draft's clean scan: the files under scan.roots it matched. */
function FileScan({ result }: { result: SimResult }) {
  if (result.pending) {
    return (
      <p className="text-[12px] text-faint" data-testid="simulation">
        Clean scan pending: warden-scan.service runs this YARA rule over scan.roots on its next run and
        reports how many files it matches. warden itself never reads the files.
      </p>
    );
  }
  return (
    <div className="space-y-2 text-[12px]" data-testid="simulation">
      <div className="grid grid-cols-4 gap-2">
        <SimStat
          label="Files matched"
          value={result.fires}
          sub={`of ${result.events_scanned.toLocaleString()} scanned`}
        />
      </div>
      <p className="text-faint">
        Scanned on {shortDate(result.until)}. A match on a clean site is a false positive.
      </p>
      {result.top_keys.length > 0 && (
        <ul className="font-mono text-[11px] text-muted-foreground">
          {result.top_keys.map((k) => (
            <li key={k.key}>{k.key}</li>
          ))}
        </ul>
      )}
      {result.fires > 0 && (
        <Warn>
          It matches {result.fires} files on this host now. Check them before approving: on a clean site,
          every one is a false positive.
        </Warn>
      )}
    </div>
  );
}

/** What replaying stored events through a draft rule showed. */
export function Simulation({ result }: { result: SimResult }) {
  if (result.scope === "files") {
    return <FileScan result={result} />;
  }
  const span = formatDuration((Date.parse(result.until) - Date.parse(result.since)) * 1e6);
  const broad = result.distinct_keys > 20;
  return (
    <div className="space-y-2 text-[12px]" data-testid="simulation">
      <div className="grid grid-cols-4 gap-2">
        <SimStat
          label="Would have fired"
          value={result.fires}
          sub={`${result.distinct_keys} distinct keys`}
        />
        <SimStat
          label="Blocked automatically"
          value={result.would_block}
          tone={result.would_block > 0 ? "text-destructive" : undefined}
        />
        <SimStat
          label="Asked for approval"
          value={result.would_ask}
          tone={result.would_ask > 0 ? "text-warn" : undefined}
        />
        <SimStat label="Refused by policy" value={result.would_deny} />
      </div>
      <p className="text-faint">
        Replayed {result.events_scanned.toLocaleString()} stored events from the last {span}
        {result.first_fire && result.last_fire
          ? `; fired between ${shortDate(result.first_fire)} and ${shortDate(result.last_fire)}`
          : ""}
        .
        {result.policy_mode === "dryrun" &&
          " Policy is in dry-run mode now, so nothing would actually be blocked until that changes."}
      </p>
      {result.truncated && (
        <Warn>The replay hit its size or time limit, so these numbers are a lower bound.</Warn>
      )}
      {result.fires === 0 && (
        <Warn>
          This rule would not have fired on anything stored. It may be too strict, or match fields that the
          logs do not contain.
        </Warn>
      )}
      {broad && (
        <Warn>
          It fired for {result.distinct_keys} different sources. Check that it is not too broad before
          approving.
        </Warn>
      )}
      {result.would_deny > 0 && (
        <Warn>
          Some proposals were refused by policy (for example never_touch addresses): the rule matches traffic
          you have said not to block.
        </Warn>
      )}
      {result.outcomes.length > 0 && (
        <table className="w-full text-left">
          <thead className="text-[11px] text-muted-foreground">
            <tr className="border-b border-border">
              <th className="py-1 pr-2 font-medium">Address</th>
              <th className="py-1 pr-2 font-medium">When</th>
              <th className="py-1 pr-2 font-medium">Policy would</th>
              <th className="py-1 font-medium">For</th>
            </tr>
          </thead>
          <tbody>
            {result.outcomes.map((o) => (
              <tr key={`${o.target}-${o.time}`} className="border-b border-border/50 last:border-0">
                <td className="py-0.5 pr-2">
                  <IpChip addr={o.target} />
                </td>
                <td className="tnum mono py-0.5 pr-2 text-faint">{shortDate(o.time)}</td>
                <td className={cn("py-0.5 pr-2", verdictTone[o.verdict])} title={o.reason}>
                  {verdictText[o.verdict] ?? o.verdict}
                </td>
                <td className="tnum py-0.5">{o.verdict === "deny" ? "—" : formatDuration(o.ttl)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {result.outcomes.length === 0 && result.top_keys.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {result.top_keys.slice(0, 12).map((k) => {
            const ip = ipFromKey(k.key);
            return (
              <span
                key={k.key}
                className="inline-flex items-center gap-1 rounded border border-border px-1.5 py-0.5"
              >
                {ip ? <IpChip addr={ip} /> : <span className="mono">{k.key}</span>}
                <span className="tnum text-faint">×{k.fires}</span>
              </span>
            );
          })}
        </div>
      )}
    </div>
  );
}

function SimStat({ label, value, sub, tone }: { label: string; value: number; sub?: string; tone?: string }) {
  return (
    <div className="rounded-lg bg-sunken px-2.5 py-2">
      <div className="text-[11px] text-muted-foreground">{label}</div>
      <div className={cn("tnum text-lg leading-tight font-semibold", tone, value === 0 && "text-faint")}>
        {value}
      </div>
      {sub && <div className="text-[10px] text-faint">{sub}</div>}
    </div>
  );
}

function Warn({ children }: { children: React.ReactNode }) {
  return (
    <div className="flex items-start gap-1.5 rounded-md border border-warn/30 bg-warn/5 px-2 py-1 text-warn">
      <TriangleAlert className="mt-0.5 size-3.5 shrink-0" />
      <span>{children}</span>
    </div>
  );
}

const byLabel: Record<string, string> = { chat: "Chat agent", operator: "Operator" };

/** A rule draft, rendered from the stored record. */
export function DraftCard({ draft, compact }: { draft: RuleDraft; compact?: boolean }) {
  const decide = useDecideDraft();
  const [byKind, byName] = splitBy(draft.by);
  const pending = draft.status === "draft";
  const busy = decide.isPending ? decide.variables?.verb : undefined;
  const autoBlocks = draft.result.would_block > 0 || draft.result.proposes === "block_ip";
  return (
    <article
      className={cn("rounded-xl bg-card px-5 py-4", pending && "ring-1 ring-warn/25 ring-inset")}
      data-testid="draft-card"
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-semibold">New rule</span>
        <span className="mono">{draft.rule_id}</span>
        <Badge
          className={
            pending ? "border-warn/40 bg-warn/10 text-warn" : "border-input bg-muted text-muted-foreground"
          }
        >
          {pending ? "awaiting review" : draft.status}
        </Badge>
        {draft.status === "approved" && (
          <Badge
            data-testid="draft-mode"
            className={
              draft.mode === "enforce"
                ? "border-destructive/40 bg-destructive/10 text-destructive"
                : "border-sev-low/40 bg-sev-low/10 text-sev-low"
            }
          >
            {draft.mode === "enforce" ? "enforcing" : "monitor"}
          </Badge>
        )}
        <span className="text-[12px] text-muted-foreground">
          by {byLabel[byKind] ?? byKind}
          {byName && <span className="mono"> {byName}</span>}
        </span>
        <TimeAgo time={draft.created} className="ml-auto text-[11px]" />
      </div>
      {draft.rationale && (
        <p className="mt-2 break-words whitespace-pre-wrap text-muted-foreground">{draft.rationale}</p>
      )}
      <pre className="mt-2 overflow-auto rounded-lg bg-sunken p-3 text-[11.5px] leading-relaxed">
        {draft.yaml}
      </pre>
      {!compact && (
        <div className="mt-2">
          <Simulation result={draft.result} />
        </div>
      )}
      {compact && (
        <p className="mt-2 text-[12px] text-muted-foreground">
          Simulation: would have fired {draft.result.fires} times for {draft.result.distinct_keys} sources;{" "}
          {draft.result.would_block} blocked automatically, {draft.result.would_ask} asked,{" "}
          {draft.result.would_deny} refused.
        </p>
      )}
      {pending && (
        <>
          {autoBlocks && (
            <p className="mt-2 text-[12px] text-muted-foreground">
              Once approved the rule starts in monitor mode: it records what it would do and blocks nothing.
              After you promote it, your policy can let it block addresses{" "}
              <strong className="text-foreground">without asking</strong>.
            </p>
          )}
          <div className="mt-2.5 flex flex-wrap items-center gap-2">
            <Button
              variant="primary"
              busy={busy === "approve"}
              disabled={!!busy}
              onClick={() => decide.mutate({ id: draft.id, verb: "approve" })}
            >
              <Check className="size-3.5" /> Approve and load rule
            </Button>
            <Button
              busy={busy === "reject"}
              disabled={!!busy}
              onClick={() => decide.mutate({ id: draft.id, verb: "reject" })}
            >
              <X className="size-3.5" /> Reject
            </Button>
          </div>
        </>
      )}
      {draft.status === "approved" && (
        <div className="mt-2.5 flex flex-wrap items-center gap-2">
          {draft.mode === "enforce" ? (
            <Button
              size="sm"
              busy={busy === "demote"}
              disabled={!!busy}
              onClick={() => decide.mutate({ id: draft.id, verb: "demote" })}
            >
              Back to monitor
            </Button>
          ) : (
            <Button
              size="sm"
              variant="primary"
              busy={busy === "promote"}
              disabled={!!busy}
              onClick={() => decide.mutate({ id: draft.id, verb: "promote" })}
            >
              Promote: let it act
            </Button>
          )}
          <Button
            size="sm"
            busy={busy === "retire"}
            disabled={!!busy}
            onClick={() => decide.mutate({ id: draft.id, verb: "retire" })}
          >
            Unload this rule
          </Button>
        </div>
      )}
      {decide.error && (
        <div role="alert" className="mt-2 text-[12px] text-destructive">
          {decide.error.message}
        </div>
      )}
    </article>
  );
}

/** Mode and controls for a rule loaded from an approved draft (on the rule's row). */
export function ApprovedDraftControls({
  draft,
  busy,
  onVerb,
}: {
  draft: RuleDraft;
  busy: boolean;
  onVerb: (verb: DraftVerb) => void;
}) {
  const enforcing = draft.mode === "enforce";
  return (
    <div className="flex flex-wrap items-center gap-2" data-testid="approved-draft">
      <span className="text-muted-foreground">
        Loaded from an approved draft,{" "}
        {enforcing ? (
          <strong className="text-foreground">enforcing</strong>
        ) : (
          <>
            <strong className="text-foreground">monitor mode</strong>: it records what it would do and blocks
            nothing
          </>
        )}
        .
      </span>
      {enforcing ? (
        <Button size="sm" busy={busy} onClick={() => onVerb("demote")}>
          Back to monitor
        </Button>
      ) : (
        <Button size="sm" variant="primary" busy={busy} onClick={() => onVerb("promote")}>
          Promote: let it act
        </Button>
      )}
      <Button size="sm" busy={busy} onClick={() => onVerb("retire")}>
        Unload this rule
      </Button>
    </div>
  );
}

export function DraftById({ id }: { id: string }) {
  const q = useDraft(id);
  if (q.error)
    return (
      <div className="text-[12px] text-destructive">Could not load the rule draft: {q.error.message}</div>
    );
  if (!q.data) return <div className="h-24 animate-pulse rounded-lg bg-muted/50" />;
  return <DraftCard draft={q.data} compact />;
}

const TEMPLATE = `id: my-new-rule
description: What this detects, in one sentence
match: {kind: auth.fail}
group_by: src_ip
count: 10
window: 5m
severity: medium
propose: {kind: block_ip, ttl: 1h}
`;

/** Write a rule, replay stored events through it, then send it to review. */
export function DraftEditor() {
  const [text, setText] = useState(TEMPLATE);
  const [why, setWhy] = useState("");
  const sim = useMutation({ mutationFn: api.simulateDraft });
  const create = useCreateDraft();
  return (
    <Panel title="Try a new rule" bodyClassName="space-y-2 p-3">
      <p className="text-[12px] text-muted-foreground">
        Write one threshold rule and replay the stored events through it to see what it would have caught.
        Nothing is loaded until a draft is approved.
      </p>
      <Textarea
        aria-label="Rule YAML"
        spellCheck={false}
        rows={9}
        value={text}
        onChange={(e) => {
          setText(e.target.value);
          sim.reset();
        }}
        className="mono min-h-0 w-full resize-y bg-background p-2 text-[12px] leading-relaxed shadow-none md:text-[12px] dark:bg-background"
      />
      <Input
        aria-label="Why this rule"
        placeholder="Why this rule (shown on the review card)"
        value={why}
        onChange={(e) => setWhy(e.target.value)}
        className={cn(inputClass, "w-full")}
      />
      <div className="flex flex-wrap items-center gap-2">
        <Button busy={sim.isPending} onClick={() => sim.mutate({ yaml: text })}>
          <FlaskConical className="size-3.5" /> Simulate
        </Button>
        <Button
          variant="primary"
          busy={create.isPending}
          disabled={!sim.data}
          title={sim.data ? undefined : "Simulate first"}
          onClick={() => create.mutate({ yaml: text, rationale: why }, { onSuccess: () => sim.reset() })}
        >
          Send to review
        </Button>
      </div>
      {sim.error && <ErrorNote error={sim.error} />}
      {create.error && <ErrorNote error={create.error} />}
      {sim.data && <Simulation result={sim.data} />}
    </Panel>
  );
}
