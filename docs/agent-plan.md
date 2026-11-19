# Plan: a proactive agent that works an inbox

Status: A1a, A1b, A2a, A2b, A3a and A4 shipped in v0.5.0 (2026-11-19; PRs
#205, #206, #218, #222, #227, #235); A3b and A5 planned. Proposed 2026-11-18. Phases are marked A1…A5 (issues #105, #106, #109,
#110, #113 in the milestones named in [Phases](#phases)).
Replanned 2026-11-19: see [MVP plan](mvp-plan.md).
The decision is [ADR 0010](adr/0010-proactive-agent.md) (accepted
2026-11-19). It builds on [ADR 0004](adr/0004-llm-advisory-only.md),
[ADR 0005](adr/0005-web-ui-and-chat-agent.md), the
[decision-models plan](decision-models-plan.md) (P0c, P0d, P2–P5) and the
[Jev plan](jev-plan.md) (J0–J5), and does not replace them.

## Question

warden has two model-backed surfaces, and both wait to be asked:

- The **analyst** is off by default. It looks only at new or escalated
  incidents at `analyst.min_severity` (default `high`), with five read-only
  tools and at most 8 turns, and its block proposals are always `ask`.
- The **chat agent** only runs when the operator types. It has fifteen tools,
  three of which create records (`propose_block`, `draft_rule`,
  `create_watch`).

Nothing follows up on an incident, writes a briefing, reviews how the rules
are doing, or connects audit findings with live traffic. What should an agent
do on its own, what may it decide, what tools does it need, and what does the
operator see?

## Short answer

An **investigator and detection engineer that works an inbox, not an actor**.
Code decides when it runs (events and timers), each job has a fixed toolset,
output contract and budget, and everything it produces lands in an inbox as a
case file, a rule draft, a watch, a proposal or a briefing. Any change to
enforcement still goes through policy and the operator, exactly as today.

```
triggers (code)                       agent (internal/agent)                     inbox (operator)
─────────────────                     ──────────────────────                     ────────────────
incident uncertain (J3) ─┐            job = trigger + prompt                     Needs you:  approvals with case summary
watch fired ─────────────┤              + tool allowlist                         Investigations: case files
success after failures ──┼─► queue ─►   + output contract  ─► tool loop ─►      Suggestions: rule drafts, promotions
audit diff, KEV/feed ────┤  (priority,  + budget              (internal/chat)   FYI: posture, health
health item failing ─────┤   budget)                                 │
daily / weekly timers ───┘                                           ▼
                                                     records only: proposals (ask), drafts,
                                                     watches (TTL), notes, follow-ups, items
```

## Principles

1. **Code triggers, the agent investigates.** The model never decides when it
   runs. Triggers are events and timers in the engine; follow-ups it schedules
   are bounded per incident.
2. **Code computes, the agent explains.** Timelines, related keys, rule
   statistics and retro-hunts are deterministic queries. The agent reads their
   results and does not recount raw lines (same rule as `internal/evidence`).
3. **Records, not actions.** Every output is a stored record the operator can
   see, dismiss or approve. Bans stay `ask` (ADR 0004/0005) until the `act`
   level of A5 and its ADR.
4. **Low-risk autonomy is allowed and bounded.** Things that only observe or
   only read (watches, follow-ups, read-only audits, notes) need no approval,
   but each has a cap and an expiry.
5. **No path from log text to less protection.** No tool unbans, allowlists,
   edits configuration or policy, loads a rule, or fetches a URL. The
   false-positive job answers with a *narrower rule draft*, never an
   allowlist suggestion, because an attacker's own log lines can argue that
   they are a harmless monitor.
6. **Every run is explainable.** Each run stores its trigger, tool calls,
   tokens and outputs, so "why did it do that?" always has an answer.
7. **Trust is earned and shown.** Every accepted, rejected or dismissed item is
   a label. Per-job acceptance rates are visible, and they are the evidence for
   any later autonomy.

## Jobs

Each job is a trigger, a prompt, a tool allowlist, an output contract and a
budget share. Jobs are listed in priority order.

| Job | Trigger | What it does | Output |
|---|---|---|---|
| **Compromise follow-up** | `source.success_after_failures`, or Jev `credential_misuse` above its `act` threshold | Other sources for the same account, what happened after the login, ban state; re-runs the sshd and listeners audits | **Urgent** item with concrete steps as text (rotate the password, check `authorized_keys`); watch on the account |
| **Investigate** (today's analyst) | Jev uncertain or disagreeing (J3), severity ≥ `agent.investigate.min_severity`, a watch it created fires | Timeline, related keys (same user from other addresses, same prefix or ASN, same request fingerprint), evidence, past incidents | Case file and assessment; block proposals (`ask`); watches; follow-up |
| **Health triage** | A health item turns failing (source stopped, drop alert, enforcer unreachable, stale feed) | Explains the likely cause from status, metrics and logs of warden itself | FYI item with the fix |
| **Intel retro-hunt** | A CVE added to KEV, a feed or warninglist update | Code searches stored events for matching paths, prefixes or CVE labels; the agent explains hits | Item; **urgent** if a probe was answered 2xx |
| **Posture × traffic** | An audit run whose findings changed | Links new findings to live probing ("6379 newly listening, and Redis scans in the last day") | Findings ranked by real exposure; watch |
| **Briefing** | Each digest period (`reporting.digest_every`, daily) | What happened, what is new, what needs the operator (pending approvals ranked), health, posture changes, the agent's own activity | One briefing item; replaces the digest |
| **Detection engineering** | Weekly | Per rule: fire rate, verdict mix, rejected and reverted share, monitor-mode backtests; Jev "likely misses" (J4); unparsed record volume; unknown User-Agent and path classes | Narrower drafts with simulation, promote or demote suggestions, gap-filling drafts |
| **False-positive review** | The operator rejects a proposal or unbans an address | Finds the pattern behind it across similar decisions | A narrower rule draft with simulation; never an allowlist |

## Decisions

| Decides on its own | Proposes, the operator decides | Never (no tool exists) |
|---|---|---|
| What to investigate and which tools to call | `block_ip` proposals (policy forces `ask`) | Unban, allowlist, add to `never_touch` |
| How urgent an item is (`raise`) | Rule drafts, always with a simulation | Edit configuration or policy |
| Creating watches (tagged `agent`, TTL, capped) | Promoting or demoting a rule's mode | Load, enable or unload a rule |
| Scheduling a follow-up on its own case (capped) | Remediation steps (text; applying them is the operator's job, or `warden harden`, v0.5) | Route a watch to the notifiers |
| Running a read-only auditor (rate-limited) | | Run commands, read files outside auditors |
| Writing notes on a case | | Fetch URLs or call other services |

## Tools

The current chat tools stay. Each job gets an allowlist: the briefing job, for
example, cannot call `propose_block`.

New read tools, all computed in code:

| Tool | Returns |
|---|---|
| `timeline(key, window)` | Ordered, bucketed events and signals for a key across kinds, with actions |
| `related_keys(key)` | Same user from other addresses, same /24 or ASN, same path-class and UA-class fingerprint; counts only |
| `evidence(incident)` | The analyst's evidence block (chat does not have it yet) |
| `scores(incident)` | Jev answers and probabilities (J1) |
| `rule_stats(rule, window)` | Fires, distinct keys, verdict mix, rejected and reverted share, monitor backtest |
| `retro_hunt(cve \| feed \| path, window)` | Matching stored events, grouped by key and status class |
| `simulate_rule(yaml)` | What `draft_rule` computes, without queueing, so the agent can iterate |

New tools with bounded side effects:

| Tool | Limits |
|---|---|
| `create_watch` | Gains `ttl` (default 7 days, max 30); at most `agent.max_watches` open agent watches |
| `schedule_followup(case, after)` | `after` between 10 minutes and 24 hours; at most 3 per case |
| `run_audit(auditor)` | Read-only auditors only; at most once per auditor per hour |
| `add_note(case, text)` | Text is stored and rendered as model output (no HTML, links or images) |
| `raise(item, priority)` | `urgent` reaches the notifiers at most `agent.urgent_per_day` times; the notification is rendered from stored records, with the agent's text fenced as quoted data |

Tool output that contains log-derived text stays fenced as untrusted data, as
in `internal/chat` today.

## Operator experience

**Inbox, the dashboard's home page.** Four sections:

- **Needs you:** pending approvals, each with the agent's case summary.
  Approve and Reject are rendered from the stored action record, as today.
- **Investigations:** case files.
- **Suggestions:** rule drafts, promotions, demotions.
- **FYI:** posture, health, retro-hunt results without hits that matter.

Every card shows what was found, links to the evidence, what the agent did
(its tool trace), its confidence and the buttons. Dismissing asks for a
one-tap reason ("not relevant", "wrong", "already handled"), stored as a label
for J0/P0d.

**Case file per incident:** timeline, notes, related keys, Jev scores,
actions, follow-ups. "Ask about this" opens chat with the case preloaded.

**Agent activity:** every run with its trigger, job, tools, tokens, duration
and outputs. A run that hit a cap or the budget says so.

**Notifications:** the daily briefing and rate-limited urgent items, each with
a deep link to its card. Approving from Slack or webhook buttons is later.

**Controls (System page and config):**

- Autonomy level:
  - `off`;
  - `assist`: today's analyst and chat;
  - `proactive`: jobs run and fill the inbox; the default once a provider is
    configured;
  - `act`: A5 only, after `warden eval` and a new ADR.
- Per-job switches and schedules, the budget meter per job, quiet hours (only
  `urgent` items notify during them).
- **Pause**: stops all jobs at once; chat keeps working.

**Earned trust:** per-job acceptance rates ("you accepted 14 of 19 rule
drafts") on the agent page and in the pilot report (P5).

**`warden ctl agent`**: `inbox`, `show <item>`, `dismiss <item> <reason>`,
`run <job>`, `runs`, `pause`, `resume`, for operators without the web UI.

## Architecture

- **`internal/agent`** owns jobs, triggers, the queue and budgets. It runs on
  the tool loop in `internal/chat` (ADR 0005 already keeps the loop in warden
  and gives providers single model calls). The analyst runner in
  `internal/core/analyst.go` moves onto it as the Investigate job; the
  `module.Analyst` interface stays for one release as a compatibility shim.
- **One tool registry**, with a per-job allowlist and per-job caps. Chat uses
  the same registry with its own allowlist. The registry and its availability
  check (tools not wired on this daemon are not offered) are G4 (#131) in the
  [extensibility map](extensibility-map.md#g4-llm-provider-parity).
- **Triggers** are engine hooks that already exist (`onSignal`, `auditLoop`,
  `failureLoop`, feed sync, watch evaluation) plus timers. They enqueue a job
  with a reference; they never block the hot path.
- **Queue:** priority order as in [Jobs](#jobs); dedup by job and reference;
  bounded concurrency (`agent.max_concurrent`).
- **Budget:** one daily token budget with a reserved share per job, on G4's
  shared token ledger (the analyst counts calls today, chat counts tokens). When it
  runs out, lower-priority jobs stop first; compromise follow-up keeps a
  reserve.
- **Store:** a migration after the decision log's (J0), behind a store role
  interface (G5, #132):
  - `agent_runs`: id, job, trigger, ref, model, tokens, tool trace, status,
    started, finished;
  - `agent_items`: id, kind, priority, refs, state (open, done, dismissed),
    feedback, run id, created, expires.
- **Config:**

  ```yaml
  agent:
    level: proactive          # off | assist | proactive
    module: chat.anthropic    # or chat.openaicompat for a local model (G4, #131)
    daily_token_budget: 2000000
    max_concurrent: 2
    max_watches: 50
    urgent_per_day: 5
    quiet_hours: "22:00-07:00"
    jobs:
      investigate: {min_severity: medium}
      engineering: {every: 168h}
  ```

  `analyst:` and `chat:` keep working and map onto `agent:` for one release.
- **Enabled by default, in practice.** A provider still has to be configured.
  `warden setup` asks for one (cloud or local) and writes `level: proactive`.
  Without a provider, the agent shows as a health item ("agent: not
  configured") instead of silently doing nothing.

## Threat model

| Risk | Mitigation |
|---|---|
| Prompt injection in log text steers a job | Same fencing as today; no tool reduces protection; outputs are records |
| Injected text asks for an allowlist or unban | No such tool; false-positive review drafts narrower rules only; text addressed to the agent is flagged as a malicious indicator |
| Exfiltration through tools | No URL fetch or outbound tool; only the provider sees data (documented, local model option) |
| Flooding the inbox or notifications | Caps per job and in total, TTL on watches and items, `urgent_per_day`, dedup by reference |
| Budget exhaustion by many incidents | Per-job reserves, priority order, Jev cascade in front of Investigate |
| Runaway follow-ups | Max 3 per case, 10 min to 24 h, no follow-up from a follow-up beyond depth 2 |
| Model or provider outage | Jobs fail and are recorded; detection and enforcement are unaffected (failure-modes table gains agent rows) |
| A shared login token approves everything | Unchanged from ADR 0005; per-user audit trail is a separate item |

## Phases

| Phase | Scope | Depends on |
|---|---|---|
| **A1a** | `internal/agent` core (jobs, queue, per-job budget on G4's ledger), `agent_runs` / `agent_items` store, `agent:` config and levels, `agent:` proposals forced to `ask`, the Investigate job (the analyst moved over), pause, the "not configured" health item, `warden ctl agent` and its API | J0 decision log, G4 |
| **A1b** | Briefing job (replaces the digest while the agent is on), the dashboard Inbox and Agent activity pages (dismiss with a reason → label), `warden init` / `setup` asking for a provider | A1a |
| **A2a** | Code-computed read tools (`timeline`, `related_keys`, `evidence`, `scores` behind J1, `rule_stats`, `retro_hunt`, `simulate_rule`) and the registry safety test | A1a |
| **A2b** | `schedule_followup`, `run_audit`, `add_note`, `raise`; watches with TTL; the Compromise follow-up job | A2a, A1b |
| **A3** | Detection engineering and false-positive review. Split: A3a false-positive review, A3b the weekly detection-engineering job | A2; J4 for "likely misses" (A3b) |
| **A4** | Posture × traffic, intel retro-hunt, health triage | A2 |
| **A5** | `act` level: narrow automatic actions under policy for rule-proposed targets only, after `warden eval` numbers and a new ADR (P4/J5) | P2, J2, J4 |

A1 was split into A1a and A1b on 2026-11-19: as one PR it was well over one
careful review (the core, a migration, two jobs, a dashboard page, ctl and
init). A1a is the engine side, testable through `warden ctl agent`; A1b adds
what the operator sees in the dashboard and the daily briefing.

### A1a: agent core and the Investigate job

- `internal/agent`: a job is a name, a trigger reference, a prompt, a tool
  allowlist (names in G4's chat registry), a turn cap and a budget share.
  It runs on `internal/chat`'s tool loop with the configured chat provider.
- Queue: priority order from [Jobs](#jobs), dedup by job and reference,
  `agent.max_concurrent`; triggers enqueue and never block the hot path.
- Budget: each run is charged to G4's ledger as `agent`; per-job shares of
  `agent.daily_token_budget`. An exhausted budget skips the job, counts it
  and shows `agent: warn`.
- Store: the next migration, `agent_runs` and `agent_items`, behind a new
  `Agent` role in `internal/store/roles.go`.
- Config `agent:` with `level: off | assist | proactive` (the brief's agent
  defaults: `proactive` once a provider key is configured, the same rule as
  the analyst), `max_concurrent`, `daily_token_budget`, `paused`.
- Policy: `agent:` proposals are forced to `ask`, like `analyst:` and
  `chat:`, with the policy test (`internal/policy/policy.go`).
- Investigate job: the analyst's trigger (new or escalated incidents at the
  severity floor) and evidence, through the agent. It writes a run, a case
  item and the assessment, and the decision log row as the analyst does.
  `analyst:` config and `module.Analyst` keep working for one release.
- Pause and resume stop and restart all jobs; chat keeps working.
- Health: `agent: off (not configured)` without a provider key, `warn` on an
  exhausted budget or failing runs.
- `warden ctl agent inbox|show|dismiss|run|runs|pause|resume` over new
  `/v1/agent/*` endpoints.

Failure modes: provider errors, budget exhausted, queue full (dropped and
counted), run timeout. Each gets a metric, `agent` health and a line in
failure-modes.md.

Tests: queue order and dedup, budget shares on a fake clock, the store role,
the policy test, Investigate against a scripted provider, pause, ctl
commands.

Proof: against recorded Anthropic fixtures in tests (and live on Anthropic
with `$MAIN/.env` sourced, where the session allows it), `warden ctl agent
run investigate <incident>` writes a run log and an inbox item. An exhausted
budget skips jobs and raises a health item. A policy test shows `agent:`
proposals are `ask`. `pause` stops runs and chat keeps working. Without a
key, health shows "agent: not configured". With the analyst on by default
(ADR 0011), the Investigate job behaves as the analyst did, and `analyst:`
config still works.

Files: `internal/agent` (new), `internal/store` (migration, role),
`internal/config`, `internal/policy`, `internal/core` (analyst hand-over,
triggers), `internal/ctl`, `cmd/warden` (ctl agent), docs/install.md,
docs/failure-modes.md, CHANGELOG.

### A1b: briefing and the inbox in the dashboard

- Briefing job, on the digest's schedule (`reporting.digest_every`, daily;
  built without an `agent.briefing.at` key, 2026-11-19): what happened, what
  needs the operator, health and the agent's own activity, as one item. It replaces the digest while the agent is on (the brief's agent
  defaults); with no webhook it goes to the inbox and `notifier.stdout`.
- Dashboard: the Inbox as the home page (Needs you, Investigations,
  Suggestions, FYI), dismiss with a one-tap reason stored as a P0d label,
  and an Agent activity page (runs, trigger, tools, tokens, outputs). Cards
  render from stored records.
- `warden init` / `warden setup` asks for a provider (cloud or local) and
  writes `agent.level: proactive` with it.

Failure modes: a briefing run that fails (counted, the digest is sent
instead), and nothing else new.

Tests: the briefing contents from a scripted provider and the digest
fallback; `pnpm e2e` for the inbox flow (dismiss with reason); init
rendering.

Proof: on the lab, the daily briefing arrives in the inbox and on stdout in
place of the digest. The inbox shows the Investigate items from A1a, and a
dismiss stores a label that `warden ctl labels` shows. `make check-types
web-check` and `pnpm e2e` pass.

Files: `internal/agent` (briefing), `internal/report` (digest hand-over),
`web/` (inbox, activity), `web/src/api/gen`, `internal/setup` (init),
docs/install.md, CHANGELOG.

A2 was split into A2a and A2b on 2026-11-19, for the same reason as A1:
seven computed tools, four side-effect tools, a migration and a job are more
than one careful review.

### A2a: read tools computed in code

- `timeline(key, window)`, `related_keys(key)`, `evidence(incident)`,
  `rule_stats(rule, window)`, `retro_hunt(cve | path | feed, window)` (a path
  fragment: no `path_class` field exists in the event schema),
  `simulate_rule(yaml)`, and `scores(incident)` (available only once J1's
  scorer is wired, through G4's availability check). All are computed in
  code from the store, bounded in rows and bytes, and log-derived text in
  them is fenced as untrusted.
- They register in the chat registry, so chat can use them too. The
  Investigate job's allowlist gains `timeline`, `related_keys` and
  `evidence`.
- A registry test finds no tool that unbans, allowlists, edits config, loads
  rules, runs commands or fetches URLs.

Failure modes: none new (reads; tool errors go back to the model as today).

Tests: each tool against the replayed store (bounds, fencing, empty
results), `simulate_rule` matching `draft_rule`'s simulation, and the
registry safety test.

Proof: the registry test passes. Against the replayed store, `timeline` and
`related_keys` for the SSH brute-force source return what the events show,
and `retro_hunt` for a path class finds the probes. An Investigate run on
the offline provider can call them.

Files: `internal/chat` (tools), `internal/agent` (allowlists),
`internal/store` (bounded queries behind existing roles), docs, CHANGELOG.

### A2b: bounded side effects and the Compromise follow-up

- `schedule_followup` (10 min–24 h, at most 3 per case, depth 2), `run_audit`
  (read-only auditors, once per auditor per hour), `add_note` (plain text),
  `raise` (`urgent_per_day`; notifications rendered from stored records).
- `create_watch` gains a TTL (default 7 days, max 30) and the `agent` tag,
  with `agent.max_watches` open agent watches. Expired watches stop (the next
  migration).
- The Compromise follow-up job: success after failures or J1's
  `credential_misuse` starts it. It leaves an urgent item with steps as
  text, a watch on the account and a fresh sshd audit.

Failure modes: caps reached (counted), audit run refused by the rate limit
(counted), a follow-up past its depth (refused, counted). Each gets a line
in failure-modes.md.

Tests: the follow-up caps, the audit rate limit, `urgent_per_day`, watch
TTL expiry, and the Compromise job from a replayed success after failures.

Proof: a replayed success after failures starts the Compromise follow-up,
which gives an urgent item, a watch and a fresh sshd audit. Watch TTLs
expire, and the follow-up caps hold.

Files: `internal/agent` (jobs, follow-ups), `internal/chat` (tools),
`internal/store` (migration, watch TTL), `internal/core` (trigger, audit
run), `internal/config` (`urgent_per_day`, `max_watches`), docs, CHANGELOG.

Later: `harden plan` suggestions (`harden plan` itself ships in v0.5) through typed, reversible enforcer
actions; approvals from chat-ops buttons; per-user accounts.

| Milestone | Phases |
|---|---|
| v0.5 MVP | A1a #105, A1b #202, A2a #106, A2b #214, A3a #109 (false-positive review), A4 #110 (with J1–J3) |
| v0.8 Autonomous agent and decision models | A3b #179 (weekly detection engineering), A5 #113 |

## Out of scope

- An agent that applies bans, unbans, allowlists or edits configuration.
- An agent that decides when it runs.
- Web browsing, shell access or file reads outside the auditors.
- Notifying through channels the operator did not configure.

## Open questions

- **Default provider** when `warden setup` enables the agent: cloud (best
  quality, data leaves the host) or a local model through Ollama (private,
  weaker)?
- **Urgent notifications:** may the agent raise them itself within
  `urgent_per_day`, or must the operator first opt each job in?
- **Watches and follow-ups without approval:** this plan says yes, within the
  caps. Confirm.
- **Briefing vs digest:** replace the digest when the agent is on, or send
  both?
- **Analyst compatibility:** how long do `analyst:` and `module.Analyst` stay?


### A4: health triage, intel retro-hunt, posture × traffic

As built (2026-11-19, lane C). Code decides when a job runs, computes the
facts and stores the item; the model explains through `submit_case`. The
retro-hunt is urgent by its facts. As in A2b, the model may add notes and
`raise` in each job, within `agent.urgent_per_day`.

- **Health triage:** the agent's minute tick compares each health component
  with the last tick and queues a triage when one turns warn or fail. The
  agent's own item is never triaged. The item is an FYI with warden's
  first step per component and the counters that name the component. The
  same reason is not triaged again within a day.
- **Intel retro-hunt:** there is no list of KEV ids to diff (the CVE data is
  keyed by hash). Every 10 minutes the agent asks for the facts of the CVEs
  that incidents of the last 30 days are labelled with (up to 500), and keeps
  the KEV ones in the state table. A CVE that is newly KEV queues a hunt; the
  first check only records. The hunt reads each labelled incident's
  source's `http.req` events while the incident was open. A 2xx answer
  makes the item urgent (through `finish`, so `agent.urgent_per_day`
  applies). Feed-update hunts stay with the `retro_hunt` tool for now.
- **Posture × traffic:** `core.SetAuditHook` hands an audit run that added
  findings to the job. Up to 20 new findings are linked to the `http.req`
  events of the last day. A `port-N` finding matches on probe paths for its
  service (a code table; ports whose scans never reach the web logs link to
  nothing). A `yara:<rule>:<path>` finding matches on requests ending in
  the file's folder and name, or for the name at the top of the site. The ranking is answered 2xx, then sources, then
  requests. The job may create a watch.
- Tools: reads only (plus `create_watch` for posture). A test checks that
  no A4 job can block, unban, allowlist, draft or change configuration.
