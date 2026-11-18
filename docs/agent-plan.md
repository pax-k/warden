# Plan: a proactive agent that works an inbox

Status: planned (2026-11-18). Phases are marked A1…A5 (issues #105, #106, #109,
#110, #113 in the milestones named in [Phases](#phases)).
Replanned 2026-11-19: see [MVP plan](mvp-plan.md).
The decision is drafted as [ADR 0010](adr/0010-proactive-agent.md)
(proposed). It builds on [ADR 0004](adr/0004-llm-advisory-only.md),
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
| **Briefing** | Daily at `agent.briefing.at` | What happened, what is new, what needs the operator (pending approvals ranked), health, posture changes, the agent's own activity | One briefing item; extends the digest |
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
| `retro_hunt(cve \| feed \| path_class, window)` | Matching stored events, grouped by key and status class |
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
      briefing: {at: "08:00"}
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
| **A1** | `internal/agent` core, run log, inbox store and page, Investigate job (the analyst moved over), Briefing job, `proactive` level, `warden ctl agent` | J0 decision log |
| **A2** | Code-computed read tools; `schedule_followup`, `run_audit`, `add_note`, `raise`; watches with TTL; Compromise follow-up | A1 |
| **A3** | Detection engineering and false-positive review. Split: A3a false-positive review, A3b the weekly detection-engineering job | A2; J4 for "likely misses" (A3b) |
| **A4** | Posture × traffic, intel retro-hunt, health triage | A2 |
| **A5** | `act` level: narrow automatic actions under policy for rule-proposed targets only, after `warden eval` numbers and a new ADR (P4/J5) | P2, J2, J4 |

Later: `harden plan` suggestions (`harden plan` itself ships in v0.5) through typed, reversible enforcer
actions; approvals from chat-ops buttons; per-user accounts.

| Milestone | Phases |
|---|---|
| v0.5 MVP | A1 #105, A2 #106, A3a #109 (false-positive review), A4 #110 (with J1–J3) |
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
