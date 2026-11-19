# ADR 0010: A proactive agent with the analyst's authority

**Status:** accepted (2026-11-19, by the operator, for the MVP run). Proposed 2026-11-18. Extends ADR 0004 and ADR 0005; changes
neither's limits on enforcement. Point 2 (forced `ask`) and point 6 (the `act` level) are amended by [ADR 0015](0015-model-autonomy-under-policy.md) (2026-11-19).

**Context.** The analyst (ADR 0004) and the chat agent (ADR 0005) only run
when something asks: an incident at `high` or above, or an operator message.
Valuable work goes undone because nobody asks for it: following up a likely
compromise, a daily briefing, checking which rules are noisy or ready for
promotion, linking a new audit finding to live probing, re-reading history
when a CVE becomes known exploited. Doing this needs an agent that runs on its
own, and that raises three risks: it reads attacker-controlled text without an
operator watching, it can flood the operator, and it spends money on its own.
See the [agent plan](../agent-plan.md).

**Decision.**

1. *Jobs, triggered by code.* An agent job is a trigger, a prompt, a tool
   allowlist, an output contract and a budget share. Triggers are engine
   events and timers. The model never schedules itself except through
   `schedule_followup` on a case it is already working, at most 3 times per
   case and at most two levels deep.
2. *Same authority as the analyst and chat.* Every proposal the agent makes
   is attributed to `agent:<job>`, and policy forces it to `ask`, as it does
   for `analyst:` and `chat:`. Rule drafts go to the review queue with their
   simulation. There is no tool that unbans, allowlists, edits configuration
   or policy, loads or unloads a rule, runs a command, reads files outside the
   auditors, or fetches a URL.
3. *Bounded autonomy without approval.* The agent may, without asking:
   - create watches (observe only, tagged `agent`, default TTL 7 days, at most
     `agent.max_watches` open);
   - schedule follow-ups as in point 1;
   - run read-only auditors, at most once per auditor per hour;
   - write notes on a case;
   - raise inbox items, of which at most `agent.urgent_per_day` reach the
     notifiers, rendered from stored records with the agent's text fenced.
4. *Narrower, never wider.* The agent's answer to a false positive is a
   narrower rule draft with a simulation. It does not suggest allowlist or
   `never_touch` entries, because log text can argue for its own exemption.
5. *Recorded and labelled.* Every run stores its trigger, tool calls, tokens
   and outputs. Every inbox item records the operator's response, which is a
   label for evaluation (decision-models plan P0d, P2).
6. *Levels.* `agent.level` is `off`, `assist` (today's behaviour) or
   `proactive`. An `act` level, under which some agent outputs may run
   automatically, is not part of this ADR. It needs `warden eval` results and
   its own ADR superseding the forced `ask` of ADR 0004.

**Consequences.**

- A prompt-injected agent can at worst fill the inbox and review queues
  (capped), open watches (capped, expiring), run read-only audits
  (rate-limited), send up to `urgent_per_day` notifications, and spend its
  token budget. It cannot reduce protection or change state on the host.
- More incident data, including log-derived excerpts returned by tools, is
  sent to the configured model provider than with the reactive analyst. A
  local model through an OpenAI-compatible endpoint keeps it on the host.
- The analyst runner moves onto the shared tool loop; `analyst:` config and
  `module.Analyst` stay for one release as a compatibility layer.
- The operator's main view becomes an inbox. A dismissed item needs a reason,
  which adds a click and produces the data that decides whether the agent
  ever earns `act`.
