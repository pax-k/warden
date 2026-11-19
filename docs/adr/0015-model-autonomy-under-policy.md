# ADR 0015: Models may act automatically under an explicit policy rule

**Status:** accepted (2026-11-19, by the operator). Supersedes the forced
`ask` of [ADR 0004](0004-llm-advisory-only.md) for `analyst:` and `agent:`
proposals. Amends [ADR 0010](0010-proactive-agent.md) point 2 and point 6 (the
`act` level). [ADR 0005](0005-web-ui-and-chat-agent.md) is unchanged: `chat:`
proposals stay `ask`.

**Context.**

- ADR 0004 forced every model proposal to `ask` "until narrow `auto` rules
  (kind, TTL and confidence limits) can be allowed after evaluation". ADR 0010
  kept that for the agent and left an `act` level to a later ADR.
- The groundwork has shipped: the decision log and labels (P0c, P0d), the
  Jev scorer in shadow (J1), `warden eval` with a thresholds file (P2a), the
  cascade (J3), and the agent's Investigate and Compromise jobs (A1a, A2b).
- The operator wants warden's AI to act by itself. While every model ban
  waits in the approval queue, an attack the agent has already explained
  keeps going until someone answers.
- The risk has not changed. Models read attacker-controlled text, so a
  prompt-injected or simply wrong model could ban the wrong address. The
  2026-11-19 baseline was measured on 15 labels: the Claude analyst had
  accuracy 0.87 and FPR 0.00, and Jev had accuracy 0.67 and FPR 1.00
  ([decision-models plan](../decision-models-plan.md)). That is too few
  labels to trust any model on a given host without measuring it there.
- Three shapes were considered (the [agent plan](../agent-plan.md#alternatives-considered-for-model-autonomy)
  lists them). The operator chose autonomy granted by policy rules.

**Decision.**

1. **An explicit policy rule grants autonomy.**
   - A proposal attributed to `analyst:` or `agent:` may be decided `auto`
     only when a policy rule whose `match.by` itself starts with `analyst:`
     or `agent:` matches it. This is the same pattern `soar:` uses today.
   - A catch-all rule or the default never makes a model proposal automatic.
   - `chat:` proposals stay `ask` whatever the rules say: the operator is in
     the conversation. `hub:` is unchanged ([ADR 0013](0013-thin-hub.md)).
   - Under Q3's allowlist ([quality plan](../quality-plan.md)), `analyst:` and
     `agent:` join `soar:` as prefixes that need a naming rule. They are not
     added to the unconditional `rule:` / `feed:` list.
2. **Scores can be matched.** `policy.Match` gains two conditions.
   - `model_confidence`: the confidence the analyst or agent put on its
     assessment, between 0 and 1.
   - `scorer`: Jev's answer to one typed question, e.g.
     `{question: intent, choice: credential_attack, confidence: ">=0.9"}`.
   - A `scorer` match may also turn a `rule:` proposal from `ask` into
     `auto`. In that case the rule still chose the target. Jev never
     proposes anything itself.
3. **Only measured models act.** A model proposal is `auto` only if the
   thresholds file written by `warden eval` has an entry for that model and
   version with an `act` cutoff below "never", and the proposal's
   confidence is at or above that cutoff. Otherwise it is `ask`, with the
   reason "model not measured on this host" or "below the measured cutoff".
   A new model version starts unmeasured.
4. **Hardcoded ceilings for model-origin actions.** These are in code, not
   in config, and they are added to "Keep hardcoded" in the
   [extensibility map](../extensibility-map.md):
   - **Kind:** `block_ip` only. New kinds need a new ADR.
   - **Target:** the incident's key address, checked in code.
   - **TTL:** at most 24h, applied *after* escalation.
   - **Spoofable sources:** never `auto` when the incident's labels have
     `spoofable` ≥ 2.
   - **Benign and edge addresses:** never `auto` when the target is on a
     benign warninglist or is a CDN/WAF edge.
   - **Rate:** model-origin automatic bans have their own counter.
     - The limit is `policy.model_rate_limit`, default 10 per hour, never
       more than 30 per hour.
     - These bans do not count toward the global rate limit, so a flood of
       model bans can never push rule bans into `dryrun`.
   - **Breaker:** if the operator reverses three model-origin automatic
     actions (an unban or a reject) within 24 hours, model autonomy is
     suspended and every model proposal becomes `ask` until the operator
     resumes it with `warden ctl ai resume`.
   - **Who can grant it:** no model tool can grant, resume or widen
     autonomy, and no tool for that is ever added to chat or agent
     registries.
5. **The agent's `act` level.** `agent.level: act` lets agent jobs submit
   proposals that a matching rule may decide `auto`. `proactive` keeps
   today's behaviour. Autonomy needs both the level and the policy rule.
6. **Off by default.**
   - Neither `warden init` nor the example config writes a granting rule.
   - The example shows one commented out.
   - `agent.level` stays `off` unless the operator sets it.
   - Global `policy.mode: dryrun` still turns every `auto` into `dryrun`.
7. **Recorded and reversible.**
   - Every model-origin automatic action is attributed (`analyst:<name>` or
     `agent:<job>`), linked to its assessment in the decision log, marked
     "applied by AI" in the dashboard and the daily briefing, and expires
     like any ban.
   - Unbanning or rejecting one writes a `reject` label on the assessment,
     and that action does not count as an offence for escalation.
8. **What does not change.**
   - Never-touch is still checked in the daemon and again in the enforcer.
   - The enforcer does not learn who proposed an action ([ADR 0002](0002-privilege-separation.md)).
     The ceilings above live in the daemon's policy step and are tested
     there.
   - Models still have no tool that unbans, allowlists, edits config or
     policy, loads a rule or runs a command (ADR 0010 point 4).
   - Untrusted text reaches a model only through `pkg/llmsafe`.

**Consequences.**

- An operator who writes one policy rule gets AI bans applied within
  seconds, and only on hosts where `warden eval` measured the model.
- The worst case changes. A prompt-injected or wrong model can now ban, up
  to 10 (at most 30) addresses an hour. Each one must be an incident's own,
  non-spoofable, non-edge, non-benign, non-never-touch source, and each ban
  lasts 24h at most. Three reversals by the operator stop it. Before this
  ADR the worst case was a full approval queue.
- Autonomy is config. One rule grants it at once, with no shadow period on
  the host. The measurement gate (point 3) and the ceilings (point 4) are
  what bound that.
- Planned phases:
  - **v0.7:** J5 (#111, policy admission and score matching), A6 (#296, the
    ceilings, counter and breaker) and A5 (#113, the `act` level and what
    the operator sees).
  - **v0.8:** P3's engine-built targets and P4's action ladder build on it.
- Docs that said "models never act" now say "only under an explicit policy
  rule". That includes the CLAUDE.md invariant, the milestone blueprint,
  policy.md and the README safety model. Behaviour does not change until the
  v0.7 phases ship.
