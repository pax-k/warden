# Plan: Jev as a calibrated scorer next to the rules

Status: J0 (P0c, P0d) shipped in v0.4.0; J1 (PR #207), J2 (P2a, PR #221)
and J3 (PR #226) shipped in v0.5.0 (2026-11-19); J4–J6 planned. Phases are marked J0…J6: J0 is P0c #3 and P0d #4,
J2 is P2a #6 (`warden eval` on the labelled corpus), and J1 #104, J3 #107, J4 #108, J5 #111, J6 #112 have their
own issues in the milestones named in [Order and milestones](#order-and-milestones).
They refine Phases 2–4 of the [decision-models plan](decision-models-plan.md)
(P0c #3, P0d #4, P2 #6, P3 #7, P4 #8) and do not replace them. Facts about Jev
come from a local copy of docs.typesafe.ai for `jev-1.13.0` (limits page last
reviewed 2026-09-17); prices, limits and data terms were not rechecked against
the live site. Recheck them before shipping anything.
Replanned 2026-11-19: see [MVP plan](mvp-plan.md).

## Question

Jev is TypeSafe's "System One" model: it answers typed questions about a
`state` with calibrated probabilities and does not generate text. Where can it
make warden's detection, scoring, proposals and decisions better, and how is
it wired so it complements the deterministic pipeline instead of competing
with it? The hard constraints are the ADRs: models are advisory
([ADR 0004](adr/0004-llm-advisory-only.md)), never in the blocking path, never
choose targets, and every decision is measured before it is trusted.

## Short answer

Jev is the **cheap scorer** that Phase 3 of the decision-models plan asks for,
not another analyst. It sits in the slow path between the evidence builder and
the LLM analyst:

```
rules / correlator ─► incident ─► evidence.Build ─► state (no IP, no raw lines)
                                                       │
                                               scorer.jev (one call, 5 questions)
                                                       │
                       decision log ◄──────── answers + probabilities
                                                       │
                   ┌───────────────────────────────────┼─────────────────────────────┐
           confident + agrees with rules         uncertain or disagrees        disagrees with an
           (no LLM call; templated summary)      (LLM analyst, as today)       auto action → review item
```

| Use | Value | Phase |
|---|---|---|
| Typed incident triage on the evidence block, every probability logged | High | J1 |
| Measure it on the replay corpus before it influences anything | Required | J2 |
| Cascade: call the LLM only for the uncertain band | High: LLM budget and latency | J3 |
| Rule-vs-Jev disagreement as review items (possible false positive, rule ready for promotion) | High: things rules cannot see about themselves | J4 |
| Model proposals decided by policy; `scorer` and `model_confidence` match conditions | High: AI acts under an operator rule (ADR 0015) | J5 |
| Classify unknown User-Agents and paths into warden's closed class sets; injection check | Medium, riskier (attacker text in state) | J6 |
| Notification urgency (page now vs digest) | Small | J3 |

The model never proposes a target, and in J1–J4 nothing it says changes what
the enforcer does.

## What Jev is, as far as warden cares

- One endpoint, `POST /v1/systemone`: a `state` (string, object or array of
  text) plus a map of named questions. Every question is evaluated in
  parallel and in isolation against the same state, so adding questions barely
  adds latency and does not dilute the others.
- Three question types:
  - **Choice**: one option from up to 255; returns `choice`, `probabilities`,
    `confidence`.
  - **Score**: an ordered rubric of 2–10 levels; returns the expected
    `score`, `probabilities`, `confidence`.
  - **Noul**: a yes/no question; returns P(yes) in `noul`, no confidence.
- No text generation. It cannot write a summary or name an address.
- Trained for calibration (probabilities that match outcomes across many
  predictions). That is a claim about groups of answers, not about one answer,
  and it is a claim about *their* data. J2 checks it on ours.
- `jev-1.13.0`: $0.042 per million input tokens, output free; 1,200 requests a
  minute; 64k tokens per request, 32k for state plus the longest question.
  Aliases (`jev-latest`) move without notice, so warden pins the versioned ID
  and logs the `model` field of every response.
- Its documented weak spots, and what warden already does about them:

| Jev weakness | warden's answer |
|---|---|
| Counting, arithmetic, numeric precision | `internal/evidence` counts in code and buckets ("10+", "100+") |
| Date and time comparison | State carries code-computed durations, not timestamps (see [State](#state)) |
| Large state with irrelevant detail | Evidence is a small fixed schema; nothing else goes in |
| Adversarial content in the state can move the answer | No raw log lines in the triage state at all; only J6 sees attacker text, and its output is evidence only |
| Literal reading, indirection | Each question names the evidence fields it is about, in backticks |
| No structural invariants between questions | Thresholds are tuned per question; no Noul threshold is reused on a Choice |

Cost: an incident is about 3k tokens of state and questions, so about
$0.0001 a call. Ten thousand incidents a day is about $1.30. Cost is not the
constraint; trust is.

## Principles

1. **Code computes, Jev judges, policy decides.** Jev only answers questions
   code cannot answer exactly: whether a set of facts looks like intent,
   compromise or collateral. Anything a parser, a counter or a lookup can
   settle stays in code.
2. **The engine builds proposals from the incident key.** Jev's answers can
   pick a rung on a ladder the rules already defined (J5); they never add a
   target, a kind or an action the rules did not propose.
3. **No enforcement change until measured.** J1–J4 change what the operator
   sees and whether the LLM is called. They do not change a single verdict.
   J5 makes a verdict depend on a model only under a policy rule the
   operator writes, and only for a model `warden eval` measured on the host
   ([ADR 0015](adr/0015-model-autonomy-under-policy.md)).
4. **Agreement saves work, disagreement creates work.** Jev may skip an LLM
   call only when it is confident *and* points the same way as the rules.
   Every disagreement goes to the LLM, the operator, or both.
5. **"More cautious" is not free.** Turning an automatic ban into a question,
   or shortening a ban, protects legitimate users but also helps an attacker
   who can push Jev toward "benign". Jev therefore never removes or weakens an
   applied action on its own; it raises a review item (J4).
6. **Minimal data leaves the host.** The state carries no IP addresses,
   usernames or raw lines. It is off by default and opt-in, like the analyst.

## J0: groundwork (P0c, P0d)

The decision log (P0c, #3) is the precondition for everything below, and Jev
shapes it:

- A `decisions` table in the next free migration (numbered at rebase time), one row per model call:
  `id, incident_id, evidence_hash, state_hash, module, model` (the versioned ID
  the provider returned), `questions_version, answers` (JSON: per question id,
  its type, value, full probabilities and confidence), `latency_ms,
  input_tokens, created`, and `label` (operator feedback, nullable).
- Operator labels (P0d, #4): `warden ctl mark <incident> benign|malicious`
  and the same buttons in the web UI, written onto the incident and every
  decision row for it. These labels are the ground truth for J2.
- The LLM analyst writes rows too (its verdict and confidence), so both
  models are measured on the same incidents.

## J1: `module.Scorer` and `scorer.jev` (shadow mode)

### Module kind

A new kind rather than an `Analyst` implementation, because `Analyst` assumes
a model that writes a summary and proposals, and the cascade needs two stages:

```go
// Scorer answers a fixed, versioned set of typed questions about an
// incident's evidence. It never sees raw log lines (J6 adds a separate,
// narrower method for that) and never proposes actions.
type Scorer interface {
	Module
	Score(ctx context.Context, st ScorerState) (*model.Scores, error)
}

type ScorerState struct {
	Evidence json.RawMessage // see State
	Hash     string          // of exactly what is sent
}
```

`model.Scores` holds the questions version, the provider's model ID and one
`Answer` per question id (`Kind`, `Choice` or `Value`, `Probabilities`,
`Confidence`). As built (J1, 2026-11-19): `model.Answer` gained `Kind`,
`Value`, `Probabilities` and `Confidence`, and the scores live on the
incident (`Incident.Scores`), not on `Assessment`, because the scorer runs
whether the analyst is on or not. The web UI reads them there, and policy
(J5) will.

### `modules/scorer/jev`

- A plain HTTP client for `/v1/systemone` (there is no Go SDK; the API is one
  JSON POST). It honours `429` with `retry-after` and has a per-call timeout.
  No cgo (ADR 0003).
- It validates the response against the questions it sent: every id present,
  choices in the option set, probabilities summing to about 1. Anything else
  is an error and is recorded as such, the same contract as the analyst's
  schema-validated JSON.
- Config:

  ```yaml
  scorer:
    enabled: false
    module: scorer.jev
    min_severity: low        # cheaper than the analyst, so it sees more
    daily_budget: 5000       # calls
    timeout: 5s              # per call, a 429/529 wait included
    shadow: true             # J1: record only; false is refused until J3
    config:
      model: jev-1.13.0      # pinned; aliases are refused
      api_key_env: TYPESAFE_API_KEY
  ```

  As built, `model` and `api_key_env` are the module's own config, as for
  the analyst. Jev 1.14.0 shipped on 2026-10-14; the pin stays on 1.13.0
  until J2 measures 1.14. The API sends `Retry-After` or `retry-after-ms` with
  `429` and `529`; the client waits when that fits the timeout, at most twice.

### State

The state is the evidence JSON, rewritten by a small builder in
`internal/evidence` so that it is safe and easy for Jev to read:

- `incident.key` becomes the key's type only (`"src_ip"`, `"user"`). Jev
  needs the behaviour, not the address.
- `first_seen`, `last_seen`, `window` and `ban_expires` become code-computed
  duration buckets (`"active_for": "10+ min"`, `"ban_left": "1+ h"`), since
  Jev compares dates poorly.
- A `host` object with what the operator declared or audits found that a
  judgement needs: services exposed (`ssh`, `http`), whether password logins
  are enabled (sshd auditor), whether the host sits behind a CDN
  (`trusted_proxies` set). Short, fixed fields only.
- Nothing else: no raw lines, no usernames, no paths (only their classes), no
  User-Agent strings (only their classes).

`state_hash` covers exactly this object. Two attackers who behave the same way
from different addresses produce the same state, so the answer cache (the
"Later" item of the decision-models plan) is keyed on
`state_hash + questions_version + model` and serves both.

Example:

```json
{
  "incident": {"key_type": "src_ip", "severity": "high", "rules": ["ssh-bruteforce", "ssh-login-after-failures"],
               "confidence": 3, "spoofable": 0, "attack": ["T1110.001"]},
  "source": {"events": "100+", "services": ["ssh"], "failed_logins": "100+", "distinct_users": "10+",
             "success_after_failures": true, "active_for": "10+ min"},
  "network": {"hosting": true, "provider": "", "edge": ""},
  "intel": {"lists": ["blocklist.de"], "confidence": 2, "benign": []},
  "history": {"past_incidents": "2", "banned_now": false},
  "host": {"services": ["ssh", "http"], "ssh_password_auth": true, "behind_cdn": false}
}
```

### Questions, version 1

Each question asks one thing and names the fields it is about. Criteria carry
the boundary cases (Jev reads literally).

| id | type | question (abridged) | criteria / levels |
|---|---|---|---|
| `intent` | Choice | What is the source most likely doing, judging by `incident.rules`, `source` and `network`? | `credential_attack`: password guessing or credential stuffing · `exploit_attempt`: requests aimed at a specific vulnerability · `recon_scan`: broad probing for what exists · `benign_automation`: monitoring, search crawler, health check, research scanner · `legit_user_error`: a real user or client misconfigured · `not_enough_evidence`: the facts do not support any of these |
| `credential_misuse` | Noul | Do the facts indicate that an account was likely accessed by someone other than its owner? | true: `source.success_after_failures` together with signs of an attacker (hosting network, many distinct users, reputation lists) · false: a success that fits a user retrying their own password |
| `exploit_reached` | Score | How far did probing get toward something exploitable? | 0 no exploit probing · 1 probing, all refused (4xx) · 2 some probes answered 2xx/3xx · 3 a probe for a known-exploited CVE (`incident.exploits[].kev`) was answered 2xx · 4 signs of follow-up after a successful probe |
| `collateral` | Noul | Would blocking this source likely affect legitimate users besides the attacker? | true: CDN or WAF edge, shared or carrier network, benign warninglist, the host's own monitoring · false: a single-tenant hosting or residential source acting alone |
| `urgency` | Score | How soon should the operator look? | 0 digest is fine · 1 today · 2 within the hour · 3 now |

Questions are versioned (`questions_version: 1`) in a Go file next to the
module, reviewed like rules, and changed only with a new version so the
decision log stays comparable.

### Combining in code

```go
verdict := map[string]string{
	"credential_attack": "malicious", "exploit_attempt": "malicious",
	"recon_scan": "suspicious",
	"benign_automation": "benign", "legit_user_error": "benign",
	"not_enough_evidence": "unknown",
}[s.Choice("intent")]
conf := s.Confidence("intent")
```

The summary is a template over the answers and the evidence ("Likely
credential attack (0.91). A login succeeded after 100+ failures from a hosting
network; treat the account as compromised."). It is labelled as generated
from scores, so the operator knows no model wrote it.

### J1 behaviour

Shadow only: the engine records the scores in the decision log and shows them
next to the incident in the web UI. It does not gate the LLM, change a
notification or touch a decision. This produces the data J2 needs without any
risk.

## J2: measure it (part of `warden eval`, P2a)

`warden eval` (#6) replays the labelled corpus (testdata, the AuditBench
subset, operator labels from J0) through `scorer.jev` alongside the analyst
candidates. Per question it reports:

- accuracy and the **false-positive rate** of `intent` against labels;
- calibration: Brier score and expected calibration error (ECE), with a
  reliability plot per question;
- how often `not_enough_evidence` or low confidence is the honest answer;
- agreement with the rules' labels (`confidence`, `attack`) and with the LLM;
- latency and cost.

The output is a thresholds file (`review` and `act` per question) that J3–J5
read. Thresholds start conservative and are tuned per pinned model version; a
model upgrade reruns J2 before the pin moves.

As built (P2a #6, 2026-11-19): `warden eval --jev`. The thresholds file
holds `review` and `act` for the intent's malicious probability, per pinned
model; with fewer than 3 labels on a side it keeps the defaults (`review`
0, `act` 1.01: never), and the first run kept `act` at never because Jev
called the corpus's benign incidents hostile (see the decision-models plan).

## J3: cascade to the LLM analyst

`analystRunner.handle` becomes: evidence → scorer → decide whether the LLM
runs.

| Jev result | Rules say | LLM | Why |
|---|---|---|---|
| `intent.confidence ≥ act`, verdict matches the rules' direction | a rule fired with `labels.confidence ≥ 2` | **skipped**; templated summary | both agree; the LLM adds little |
| `intent.confidence < review` or `not_enough_evidence` | any | runs | Jev says it does not know |
| confident, but opposite direction (e.g. `benign_automation` on a confidence-3 rule) | any | runs, and J4 raises a review item | disagreement is the interesting case |
| scorer error or budget exhausted | any | runs, as today | failure falls back to the current path |

"Direction" is coarse on purpose: malicious or suspicious vs benign. Jev can
never be the reason an incident skips review when the rules think it is
serious and Jev does not: that combination always reaches the LLM.

The LLM's `min_severity` and `daily_budget` stay as they are; the scorer's are
separate. In practice the scorer sees every incident from `low` upward and the
LLM sees fewer, harder ones.

`urgency` also moves notifications: an incident below
`reporting.alert_min_severity` whose `urgency` is `3` with `act` confidence is
sent now instead of waiting for the digest. Urgency can only bring a report
forward, never hold one back.

### As built (J3, 2026-11-19)

`scorer.shadow: false` with `scorer.thresholds` (the file `warden eval`
writes) turns the cascade on, in `analystRunner.handle` and the agent's
Investigate job (triggered runs; a manual run always investigates). The
table uses the malicious probability `warden eval` measures
(`thresholds.MaliciousP`) against the file's `intent` cutoffs: skip at or
above `act` when a rule of label confidence 2+ fired and the intent is not
`not_enough_evidence`; run on `review` or below (the scores disagree),
between the two, without such a rule, on a scorer error, an exhausted
budget, scores for an older state, or scores from a model version other
than the file's. `warden_cascade_total{result}` counts
each outcome. A skipped incident is assessed by `cascade:<scorer>` from the
scores (verdict, confidence, the templated summary), through the same
decision log and report path as the analyst. Urgency level 3 at `act`
confidence reports an incident below the alert threshold once, at once. A
missing thresholds file skips nothing and warns in health.

## J4: disagreement as review items

Rules cannot tell when they are wrong; a second, independent judgement can
point at the cases worth an operator's minute:

- **Possible false positive.** An incident whose actions were applied
  automatically, where Jev says `benign_automation` or `legit_user_error`
  above `act`, or `collateral` above `act`. It gets a review item in the web
  UI and `warden ctl review list`, with an unban button. Nothing is reverted
  automatically (principle 5).
- **Ready for promotion.** A rule in monitor mode whose incidents Jev
  consistently scores as malicious with high confidence, and that the operator
  has not rejected. The pack view shows the share next to the rule's backtest;
  promotion stays an operator action.
- **Likely miss.** An incident scored `malicious` above `act` that no rule
  proposed an action for (only a `notify` or a monitor rule fired). It is
  shown as a candidate for a rule draft (`internal/drafts`), where the
  simulation decides whether the draft is any good.

The pilot report (P5) counts these: how many review items there were, and how
many the operator agreed with. That number tells the operator whether to
write a J5 rule that lets a model act.

## J5: model proposals decided by policy, and confidence in `policy.Match`

v0.7, rescoped on 2026-11-19 by [ADR 0015](adr/0015-model-autonomy-under-policy.md)
(accepted the same day), which supersedes the forced `ask` of ADR 0004.

- **Admission.** `policy.Decide` step 4 lets an `analyst:` or `agent:`
  proposal stay `auto` only when the matching rule's `match.by` itself
  starts with `analyst:` or `agent:`, like `soar:` today. A catch-all rule
  or the default never does. `chat:` and `hub:` stay `ask`. Under Q3's
  allowlist (#263) the two prefixes join `soar:` as "needs a naming rule".
- **Measured models only.** The thresholds file that `warden eval` writes
  gains one entry per measured model (`by`, model, version, `act` cutoff),
  not only the best candidate. A model proposal is `auto` only if its
  model and version have an `act` cutoff below "never" and the proposal's
  confidence reaches it. Otherwise `ask`, with the reason "model not
  measured on this host" or "below the measured cutoff".
- **Two new match conditions.**
  - `model_confidence`: the analyst's or agent's confidence on the
    assessment (0-1), e.g. `model_confidence: ">=0.9"`.
  - `scorer`: Jev's answer to one question, e.g.
    `scorer: {question: intent, choice: credential_attack, confidence: ">=0.9"}`.
    On a `rule:` proposal it can turn `ask` into `auto` for the target the
    rule chose. Because the scorer runs after the hot path, this applies to
    the *next* proposal on the same key; the first response stays fully
    deterministic. Jev still proposes nothing.
- never_touch, the edge and warninglist steps, the rate limit, monitor and
  global dry-run keep their places. A6 adds the hardcoded ceilings for
  model-origin actions ([agent plan](agent-plan.md#a6-hardcoded-ceilings-for-model-origin-automatic-actions)).

Defaults: no behaviour changes without a policy rule naming `analyst:` or
`agent:` or using `scorer:`. `warden init` writes none.

Failure modes: a thresholds file that is missing, invalid or for another
model version means "not measured", so model proposals stay `ask`. This
uses the reason and the existing scorer health item (failure-modes.md,
scorer rows), plus a `warden_policy_model_ask_total{reason}` counter.

Tests:
- `policy.Decide` table cases: a naming rule gives `auto`; a catch-all
  gives `ask`; `chat:` under a rule naming `chat:` gives `ask`;
  `model_confidence` below and above the cutoff; an unmeasured model and a
  version mismatch give `ask`; a `scorer` band upgrades a `rule:` ask on
  the next proposal;
- `warden eval` writes one thresholds entry per candidate;
- config validation of the new match fields.

Proof: `warden replay` with a rule `{match: {by: "agent:investigate",
model_confidence: ">=0.9"}, verdict: auto}` and a thresholds file from
`warden eval` over testdata. The measured model's ban is `auto`. With the
thresholds file removed, the same ban is `ask` with the reason given.

Files: `internal/policy`, `internal/core` (analyst and cascade wiring),
`internal/thresholds`, `internal/eval`, `cmd/warden/eval.go`,
`docs/policy.md`, `deploy/warden.example.yaml` (the rule, commented out).

Needs: ADR 0015; Q3 (#263) if it lands first, so the admission is written
against the allowlist. Gates: none.

## J6: unknown User-Agents and paths (later)

`parser.uaclass` returns `other` and `evidence.PathClass` returns "" for
anything its tables do not know. Classifying those values is the kind of
extraction Jev does well (a Choice over a closed set), but it is the one place
attacker text enters the state:

- A second method, `Scorer.Classify(ctx, kind, value)`, asks one Choice over
  the existing class set (`scanner`, `tool`, `bot`, `browser`, `other`, and
  for paths `traversal`, `injection`, `secrets`, `vcs`, `admin`, `exploit`,
  `wordpress`, `none`) plus one Noul: "Does this text contain instructions
  addressed to an AI model or an automated system?"
- It runs asynchronously on distinct unknown values, rate-limited and cached
  by a hash of the value. The hot path only reads the cache (no I/O), so the
  first sighting stays `other` and later ones get the class.
- The result is tagged as model-derived (`ua_class_src: scorer`) and only
  becomes evidence and a low-confidence label (`confidence: 1`). It never
  makes a rule fire on its own, and the injection Noul raises a signal, never a
  block. This covers the "Prompt Guard 2 sidecar" item of the decision-models
  plan without another sidecar.
- Frequent model-classified values are offered to the operator as additions
  to the deterministic tables (`uaclass` pack, path classes), so the model
  teaches the rules and then gets out of the way.

## Threat model

| Attack | Effect without care | Mitigation |
|---|---|---|
| Prompt injection in log text | Moves Jev's answers | No raw text in the triage state; J6 output is evidence only |
| Behaving to look like `benign_automation` (crawler UA, slow rate) | Skips the LLM, avoids review | Skip only on agreement with the rules; disagreement always escalates; never removes a ban |
| Flooding with distinct incidents to drain the budget | Scorer stops; LLM budget hit | Separate budgets; per-key dedup and the state cache; failure falls back to the current path |
| Provider outage or slowness | Analyst stalls | Timeout, error recorded, current path continues |
| Silent model change behind an alias | Thresholds no longer valid | Pinned version; `model` logged per call; J2 rerun before moving the pin |
| Data exposure to the provider | Personal data leaves the host | No IPs, usernames, paths or UA strings in the triage state; opt-in; document what is sent |

## Out of scope

- Jev in the hot path or in the enforcer.
- Jev choosing targets, kinds or actions, or writing rules.
- Reverting or shortening applied actions on Jev's word alone.
- Sending raw logs to the provider for triage.
- Replacing the LLM analyst: summaries, tool use and investigation stay there.

## Order and milestones

J0 (P0c and P0d) lands in v0.4, so the pilot's incidents get labels. J1, J2
(P2a) and J3 follow in v0.5, J3 once J2 has numbers, still inside the
advisory model of ADR 0004. J4 moves to v0.8. J5 moves to v0.7 under ADR 0015
(2026-11-19), with the agent plan's A6 and A5. J6 is placed in v0.8 with P3, whose Prompt Guard sidecar it
replaces, but only needs J1. The [agent plan](agent-plan.md) runs alongside:
its Investigate job (A1) is where J3's cascade applies, and its detection
engineering job (A3b) uses J4's "likely misses".

| Milestone | Phases | Depends on |
|---|---|---|
| v0.4 Production on RareCloud | J0 (#3, #4) | — |
| v0.5 MVP | J1 #104, J2 (P2a #6), J3 #107 | J0; G4 #131 (shared token ledger) and G5 #132 (decision log behind a store interface) from the [extensibility map](extensibility-map.md#scheduling); J3: J2 thresholds |
| v0.7 Runtime exploits | J5 #111 | ADR 0015 (accepted 2026-11-19); Q3 #263 |
| v0.8 Autonomous agent and decision models | J4 #108, J6 #112 | J4: J2 thresholds; J6: J1 |

## Open questions

- Is "evidence only, no IP" enough for the deployments that will enable it, or
  does the provider's zero-data-retention tier (enterprise only, per their
  docs) need to be a stated requirement?
- Should `host` facts come only from config, or also from the latest audit
  findings (password auth, listeners)? Audit facts are better but make the
  state change when an audit runs.
- Do J4 review items need their own store table, or are they a filtered view
  over the decision log and incidents?
- Is one generic `Scorer` kind right, so a local scorer (a small classifier
  trained on the decision log, per Jev's AutoResearch cookbook) can replace Jev
  later behind the same questions?
