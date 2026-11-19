# Plan: decision models, baselines and calibrated actions

Status: 0a and 0b shipped in v0.2.0 (2026-11-18), 0c and 0d in v0.4.0, P1 and
P2a in v0.5.0 (2026-11-19); the rest planned. See
[roadmap](roadmap.md). Background in [research](research.md).
Replanned 2026-11-19: see [MVP plan](mvp-plan.md).

**Progress:**
- 0a and 0b shipped in v0.2.0: sequence rules with `ssh-login-after-failures`
  (#24), and `internal/evidence` with `Assessment.EvidenceHash` (#32).
- 0c shipped in v0.4.0 (#3, PR #185): the `decision_log` and `decision_labels` tables
  behind the `DecisionLog` store role. Each analyst assessment writes a row
  with model id and served version, evidence hash, answers (the verdict for
  now) and the ids of the actions it proposed. Read with `GET /v1/decision-log`
  and `warden ctl decision-log`. Labels on an assessment apply to it only;
  labels on an incident or an action apply to every assessment of it. P0d
  writes them.
- 0d shipped in v0.4.0 (#4, PR #190): operator labels from the incident page (Malicious /
  Benign; Right / Wrong on the newest assessment) and `warden ctl mark ID
  benign|malicious|confirm|reject`, through `POST /v1/labels`. benign and
  malicious go on incidents; confirm and reject on assessments and actions.
  The actor comes from the server (`ctl:<user>` by SO_PEERCRED, `web`), never
  the request. Approve, reject and unban name the actor too. Labels are
  history; the newest on a target counts. P2a reads them.
- Phase 1 (P1, #5, PR #204) shipped in v0.5.0: `detector.baseline` with the `Forecaster`
  interface and the pure-Go EWMA/MAD forecaster. Host-wide series with
  signals: failed logins, their distinct sources, and 4xx together with its
  share. Requests in all and per service are kept without signals. Per-source
  and per-account series are bounded. Account profiles track usual sources
  and hours. There is a warm-up and a cooldown, the state is in `StateStore`,
  and the detector starts in monitor and never proposes. The TSFM sidecar is
  P1b (#177).
- P2a (#6, PR #221) shipped in v0.5.0: `warden eval` over the labelled
  corpus with the thresholds file J3 reads. P2b (#178) and Phases 3–5 are
  open (#7–#9); the eBPF and Fleet items are #10–#12.
- Split on 2026-11-19: Phase 1 into P1 (Go forecaster, v0.5) and P1b (the
  TSFM sidecar, #177, v0.8); Phase 2 into P2a (`warden eval` on the labelled
  corpus, = J2, v0.5) and P2b (the bake-off, #178, v0.8).

## Principle

Code turns logs into **trusted evidence**. A model answers a **fixed set of
typed questions** about that evidence, with a probability. **Policy** maps
probability to an action. Every decision is **logged and labelled**, so a model
is measured before it is allowed to act. Models never sit in the blocking path
and never choose ban targets.

```
events ─► rules / correlator ─► baseline (Forecaster) ─► evidence builder
       ─► cheap scorer ─► LLM (uncertain band only) ─► policy (confidence bands)
       ─► operator (ask) ─► feedback labels ─► eval
```

## Phase 0: groundwork, no models

| # | What | Where |
|---|---|---|
| 0a | Rule: successful login after failures from the same source (likely compromise). May need an "A then B within window" form in `detector.threshold`. | `rules/ssh.yaml`, `modules/detector/threshold` |
| 0b | Evidence builder: incident → trusted facts (counts, distinct users, success after fail, first seen, path classes, UA class). Raw lines become optional, quoted extras. | new package, used by `modules/analyst/internal/triage` |
| 0c | Decision log: model id + version, evidence hash, per-question probabilities, operator feedback. The evidence hash already exists (`Assessment.EvidenceHash`, #32). | `pkg/model.Assessment`, a new store migration (`0003` is taken by rule reloads) |
| 0d | Confirm / reject on incidents (`ctl mark`, v0.4). | `internal/web`, `internal/ctl` |

## Phase 1: `detector.baseline` with a pluggable Forecaster

- Builds per-minute series: per key, per account, and **host-wide** (all
  `auth.fail`, 4xx, distinct source IPs, requests per service).
- Per-account profile: usual sources and login hours.
- Prediction sits behind a small interface:

  ```go
  type Forecaster interface {
      // Forecast returns the expected range for the next point(s).
      Forecast(ctx context.Context, series []float64, horizon int) (lo, hi []float64, err error)
  }
  ```

  - **default:** pure Go (EWMA + MAD / robust z-score). No dependencies.
  - **optional:** sidecar running a time-series foundation model:
    Chronos-Bolt tiny/small (9M/48M, Apache 2.0) or Toto 2.0 small
    (Apache 2.0, trained on observability metrics).
- A point outside the predicted range emits a normal `Signal`; correlator and
  policy are unchanged.
- State in `StateStore`; warm-up period; starts in dry-run.
- Target case: **low-and-slow distributed spraying** (many IPs, each under
  the per-IP threshold) that only shows in host-wide series.
- Avoid non-commercial weights (Moirai, TimesFM 3.0).

## Phase 2: `warden eval` bake-off

Replays a labelled corpus (testdata, a subset of AuditBench, operator labels
from 0d) through each candidate and reports accuracy, **false-positive rate**,
calibration (Brier / ECE), latency and cost.

- Analysts: Qwen3.5-9B, Foundation-Sec-8B, RedSage-8B (via Ollama /
  `analyst.openaicompat`); Claude as reference; Jev optional and opt-in.
- Forecasters: Go baseline vs Chronos-Bolt / Toto on host-wide series,
  including a replayed distributed spray and normal busy periods. A TSFM
  becomes default only if it wins clearly.

Depends on 0b and 0c.

### As built in v0.5 (P2a, 2026-11-19)

`warden eval` replays `testdata/eval/corpus.yaml` (testdata, the four
traffic corpora and hand-written cases: 15 labelled incidents, 5 benign) and
judges each labelled incident once its replay is complete, with Jev
(`--jev`) and the configured analyst (`--analyst`), both opt-in. `--from`
measures a store's own decision log and labels instead (a lab host). It
reports accuracy, the false-positive rate, recall, Brier, ECE, latency and
cost per model, runs the Go forecaster on a distributed spray and a busy
benign hour, and writes the thresholds file J3 reads. Local-model analysts
and TSFM forecasters moved to P2b (#178).

The model's "malicious" probability: for Jev, the intent distribution's
mass on `credential_attack`, `exploit_attempt` and `recon_scan` plus half of
`not_enough_evidence`; for the analyst, its confidence for a malicious
verdict, one minus it for benign, 0.5 for suspicious or unknown. Above 0.5
counts as calling the incident malicious, so an abstention is neither a
hit nor a false positive.

First numbers (live, 2026-11-19, the 15-label corpus):

| Model | Accuracy | FPR | Recall | Brier | ECE | p50 | Cost |
|---|---|---|---|---|---|---|---|
| claude-opus-5-5 (analyst) | 0.87 | 0.00 | 0.80 | 0.096 | 0.117 | 8.5 s | $0.58 |
| jev-1.13.0 (questions v1) | 0.67 | 1.00 | 1.00 | 0.32 | 0.32 | 0.18 s | $0.0007 |

The analyst never called a benign incident malicious; it answered
suspicious or unknown on three of them and on two attacks. Jev called every
benign incident hostile (the uptime monitor and the
crawler as `recon_scan`), so its thresholds file keeps `act` at "never":
the cascade may not trust its "malicious" yet. Fifteen labels are too few
to tune on; the numbers say where to look, not what to ship. The forecaster
caught the spray and raised nothing on the busy hour or during warm-up.

## Phase 3: typed questions and cascade

- Fixed question set: intent (choice, includes "not enough evidence"),
  credential misuse (yes/no), session risk (score 1–5).
- The **engine** builds the `block_ip` proposal from the incident key; the
  model never picks a target.
- Cheap scorer first; only the uncertain band goes to the full LLM.
- Optional: Jev as the cheap scorer (a `scorer.jev` module rather than
  `analyst.jev`); its injection check stands in for a Prompt Guard 2 sidecar.
  See the [Jev plan](jev-plan.md) (J0…J6).
- Since the 2026-11-19 replan, Jev answers the typed questions (J1) and runs
  the cascade (J3) in v0.5. Phase 3 keeps only the engine-built `block_ip`
  proposals (v0.8).

## Phase 4: confidence in policy

`policy.Match` gains confidence bands mapped to an action ladder:

| Confidence | Action |
|---|---|
| sure | block with escalating TTL |
| in between | short TTL or rate limit, plus notify |
| low | watch only |

[ADR 0015](adr/0015-model-autonomy-under-policy.md) (accepted 2026-11-19)
replaces ADR 0004's forced `ask`. In v0.7, J5 and A6 let an operator rule
decide a measured model's proposal `auto` within hardcoded ceilings. Phase 4
builds the ladder on that: a band chooses among block, short TTL plus
notify, and watch, inside those same ceilings.

## Phase 5: pilot report

Rollout: watch → learn → act. Report four numbers, plus a funnel
(events → signals → incidents → model → operator) in the web UI:

1. share of incidents that reached a model
2. attacks found that no rule caught
3. wrong actions (rejected or reverted)
4. added latency

## Later

- GeoIP/ASN enricher (v0.2) feeding "hosting network" into evidence.
- Answer cache keyed on bucketed evidence.
- Forecasters on eBPF series (egress, process rates) in v0.9, and cross-host
  in warden-hub (v1.0).
- Anonymised cross-host summaries (v1.0).

## Order and milestones

0a and Phase 1 can start now, in parallel. 0b + 0c before Phase 2. Phase 2
before Phase 4.

| Milestone | Phases | Issues |
|---|---|---|
| v0.2 More signal (released) | 0a, 0b | #1, #2 |
| v0.4 Production on RareCloud | 0c, 0d | #3, #4 |
| v0.5 MVP | 1 (Go forecaster only), 2a (`warden eval`, = J2) | #5, #6 |
| v0.8 Autonomous agent and decision models | 1b (TSFM sidecar), 2b (bake-off), 3 (engine-built proposals), 4, 5 | #177, #178, #7, #8, #9 |
| v0.9 Kernel and prevention | Forecasters on eBPF series | #10 |
| v1.0 Fleet | cross-host forecasting, summaries, answer cache | #11, #12 |

Parts of Phase 3 arrive earlier through the [Jev plan](jev-plan.md): the
scorer's typed questions (J1) and the cascade (J3), both in v0.5. The answer
cache keyed on evidence comes with J1 too. The [agent plan](agent-plan.md)
(A1–A5) uses the decision log and labels of 0c and 0d, which ship in v0.4.

See [roadmap](roadmap.md).

## Out of scope

Inline proxy mode; models in the blocking path; models choosing targets;
non-commercial model licenses.
