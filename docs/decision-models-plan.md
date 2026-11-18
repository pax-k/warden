# Plan: decision models, baselines and calibrated actions

Status: 0a and 0b shipped in v0.2.0 (2026-11-18); the rest planned. Pulls parts of v0.4/v0.6 forward; see
[roadmap](roadmap.md). Background in [research](research.md).

**Progress:**
- 0a and 0b shipped in v0.2.0: sequence rules with `ssh-login-after-failures`
  (#24), and `internal/evidence` with `Assessment.EvidenceHash` (#32).
- 0c, 0d and Phases 1–5 are open (#3–#9); the eBPF and Fleet items are #10–#12.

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
| 0d | Confirm / reject on incidents (the v0.4 `ctl mark`, pulled forward). | `internal/web`, `internal/ctl` |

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

## Phase 3: typed questions and cascade

- Fixed question set: intent (choice, includes "not enough evidence"),
  credential misuse (yes/no), session risk (score 1–5).
- The **engine** builds the `block_ip` proposal from the incident key; the
  model never picks a target.
- Cheap scorer first; only the uncertain band goes to the full LLM.
- Optional: Jev as the cheap scorer (a `scorer.jev` module rather than
  `analyst.jev`); its injection check stands in for a Prompt Guard 2 sidecar.
  See the [Jev plan](jev-plan.md) (J0…J6).

## Phase 4: confidence in policy

`policy.Match` gains confidence bands mapped to an action ladder:

| Confidence | Action |
|---|---|
| sure | block with escalating TTL |
| in between | short TTL or rate limit, plus notify |
| low | watch only |

The ADR-0004 forced `ask` for analyst proposals stays until Phase 2 numbers
justify a new ADR allowing narrow `auto` (v0.6).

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
- Forecasters on eBPF series (egress, process rates) in v0.7, and cross-host
  in warden-hub (v1.0).
- Anonymised cross-host summaries (v1.0).

## Order and milestones

0a and Phase 1 can start now, in parallel. 0b + 0c before Phase 2. Phase 2
before Phase 4.

| Milestone | Phases | Issues |
|---|---|---|
| v0.2 More signal (released) | 0a, 0b | #1, #2 |
| v0.4 Adaptive | 0c, 0d, 1, 2 | #3, #4, #5, #6 |
| v0.6 Autonomous agent | 3, 4, 5 | #7, #8, #9 |
| v0.7 eBPF | Forecasters on eBPF series | #10 |
| v1.0 Fleet | cross-host forecasting, summaries, answer cache | #11, #12 |

Parts of Phases 3 and 4 arrive earlier through the [Jev plan](jev-plan.md):
the scorer's typed questions in v0.4 (J1) and the cascade in v0.5 (J3). The
answer cache keyed on evidence comes with J1 too. The
[agent plan](agent-plan.md) (A1–A5) uses the decision log and labels of 0c and
0d from v0.4 on.

See [roadmap](roadmap.md).

## Out of scope

Inline proxy mode; models in the blocking path; models choosing targets;
non-commercial model licenses.
