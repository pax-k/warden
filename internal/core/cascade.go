package core

import (
	"context"
	"fmt"
	"sync"

	"github.com/pax-k/warden/internal/evidence"
	"github.com/pax-k/warden/internal/report"
	"github.com/pax-k/warden/internal/thresholds"
	"github.com/pax-k/warden/pkg/model"
)

// The cascade (J3, scorer.shadow: false): the scorer answers first, and
// the LLM (the analyst, or the agent's Investigate job) is skipped only
// when the scores are confident at or above the thresholds file's act
// cutoff, point the same way as the rules, and a rule fired with label
// confidence 2 or more. Every other case, a scorer error or an exhausted
// budget included, runs the LLM as before. The scores can never be why an
// incident the rules think serious skips review: they can only agree.
type cascade struct {
	th      *thresholds.File // nil: the file did not load, nothing is skipped
	loadErr string

	mu       sync.Mutex
	notified map[string]bool // incidents urgency brought forward
}

// Reasons the LLM runs (or does not).
const (
	cascadeSkip      = "skip"       // confident and agreeing: no LLM
	cascadeNoScores  = "no_scores"  // scorer error, budget out, or idle
	cascadeStale     = "stale"      // the scores are for another state
	cascadeUnsure    = "unsure"     // between review and act, or not enough evidence
	cascadeDisagree  = "disagree"   // the scores say benign where a rule fired
	cascadeRulesWeak = "rules_weak" // confident, but no rule of confidence 2+
	cascadeModel     = "model"      // the file's cutoffs were measured on another model
)

func (e *Engine) cascadeOn() bool {
	return e.scorer != nil && e.cfg.Scorer.Shadow != nil && !*e.cfg.Scorer.Shadow
}

func (e *Engine) loadCascade() {
	if e.cfg.Scorer.Shadow == nil || *e.cfg.Scorer.Shadow {
		return
	}
	c := &cascade{notified: map[string]bool{}}
	th, err := thresholds.Read(e.cfg.Scorer.Thresholds)
	if err != nil {
		c.loadErr = err.Error()
		e.log.Warn("cascade: thresholds file not loaded; the LLM decides every incident", "err", err)
	} else {
		c.th = th
	}
	e.casc = c
}

// Cascade scores the incident now and decides whether the LLM may be
// skipped. On true the incident carries an assessment made from the
// scores (decision log, report) and the caller skips the LLM.
func (e *Engine) Cascade(ctx context.Context, inc *model.Incident, ev *evidence.Evidence) bool {
	if !e.cascadeOn() || e.casc == nil {
		return false
	}
	e.ScoreNow(ctx, inc.ID)
	fresh, err := e.store.GetIncident(ctx, inc.ID)
	if err != nil {
		return false
	}
	want := evidence.Scorer(ev, e.hostFacts(), e.clock.Now()).Hash()
	reason := e.cascadeDecision(fresh, want)
	e.Metrics.Inc(fmt.Sprintf(`warden_cascade_total{result=%q}`, reason))
	if reason != cascadeSkip {
		return false
	}
	sc := fresh.Scores
	as := &model.Assessment{Verdict: sc.Verdict, Confidence: sc.Confidence, Summary: sc.Summary,
		Model: sc.Model, ModelVersion: sc.ModelVersion, Answers: sc.Answers}
	if err := e.ApplyAssessment(ctx, fresh, as, "cascade:"+e.scorer.name, ev.Hash); err != nil {
		e.log.Error("cascade: decision log", "incident", inc.ID, "err", err)
	}
	e.log.Info("cascade: LLM skipped, the scores agree with the rules", "incident", inc.ID, "verdict", sc.Verdict, "confidence", sc.Confidence)
	return true
}

// cascadeDecision is the cascade table (docs/jev-plan.md §J3).
func (e *Engine) cascadeDecision(inc *model.Incident, stateHash string) string {
	sc := inc.Scores
	if sc == nil {
		return cascadeNoScores
	}
	if sc.StateHash != stateHash {
		return cascadeStale
	}
	if v := e.casc.th.ModelVersion(); v != "" && v != sc.ModelVersion {
		return cascadeModel // rerun warden eval before the pin moves
	}
	p, ok := thresholds.MaliciousP(sc.Answers)
	if !ok {
		return cascadeNoScores
	}
	cut := e.casc.th.Intent()
	rules := inc.Labels != nil && inc.Labels.Confidence >= 2
	switch {
	case intentAnswer(sc) == "not_enough_evidence":
		return cascadeUnsure
	case p <= cut.Review:
		return cascadeDisagree
	case p < cut.Act:
		return cascadeUnsure
	case !rules:
		return cascadeRulesWeak
	default:
		return cascadeSkip
	}
}

func intentAnswer(sc *model.Scores) string {
	for _, a := range sc.Answers {
		if a.Question == "intent" {
			return a.Answer
		}
	}
	return ""
}

// cascadeUrgency sends an incident below the alert threshold now when the
// scorer says it is urgent (level 3) with a confidence at or above act.
// It only brings a report forward past reporting.alert_min_severity:
// nothing is held back, and a notifier's own min_severity still applies.
func (e *Engine) cascadeUrgency(inc model.Incident) {
	if !e.cascadeOn() || e.casc == nil || inc.Scores == nil || inc.Severity >= e.cfg.Reporting.AlertMinSeverity {
		return
	}
	var urg *model.Answer
	for i := range inc.Scores.Answers {
		if inc.Scores.Answers[i].Question == "urgency" {
			urg = &inc.Scores.Answers[i]
		}
	}
	if urg == nil || urg.Answer != "3" || urg.Confidence == nil || *urg.Confidence < e.casc.th.Intent().Act {
		return
	}
	e.casc.mu.Lock()
	sent := e.casc.notified[inc.ID]
	e.casc.notified[inc.ID] = true
	e.casc.mu.Unlock()
	if sent {
		return
	}
	e.Metrics.Inc("warden_cascade_urgent_total")
	e.rep.Send(report.Incident(e.cfg.Host, &inc, nil))
}
