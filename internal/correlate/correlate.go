// Package correlate groups signals into incidents by key within a time window.
package correlate

import (
	"time"

	"github.com/pax-k/warden/pkg/model"
)

// MaxSignalsPerIncident bounds memory for long-running attacks.
const MaxSignalsPerIncident = 200

// Correlator is not safe for concurrent use; the engine calls it from one goroutine.
type Correlator struct {
	window time.Duration
	open   map[string]*model.Incident
}

func New(window time.Duration) *Correlator {
	return &Correlator{window: window, open: map[string]*model.Incident{}}
}

// Result describes what Add did.
type Result struct {
	Incident     *model.Incident
	New          bool
	Escalated    bool // severity increased
	PrevSeverity model.Severity
}

// Add attaches a signal to an open incident with the same key (if it was
// updated within the window) or opens a new incident.
func (c *Correlator) Add(s model.Signal) Result {
	now := s.Time
	inc, ok := c.open[s.Key]
	if ok && now.Sub(inc.Updated) > c.window {
		delete(c.open, s.Key)
		ok = false
	}
	if !ok {
		inc = &model.Incident{
			ID:       model.NewID(now),
			Key:      s.Key,
			Opened:   now,
			Updated:  now,
			Severity: s.Severity,
			State:    model.IncidentOpen,
			Labels:   (*model.Labels)(nil).Merge(s.Labels),
		}
		inc.Signals = append(inc.Signals, s)
		c.open[s.Key] = inc
		return Result{Incident: inc, New: true, PrevSeverity: s.Severity}
	}
	prev := inc.Severity
	if len(inc.Signals) < MaxSignalsPerIncident {
		inc.Signals = append(inc.Signals, s)
	}
	inc.Updated = now
	inc.Labels = inc.Labels.Merge(s.Labels)
	inc.Severity = max(inc.Severity, s.Severity, escalate(inc))
	return Result{Incident: inc, Escalated: inc.Severity > prev, PrevSeverity: prev}
}

// escalate bumps severity when several distinct rules fire for the same key.
func escalate(inc *model.Incident) model.Severity {
	rules := map[string]bool{}
	var top model.Severity
	for _, s := range inc.Signals {
		rules[s.RuleID] = true
		top = max(top, s.Severity)
	}
	if len(rules) >= 2 && top < model.SevCritical {
		return top + 1
	}
	return top
}

// Expire drops incidents not updated within the window and returns them.
func (c *Correlator) Expire(now time.Time) []*model.Incident {
	var out []*model.Incident
	for k, inc := range c.open {
		if now.Sub(inc.Updated) > c.window {
			out = append(out, inc)
			delete(c.open, k)
		}
	}
	return out
}

// Restore puts back an open incident loaded from the store, so signals after
// a restart join it instead of opening a new one. An incident for the same
// key that was updated later wins. Signals beyond MaxSignalsPerIncident are
// dropped, as Add would have.
func (c *Correlator) Restore(inc *model.Incident) {
	if inc == nil || inc.Key == "" {
		return
	}
	if cur, ok := c.open[inc.Key]; ok && !inc.Updated.After(cur.Updated) {
		return
	}
	if len(inc.Signals) > MaxSignalsPerIncident {
		inc.Signals = inc.Signals[:MaxSignalsPerIncident]
	}
	c.open[inc.Key] = inc
}

// Get returns the open incident for key, or nil.
func (c *Correlator) Get(key string) *model.Incident { return c.open[key] }

// Open returns the number of open incidents.
func (c *Correlator) Open() int { return len(c.open) }
