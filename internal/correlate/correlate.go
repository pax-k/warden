// Package correlate groups signals into incidents by key within a time window.
//
// A signal whose key has no open incident can still join one through an
// entity they share (model.Signal.Entities): the folder or path of a file
// that detector.filetraffic tied to a requester, or a process id the kernel
// recorded for an exec. The incident records why (model.Link). Entities are
// derived by warden, compared whole and never taken from a key, so an
// attacker-chosen value inside a key cannot merge incidents.
package correlate

import (
	"strings"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

// MaxSignalsPerIncident bounds memory for long-running attacks.
const MaxSignalsPerIncident = 200

// Correlator is not safe for concurrent use; the engine calls it from one goroutine.
type Correlator struct {
	window time.Duration
	open   map[string]*model.Incident
	held   map[string]holder // "file:/x", "dir:/x", "pid:12" → the incident holding it
}

// holder is the incident that holds an entity. inc is nil when two open
// incidents hold it: such an entity links nothing.
type holder struct {
	inc  *model.Incident
	rule string // the signal that brought it
	at   time.Time
}

// maxHeldPerSignal bounds the entities one signal adds to the index.
const maxHeldPerSignal = 8

func New(window time.Duration) *Correlator {
	return &Correlator{window: window, open: map[string]*model.Incident{}, held: map[string]holder{}}
}

// Result describes what Add did.
type Result struct {
	Incident     *model.Incident
	New          bool
	Escalated    bool // severity increased
	PrevSeverity model.Severity
	// Link is set when the signal joined an incident with another key
	// through a shared entity.
	Link *model.Link
}

// Add attaches a signal to an open incident with the same key (if it was
// updated within the window). Failing that, it joins the one open incident
// that holds an entity the signal finds (see link), or opens a new incident.
func (c *Correlator) Add(s model.Signal) Result {
	now := s.Time
	inc, ok := c.open[s.Key]
	if ok && now.Sub(inc.Updated) > c.window {
		delete(c.open, s.Key)
		ok = false
	}
	var link *model.Link
	if !ok {
		if inc, link = c.link(s); inc != nil {
			ok = true
		}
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
		c.hold(inc, s)
		return Result{Incident: inc, New: true, PrevSeverity: s.Severity}
	}
	prev := inc.Severity
	appended := len(inc.Signals) < MaxSignalsPerIncident
	if appended {
		inc.Signals = append(inc.Signals, s)
		c.hold(inc, s)
	}
	// A link is recorded (and reported) once per key, rule and entity: a
	// webshell running ten commands links once, not ten times.
	if link != nil && (!appended || len(inc.Links) >= model.MaxIncidentLinks || hasLink(inc, link)) {
		link = nil
	}
	if link != nil {
		inc.Links = append(inc.Links, *link)
	}
	inc.Updated = now
	inc.Labels = inc.Labels.Merge(s.Labels)
	inc.Severity = max(inc.Severity, s.Severity, escalate(inc))
	return Result{Incident: inc, Escalated: inc.Severity > prev, PrevSeverity: prev, Link: link}
}

func hasLink(inc *model.Incident, l *model.Link) bool {
	for _, x := range inc.Links {
		if x.Key == l.Key && x.Rule == l.Rule && x.Via == l.Via && x.Value == l.Value {
			return true
		}
	}
	return false
}

// holds lists the index keys an entity puts on its incident. A ppid is
// held as a pid on purpose: the crash of the worker that ran an exec, within
// the window, joins that exec's incident.
func holds(e model.Entity) []string {
	switch e.Kind {
	case model.EntityFile:
		return []string{"file:" + e.Value}
	case model.EntityDir:
		return []string{"dir:" + e.Value}
	case model.EntityPID, model.EntityPPID:
		return []string{"pid:" + e.Value}
	}
	return nil
}

// finds is the index key an entity looks for. A file entity finds nothing,
// so a second requester of a flagged file keeps its own incident. A ppid
// finds nothing either: one PHP-FPM worker runs execs for many clients.
func finds(e model.Entity) string {
	switch e.Kind {
	case model.EntityCwd:
		return "dir:" + e.Value
	case model.EntityExe:
		return "file:" + e.Value
	case model.EntityCrashed:
		return "pid:" + e.Value
	}
	return ""
}

// usable reports whether an index key is worth using: an absolute path
// other than "/", or a process id other than 0 and 1.
func usable(k string) bool {
	kind, v, _ := strings.Cut(k, ":")
	if kind == "pid" {
		return v != "" && v != "0" && v != "1" && strings.Trim(v, "0123456789") == ""
	}
	return len(v) > 1 && v[0] == '/'
}

// live returns the incident holding k, if it is still open and was updated
// within the window of t.
func (c *Correlator) live(k string, t time.Time) (holder, bool) {
	h, ok := c.held[k]
	if !ok || h.inc == nil || c.open[h.inc.Key] != h.inc || t.Sub(h.inc.Updated) > c.window {
		return holder{}, false
	}
	return h, true
}

// link finds the one open incident that holds an entity s finds. None, or
// two different ones, link nothing.
func (c *Correlator) link(s model.Signal) (*model.Incident, *model.Link) {
	var found *model.Incident
	var l model.Link
	for _, e := range s.Entities {
		k := finds(e)
		if k == "" || !usable(k) {
			continue
		}
		if h, ok := c.held[k]; ok && h.inc == nil && s.Time.Sub(h.at) <= c.window {
			return nil, nil // held by two incidents
		}
		h, ok := c.live(k, s.Time)
		if !ok {
			continue
		}
		if found != nil && found != h.inc {
			return nil, nil
		}
		if found == nil {
			via, v, _ := strings.Cut(k, ":")
			found = h.inc
			l = model.Link{Time: s.Time, Signal: s.ID, Rule: s.RuleID, Key: s.Key, Via: via, Value: v, Anchor: h.rule}
		}
	}
	if found == nil {
		return nil, nil
	}
	return found, &l
}

// hold indexes the entities s puts on inc. An entity another open incident
// already holds is marked as held by two, so it links neither.
func (c *Correlator) hold(inc *model.Incident, s model.Signal) {
	n := 0
	for _, e := range s.Entities {
		for _, k := range holds(e) {
			if n >= maxHeldPerSignal || !usable(k) {
				continue
			}
			n++
			if h, ok := c.live(k, s.Time); ok && h.inc != inc {
				// A flagged file and its folder stay with the first
				// requester tied to them (I8's join), so a second address
				// requesting the file cannot switch the link off. A pid
				// held by two incidents links neither.
				if !strings.HasPrefix(k, "pid:") {
					continue
				}
				c.held[k] = holder{at: s.Time}
				continue
			}
			if h, ok := c.held[k]; ok && h.inc == nil && s.Time.Sub(h.at) <= c.window {
				continue
			}
			c.held[k] = holder{inc: inc, rule: s.RuleID, at: s.Time}
		}
	}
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
	for k, h := range c.held {
		if h.inc == nil && now.Sub(h.at) > c.window || h.inc != nil && c.open[h.inc.Key] != h.inc {
			delete(c.held, k)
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
	for _, s := range inc.Signals {
		c.hold(inc, s)
	}
}

// Get returns the open incident for key, or nil.
func (c *Correlator) Get(key string) *model.Incident { return c.open[key] }

// Open returns the number of open incidents.
func (c *Correlator) Open() int { return len(c.open) }
