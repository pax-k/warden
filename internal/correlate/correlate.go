// Package correlate groups signals into incidents by key within a time window.
//
// A signal whose key has no open incident can still join one through an
// entity they share (model.Signal.Entities): the folder or path of a file
// that detector.filetraffic tied to a requester, or a process id the kernel
// recorded for an exec. The incident records why (model.Link, with its
// Reason). Entities are derived by warden, compared whole and never taken
// from a key, so an attacker-chosen value inside a key cannot merge
// incidents.
//
// Links are scoped to one attacker:
//   - A file and its folder follow the newest upload tie (Entity.At): a
//     second attacker uploading to the same path takes them from the first,
//     and a later request for the file (no tie time) never does.
//   - A crashed pid finds an exec that held it only when the process that
//     crashed was alive at that exec (started before it, crashed after it),
//     since pids get reused. A crash with no start time links nothing.
package correlate

import (
	"fmt"
	"slices"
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
	held   map[string]holder   // "file:/x", "dir:/x" → the incident holding it
	pids   map[string][]holder // "pid:12" → the execs that ran as or under it, oldest first
}

// holder is an incident's signal that holds an entity.
type holder struct {
	inc  *model.Incident
	rule string    // the signal that brought it
	key  string    // that signal's key
	at   time.Time // that signal's time (for a pid: when the exec ran)
	tie  time.Time // file and dir: the upload that tied the file; zero for a request
	hash string    // file and dir: the content hash
	file string    // dir: the flagged file in it that the tie is for
}

// maxHeldPerSignal bounds the entities one signal adds to the index;
// maxPidHolds the execs remembered per pid.
const (
	maxHeldPerSignal = 8
	maxPidHolds      = 16
)

// logSlack covers fault logs' whole-second timestamps when a crash is
// placed against an exec.
const logSlack = time.Second

func New(window time.Duration) *Correlator {
	return &Correlator{window: window, open: map[string]*model.Incident{}, held: map[string]holder{}, pids: map[string][]holder{}}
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

// live reports whether h's incident is still open and was updated within
// the window of t.
func (c *Correlator) live(h holder, t time.Time) bool {
	return h.inc != nil && c.open[h.inc.Key] == h.inc && t.Sub(h.inc.Updated) <= c.window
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
		var h holder
		var reason string
		if strings.HasPrefix(k, "pid:") {
			var n int
			if h, n = c.pidHolder(k, e, s.Time); n > 1 {
				return nil, nil // the process ran execs for two incidents
			} else if n == 0 {
				continue
			}
			reason = fmt.Sprintf("process %s ran from %s to %s; %s held it at %s", e.Value, stamp(e.At), stamp(until(e, s.Time)), h.rule, stamp(h.at))
		} else {
			var ok bool
			if h, ok = c.held[k]; ok && h.inc == nil && s.Time.Sub(h.at) <= c.window {
				return nil, nil // two requesters uploaded different files there
			}
			if !ok || !c.live(h, s.Time) {
				continue
			}
			reason = "the newest requester tie for it: " + h.key + " by " + h.rule
			if h.tie.IsZero() {
				reason += " (a request for the file)"
			} else {
				reason += " (upload at " + stamp(h.tie) + ")"
			}
			if h.hash != "" {
				reason += ", sha256 " + h.hash
			}
		}
		if found != nil && found != h.inc {
			return nil, nil
		}
		if found == nil {
			via, v, _ := strings.Cut(k, ":")
			found = h.inc
			l = model.Link{Time: s.Time, Signal: s.ID, Rule: s.RuleID, Key: s.Key, Via: via, Value: v, Anchor: h.rule, Reason: reason}
		}
	}
	if found == nil {
		return nil, nil
	}
	return found, &l
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// until is when a crashed process ended, or fallback when unknown.
func until(e model.Entity, fallback time.Time) time.Time {
	if e.Until.IsZero() {
		return fallback
	}
	return e.Until
}

// pidHolder returns the live exec that held pid k while the crashed process
// e was alive (it started before the exec and crashed after it), and how
// many incidents such execs belong to. A crash with no start time matches
// nothing: a reused pid must not link an older incident.
func (c *Correlator) pidHolder(k string, e model.Entity, t time.Time) (holder, int) {
	if e.At.IsZero() {
		return holder{}, 0
	}
	end := until(e, t).Add(logSlack)
	var found holder
	var incs []*model.Incident
	for _, h := range c.pids[k] {
		if !c.live(h, t) || h.at.Before(e.At) || h.at.After(end) {
			continue
		}
		if found.inc == nil {
			found = h
		}
		if !slices.Contains(incs, h.inc) {
			incs = append(incs, h.inc)
		}
	}
	return found, len(incs)
}

// hold indexes the entities s puts on inc. A file, or a folder for the same
// file, that another live incident holds moves only to a newer upload tie;
// a folder two live incidents hold for different files links neither. A
// pid keeps the first and the latest exec of each incident that held it; a
// crash picks the one its lifetime covers.
func (c *Correlator) hold(inc *model.Incident, s model.Signal) {
	var file string
	for _, e := range s.Entities {
		if e.Kind == model.EntityFile {
			file = e.Value
			break
		}
	}
	n := 0
	for _, e := range s.Entities {
		for _, k := range holds(e) {
			if n >= maxHeldPerSignal || !usable(k) {
				continue
			}
			n++
			nh := holder{inc: inc, rule: s.RuleID, key: s.Key, at: s.Time, tie: e.At, hash: e.Hash, file: file}
			if strings.HasPrefix(k, "pid:") {
				c.holdPID(k, nh)
				continue
			}
			h, ok := c.held[k]
			if ok && h.inc == nil && s.Time.Sub(h.at) <= c.window {
				h.at = s.Time // still two requesters' folder
				c.held[k] = h
				continue
			}
			if ok && c.live(h, s.Time) && h.inc != inc && strings.HasPrefix(k, "dir:") && h.file != nh.file {
				c.held[k] = holder{at: s.Time}
				continue
			}
			if ok && c.live(h, s.Time) {
				// The newest upload tie holds the file and its folder: a
				// request (no tie) or an older upload never takes them, and
				// a newer upload by another requester always does.
				if h.inc != inc && !nh.tie.After(h.tie) || h.inc == inc && h.tie.After(nh.tie) {
					continue
				}
			}
			c.held[k] = nh
		}
	}
}

// holdPID adds an exec's hold on a pid. Each incident keeps its first and
// its latest hold, so one busy incident cannot push another's out.
func (c *Correlator) holdPID(k string, nh holder) {
	hs := c.prune(c.pids[k])
	var mine []int
	for i, h := range hs {
		if h.inc == nh.inc {
			mine = append(mine, i)
		}
	}
	if len(mine) >= 2 {
		hs[mine[len(mine)-1]] = nh
		c.pids[k] = hs
		return
	}
	if len(hs) >= maxPidHolds {
		hs = hs[1:]
	}
	c.pids[k] = append(hs, nh)
}

// prune drops holds whose incident is closed.
func (c *Correlator) prune(hs []holder) []holder {
	out := hs[:0]
	for _, h := range hs {
		if c.open[h.inc.Key] == h.inc {
			out = append(out, h)
		}
	}
	return out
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
	for k, hs := range c.pids {
		if hs = c.prune(hs); len(hs) == 0 {
			delete(c.pids, k)
		} else {
			c.pids[k] = hs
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
