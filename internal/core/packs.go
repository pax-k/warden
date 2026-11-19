package core

import (
	"strings"
	"time"

	"github.com/pax-k/warden/pkg/module"
)

// PackInfo describes one rule pack as loaded (or not) for status and UI.
type PackInfo struct {
	ID          string   `json:"id"`
	Version     int      `json:"version"`
	Description string   `json:"description,omitempty"`
	References  []string `json:"references,omitempty"`
	Mode        string   `json:"mode"` // effective mode: monitor | enforce
	// DeclaredMode is the mode written in the pack; Promoted is set when the
	// operator changed it for this version (promote / demote).
	DeclaredMode string           `json:"declared_mode,omitempty"`
	Promoted     bool             `json:"promoted,omitempty"`
	Backtest     *BacktestSummary `json:"backtest,omitempty"`
	// YaraBacktest is a pack's yara section's backtest (I7b), from the scan
	// job, apart from the log replay above.
	YaraBacktest *BacktestSummary `json:"yara_backtest,omitempty"`
	Source       string           `json:"source"`             // file path, or builtin:<name>
	Hash         string           `json:"hash,omitempty"`     // sha256 of the file
	Builtin      bool             `json:"builtin,omitempty"`  // shipped inside the binary
	UsedBy       string           `json:"used_by,omitempty"`  // module that reads a built-in data pack
	Rules        []string         `json:"rules,omitempty"`    // rule ids
	Expires      string           `json:"expires,omitempty"`  // YYYY-MM-DD
	Inactive     string           `json:"inactive,omitempty"` // why it is not loaded (e.g. expired)
	Error        string           `json:"error,omitempty"`    // why it failed validation
}

// BacktestSummary is what a pack would have done over recent stored events,
// as if it had been enforcing (full result: GET /v1/packs/{id}/backtest).
type BacktestSummary struct {
	At         time.Time `json:"at"`
	Since      time.Time `json:"since"`
	Until      time.Time `json:"until"`
	Hash       string    `json:"hash"` // pack file hash it was run for
	Events     int       `json:"events_scanned"`
	Truncated  bool      `json:"truncated,omitempty"`
	Fires      int       `json:"fires"`
	Keys       int       `json:"distinct_keys"`
	WouldBlock int       `json:"would_block"`
	WouldAsk   int       `json:"would_ask"`
	WouldDeny  int       `json:"would_deny"` // refused, e.g. never_touch: a sign the pack is too broad
	Error      string    `json:"error,omitempty"`

	// A YARA pack's backtest (I7b), from the first full scan after this
	// version loaded: hits on the clean copies (scan.clean_roots) and on
	// files unchanged since the run before, both likely false positives.
	Kind          string         `json:"kind,omitempty"` // "yara"; empty for a log replay
	CleanRoots    []string       `json:"clean_roots,omitempty"`
	CleanFiles    int            `json:"clean_files,omitempty"`
	CleanHits     int            `json:"clean_hits,omitempty"`
	UnchangedHits int            `json:"unchanged_hits,omitempty"`
	RuleHits      map[string]int `json:"rule_hits,omitempty"` // per rule id, both kinds
	Samples       []string       `json:"samples,omitempty"`   // up to 5 paths that hit
}

// PackDetector is a compiled detector from a rule pack.
type PackDetector struct {
	Name     string
	Detector module.Detector
}

// SetPacks replaces the rule-pack detectors as a whole, with their rules'
// modes and the pack list for status. Approved drafts and configured
// detectors are not affected.
func (e *Engine) SetPacks(dets []PackDetector, modes map[string]string, info []PackInfo) {
	nd := make([]namedDetector, 0, len(dets))
	for _, d := range dets {
		e.countShed(d.Detector)
		nd = append(nd, namedDetector{d.Name, d.Detector})
	}
	m := make(map[string]string, len(modes))
	for k, v := range modes {
		m[k] = v
	}
	inf := append([]PackInfo(nil), info...)
	e.mu.Lock()
	e.ruleModes.Store(&m)
	e.packs.Store(&nd)
	e.packInfo.Store(&inf)
	e.mu.Unlock()
	e.publish(UpdateRules, nil)
}

// Packs lists the rule packs and their state.
func (e *Engine) Packs() []PackInfo {
	p := e.packInfo.Load()
	if p == nil {
		return nil
	}
	out := append([]PackInfo(nil), *p...)
	for i := range out {
		if bt, ok := e.yaraBacktest(out[i].ID, out[i].Hash); ok {
			out[i].YaraBacktest = &bt
		}
	}
	return out
}

// ruleInMonitor reports whether a proposal comes from a rule in monitor mode:
// a rule pack that has not been promoted, or an approved draft that has not.
func (e *Engine) ruleInMonitor(by string) bool {
	id, ok := strings.CutPrefix(by, "rule:")
	if !ok {
		return false
	}
	if mode, ok := e.draftModes.Load(id); ok {
		return mode != "enforce"
	}
	if e.configMonitor[id] {
		return true
	}
	m := e.ruleModes.Load()
	return m != nil && (*m)[id] == "monitor"
}

// SetDraftMode records an approved draft's mode ("monitor" or "enforce").
// It is kept apart from the packs' modes, which SetPacks replaces wholesale.
func (e *Engine) SetDraftMode(ruleID, mode string) {
	e.draftModes.Store(ruleID, mode)
	e.publish(UpdateRules, nil)
}

// ClearDraftMode forgets a retired draft's mode.
func (e *Engine) ClearDraftMode(ruleID string) { e.draftModes.Delete(ruleID) }

// RuleMode returns "monitor" or "enforce" for a rule id, and false when the
// rule is neither an approved draft, in a pack, nor a configured detector's
// rule in monitor mode.
func (e *Engine) RuleMode(ruleID string) (string, bool) {
	if mode, ok := e.draftModes.Load(ruleID); ok {
		return mode.(string), true
	}
	if e.configMonitor[ruleID] {
		return "monitor", true
	}
	if m := e.ruleModes.Load(); m != nil {
		mode, ok := (*m)[ruleID]
		return mode, ok
	}
	return "", false
}

// NonPackRuleIDs are the rule ids owned by configured detectors and approved
// drafts, which rule packs must not reuse.
func (e *Engine) NonPackRuleIDs() map[string]string {
	out := map[string]string{}
	for _, r := range e.pipe.Rules() {
		out[r.ID] = r.Detector
	}
	if p := e.extra.Load(); p != nil {
		for _, d := range *p {
			if rl, ok := d.d.(module.RuleLister); ok {
				for _, r := range rl.Rules() {
					out[r.ID] = d.name
				}
			}
		}
	}
	return out
}
