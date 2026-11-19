package core

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/pax-k/warden/internal/scan"
)

const (
	scanBacktestKey   = "scan:backtests"
	maxBacktestSample = 5
)

// backtestYara records, for every loaded YARA pack whose current version
// has no backtest yet, what the first full scan after it loaded found on
// the clean copies (scan.clean_roots) and on files unchanged since the run
// before (I7b). Those hits are likely false positives; a pack in monitor
// shows them before an operator promotes it. Clean hits are never findings.
func (e *Engine) backtestYara(ctx context.Context, rep scan.Report, now time.Time) {
	type tally struct {
		clean, unchanged int
		rules            map[string]int
		samples          []string
	}
	per := map[string]*tally{}
	add := func(h scan.Hit, clean bool) {
		r, ok := scan.Lookup(h.Rule)
		if !ok {
			return
		}
		t := per[r.Pack]
		if t == nil {
			t = &tally{rules: map[string]int{}}
			per[r.Pack] = t
		}
		if clean {
			t.clean++
		} else {
			t.unchanged++
		}
		t.rules[r.ID]++
		if len(t.samples) < maxBacktestSample && !slices.Contains(t.samples, h.Path) {
			t.samples = append(t.samples, h.Path)
		}
	}
	var cleanRoots []string
	cleanFiles := 0
	if c := rep.Clean; c != nil {
		cleanRoots, cleanFiles = e.cfg.Scan.CleanRoots, c.Files
		for _, h := range c.Hits {
			if validHit(h, e.cfg.Scan.CleanRoots) {
				add(h, true)
			}
		}
		e.Metrics.Add("warden_scan_clean_hits_total", uint64(len(c.Hits)))
	}
	for _, h := range rep.Hits {
		if h.Unchanged && validHit(h, e.cfg.Scan.Roots) {
			add(h, false)
		}
	}

	if rep.Clean == nil && !rep.Previous {
		return // nothing to compare with yet: the next run has the previous one
	}
	if rep.Partial {
		return // cut short by scan.budget: a complete run gives the backtest
	}
	s := e.scan
	s.btMu.Lock()
	defer s.btMu.Unlock()
	changed := false
	loaded := e.yaraPacks()
	for id := range s.backtests {
		if !slices.ContainsFunc(loaded, func(in PackInfo) bool { return in.ID == id }) {
			delete(s.backtests, id) // the pack is gone
			changed = true
		}
	}
	for _, in := range loaded {
		if old, ok := s.backtests[in.ID]; ok && old.Hash == in.Hash {
			continue // this version has its backtest
		}
		if _, skipped := rep.NotRun[in.ID]; skipped {
			continue // not matched this run (a yr pack without yr): no backtest yet
		}
		bt := BacktestSummary{Kind: "yara", At: now, Since: rep.Started, Until: rep.Finished, Hash: in.Hash,
			CleanRoots: cleanRoots, CleanFiles: cleanFiles, Events: rep.Files}
		if t := per[in.ID]; t != nil {
			bt.CleanHits, bt.UnchangedHits, bt.RuleHits, bt.Samples = t.clean, t.unchanged, t.rules, t.samples
			bt.Fires = t.clean + t.unchanged
		}
		s.backtests[in.ID] = bt
		changed = true
		e.log.Info("YARA pack backtested", "pack", in.ID, "version", in.Version, "clean_files", cleanFiles, "clean_hits", bt.CleanHits, "unchanged_hits", bt.UnchangedHits)
	}
	if !changed {
		return
	}
	if b, err := json.Marshal(s.backtests); err == nil {
		if err := e.store.SetState(ctx, scanBacktestKey, string(b)); err != nil {
			e.Metrics.Inc("warden_scan_submit_errors_total")
		}
	}
}

// yaraPacks are the loaded packs with a yara section.
func (e *Engine) yaraPacks() []PackInfo {
	p := e.packInfo.Load()
	if p == nil {
		return nil
	}
	var out []PackInfo
	for _, in := range *p {
		if in.Error != "" || in.Inactive != "" {
			continue
		}
		if slices.ContainsFunc(in.Rules, func(id string) bool {
			r, ok := scan.Lookup(id)
			return ok && r.Pack == in.ID && strings.HasPrefix(id, in.ID+"-")
		}) {
			out = append(out, in)
		}
	}
	return out
}

// yaraBacktest is the stored backtest of a YARA pack's version.
func (e *Engine) yaraBacktest(id, hash string) (BacktestSummary, bool) {
	s := e.scan
	if s == nil {
		return BacktestSummary{}, false
	}
	s.btMu.Lock()
	defer s.btMu.Unlock()
	bt, ok := s.backtests[id]
	if !ok || bt.Hash != hash {
		return BacktestSummary{}, false
	}
	return bt, true
}
