package packs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/simulate"
	"github.com/pax-k/warden/pkg/module"
)

// ErrNoPack is returned for a pack id that is not loaded (or is built in).
var ErrNoPack = errors.New("no such loaded rule pack")

func modeKey(id string, version int) string { return "pack_mode:" + id + "@" + strconv.Itoa(version) }
func backtestKey(id string) string          { return "pack_backtest:" + id }

// storedBacktest is what is kept per pack: the summary and the full result.
type storedBacktest struct {
	Summary core.BacktestSummary `json:"summary"`
	Result  *simulate.Result     `json:"result,omitempty"`
}

// applyOverrides applies the operator's promotions/demotions, which are kept
// per pack id and version: a new version starts again in its declared mode.
func (r *Reloader) applyOverrides(ctx context.Context, res *Result) {
	if r.st == nil {
		return
	}
	for _, in := range res.Info {
		if in.Builtin || in.Error != "" || in.Inactive != "" {
			continue
		}
		m, ok, err := r.st.GetState(ctx, modeKey(in.ID, in.Version))
		if err != nil || !ok || (m != ModeMonitor && m != ModeEnforce) || m == in.Mode {
			continue
		}
		res.setMode(in.ID, m)
	}
}

// SetMode promotes (enforce) or demotes (monitor) a loaded pack's current
// version. It takes effect immediately, without rebuilding the rules.
func (r *Reloader) SetMode(ctx context.Context, id, mode string) (core.PackInfo, error) {
	if mode != ModeMonitor && mode != ModeEnforce {
		return core.PackInfo{}, fmt.Errorf("mode must be monitor or enforce")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current == nil || r.current.pack(id) == nil {
		return core.PackInfo{}, fmt.Errorf("%w: %s", ErrNoPack, id)
	}
	p := r.current.pack(id)
	if r.st != nil {
		if err := r.st.SetState(ctx, modeKey(id, p.Meta.Version), mode); err != nil {
			return core.PackInfo{}, err
		}
	}
	r.current.setMode(id, mode)
	r.e.SetPacks(r.current.Detectors, r.current.Modes, r.current.Info)
	r.log.Info("rule pack mode changed", "pack", id, "version", p.Meta.Version, "mode", mode)
	for _, in := range r.current.Info {
		if in.ID == id {
			return in, nil
		}
	}
	return core.PackInfo{}, nil
}

// attachBacktests puts stored backtest summaries on the packs they were run
// for (same file hash).
func (r *Reloader) attachBacktests(ctx context.Context, res *Result) {
	if r.st == nil {
		return
	}
	for i, in := range res.Info {
		if in.Builtin || in.Error != "" || in.Inactive != "" {
			continue
		}
		if bt, ok := r.loadBacktest(ctx, in.ID); ok && bt.Summary.Hash == in.Hash {
			s := bt.Summary
			res.Info[i].Backtest = &s
		}
	}
}

func (r *Reloader) loadBacktest(ctx context.Context, id string) (storedBacktest, bool) {
	var bt storedBacktest
	v, ok, err := r.st.GetState(ctx, backtestKey(id))
	if err != nil || !ok || json.Unmarshal([]byte(v), &bt) != nil {
		return bt, false
	}
	return bt, true
}

// scheduleBacktests queues a backtest for every loaded pack that has none for
// its current file. Caller holds r.mu.
func (r *Reloader) scheduleBacktests(res *Result) {
	if r.st == nil {
		return
	}
	r.btOnce.Do(func() {
		r.btJobs = make(chan *Pack, 64)
		go r.backtestWorker()
	})
	for _, in := range res.Info {
		if in.Builtin || in.Error != "" || in.Inactive != "" || in.Backtest != nil {
			continue
		}
		p := res.pack(in.ID)
		key := in.ID + "@" + in.Hash
		// Data-only packs (ua_classes, yara) have no detector to replay.
		if p == nil || !res.compiles(in.ID) || r.btQueue[key] {
			continue
		}
		r.btQueue[key] = true
		r.btWG.Add(1)
		select {
		case r.btJobs <- p:
		default: // queue full: picked up on the next reload
			delete(r.btQueue, key)
			r.btWG.Done()
			r.e.Metrics.Inc("warden_backtests_deferred_total")
		}
	}
}

func (r *Reloader) backtestWorker() {
	for p := range r.btJobs {
		r.runBacktest(p)
	}
}

func (r *Reloader) runBacktest(p *Pack) {
	defer r.btWG.Done()
	ctx := context.Background()
	now := r.now()
	res, err := Backtest(ctx, r.e, p, now.Add(-BacktestWindow), now)
	bt := storedBacktest{Summary: core.BacktestSummary{At: now, Since: now.Add(-BacktestWindow), Until: now, Hash: p.Hash}}
	if err != nil {
		bt.Summary.Error = err.Error()
	} else {
		bt.Result = res
		bt.Summary.Events, bt.Summary.Truncated, bt.Summary.Fires, bt.Summary.Keys = res.Events, res.Truncated, res.Fires, res.Keys
		bt.Summary.WouldBlock, bt.Summary.WouldAsk, bt.Summary.WouldDeny = res.WouldBlock, res.WouldAsk, res.WouldDeny
	}
	if b, err := json.Marshal(bt); err == nil {
		_ = r.st.SetState(ctx, backtestKey(p.Meta.ID), string(b))
	}
	r.log.Info("rule pack backtested", "pack", p.Meta.ID, "version", p.Meta.Version, "would_block", bt.Summary.WouldBlock, "fires", bt.Summary.Fires, "err", bt.Summary.Error)

	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.btQueue, p.Meta.ID+"@"+p.Hash)
	if r.current != nil {
		r.attachBacktests(ctx, r.current)
		r.e.SetPacks(r.current.Detectors, r.current.Modes, r.current.Info)
	}
}

// WaitBacktests blocks until queued backtests have finished (tests, CLI).
func (r *Reloader) WaitBacktests() { r.btWG.Wait() }

// Backtest replays stored events in [since, until) through fresh detectors
// compiled from p and reports what it would have done if enforcing. It
// changes nothing.
func Backtest(ctx context.Context, e *core.Engine, p *Pack, since, until time.Time) (*simulate.Result, error) {
	dets, err := Compile(p)
	if err != nil {
		return nil, err
	}
	ds := make([]module.Detector, 0, len(dets))
	for _, d := range dets {
		ds = append(ds, d.Detector)
	}
	// What the pack proposes, from its rules' own descriptions.
	kind := ""
	for _, d := range dets {
		if rl, ok := d.Detector.(module.RuleLister); ok {
			for _, r := range rl.Rules() {
				if r.Proposes != "" {
					kind = string(r.Proposes)
				}
			}
		}
	}
	return simulate.Detectors(ctx, e.Store(), e.Policy(), ds, kind, since, until)
}
