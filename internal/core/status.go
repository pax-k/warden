package core

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// Status is returned by `warden ctl status`.
type Status struct {
	Host     string            `json:"host"`
	Mode     string            `json:"mode"`
	Uptime   string            `json:"uptime"`
	Sources  []string          `json:"sources"`
	Analyst  bool              `json:"analyst"`
	Version  string            `json:"version,omitempty"`
	Now      time.Time         `json:"now"`
	Replay   bool              `json:"replay,omitempty"`
	Counts   map[string]int    `json:"counts"`
	Counters map[string]uint64 `json:"counters"`
	OpenNow  int               `json:"incidents_correlating"`
}

func (e *Engine) Status(ctx context.Context) (*Status, error) {
	counts, err := e.store.Counts(ctx, e.clock.Now())
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	open := e.corr.Open()
	mode := e.pol.Mode
	e.mu.Unlock()
	s := &Status{Host: e.cfg.Host, Mode: mode, Uptime: time.Since(e.started).Round(time.Second).String(),
		Analyst: e.analyst != nil, Version: e.version, Now: e.clock.Now(), Replay: e.replay, Counts: counts, Counters: e.Metrics.Snapshot(), OpenNow: open}
	for _, src := range e.sources {
		s.Sources = append(s.Sources, src.Name)
	}
	return s, nil
}

// Store exposes read access for the ctl API.
func (e *Engine) Store() store.Backend { return e.store }

// ActiveBans lists active blocks.
// Feed sets are listed by Feeds, not here.
func (e *Engine) ActiveBans(ctx context.Context) ([]model.Receipt, error) {
	rs, err := e.store.ActiveReceipts(ctx, e.clock.Now())
	out := rs[:0]
	for _, r := range rs {
		if r.Kind != model.ActBlockSet {
			out = append(out, r)
		}
	}
	return out, err
}

// ReloadPolicy swaps in a new, validated policy (SIGHUP).
func (e *Engine) ReloadPolicy(p policy.Config) {
	e.mu.Lock()
	defer e.mu.Unlock()
	np := p
	e.pol = &np
	// Dry-run and deny decisions mark a target as handled for a while. Under
	// the new policy those holds are stale (dryrun -> enforce must start
	// blocking ongoing attacks), so keep only what is applied or pending.
	if err := e.rebuildActiveLocked(context.Background()); err != nil {
		e.log.Error("policy reload: rebuilding handled targets", "err", err)
	}
	e.log.Info("policy reloaded", "mode", np.Mode, "rules", len(np.Rules))
}

// RuleStatus is a rule plus how often it fired recently.
type RuleStatus struct {
	module.RuleInfo `tstype:",extends"`
	Hits            int        `json:"hits"`
	LastFire        *time.Time `json:"last_fired,omitempty"`
}

// Rules lists the loaded rules with hit counts since a time.
func (e *Engine) Rules(ctx context.Context, since time.Time) ([]RuleStatus, error) {
	hits, err := e.store.RuleHits(ctx, since)
	if err != nil {
		return nil, err
	}
	infos := e.RuleInfos()
	out := make([]RuleStatus, 0, len(infos))
	for _, r := range infos {
		rs := RuleStatus{RuleInfo: r}
		if h, ok := hits[r.ID]; ok {
			rs.Hits = h.Hits
			if !h.Last.IsZero() {
				t := h.Last
				rs.LastFire = &t
			}
		}
		out = append(out, rs)
	}
	return out, nil
}

// Config exposes the loaded configuration (read-only).
func (e *Engine) Config() *config.Config { return e.cfg }

// Errors surfaced to API callers.
var (
	ErrConflict    = errors.New("conflict")
	ErrUnavailable = errors.New("not available")
)

// Policy returns a copy of the active policy.
func (e *Engine) Policy() policy.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	return *e.pol
}

// Protected reports whether addr is covered by never_touch.
func (e *Engine) Protected(addr netip.Addr) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return policy.Protected(addr, e.pol.Prefixes())
}

// RuleInfos lists every loaded rule, including detectors added at runtime.
func (e *Engine) RuleInfos() []module.RuleInfo {
	infos := e.pipe.Rules()
	groups := []*[]namedDetector{e.extra.Load(), e.packs.Load()}
	for _, p := range groups {
		if p == nil {
			continue
		}
		for _, d := range *p {
			if rl, ok := d.d.(module.RuleLister); ok {
				for _, r := range rl.Rules() {
					r.Detector = d.name
					infos = append(infos, r)
				}
			}
		}
	}
	return infos
}

// CVEFacts returns KEV and EPSS facts for CVE ids (enricher.cve), for the
// chat agent's and the analyst's cve_info tool.
func (e *Engine) CVEFacts(ids []string) []model.CVEFact { return e.pipe.CVEFacts(ids) }
