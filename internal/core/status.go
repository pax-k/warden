package core

import (
	"context"
	"time"

	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

// Status is returned by `warden ctl status`.
type Status struct {
	Host     string            `json:"host"`
	Mode     string            `json:"mode"`
	Uptime   string            `json:"uptime"`
	Sources  []string          `json:"sources"`
	Analyst  bool              `json:"analyst"`
	Counts   map[string]int    `json:"counts"`
	Counters map[string]uint64 `json:"counters"`
	OpenNow  int               `json:"incidents_correlating"`
}

func (e *Engine) Status(ctx context.Context) (*Status, error) {
	counts, err := e.store.Counts(ctx)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	open := e.corr.Open()
	mode := e.pol.Mode
	e.mu.Unlock()
	s := &Status{Host: e.cfg.Host, Mode: mode, Uptime: time.Since(e.started).Round(time.Second).String(),
		Analyst: e.analyst != nil, Counts: counts, Counters: e.Metrics.Snapshot(), OpenNow: open}
	for _, src := range e.sources {
		s.Sources = append(s.Sources, src.Name)
	}
	return s, nil
}

// Store exposes read access for the ctl API.
func (e *Engine) Store() *store.Store { return e.store }

// ActiveBans lists active blocks.
func (e *Engine) ActiveBans(ctx context.Context) ([]model.Receipt, error) {
	return e.store.ActiveReceipts(ctx, e.clock.Now())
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
