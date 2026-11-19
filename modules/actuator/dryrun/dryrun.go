// Package dryrun is an actuator that records actions without doing anything.
// It is the default for development, replay and macOS.
package dryrun

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("actuator.dryrun", func() module.Module { return New() })
	module.DeclareSends("actuator.dryrun", module.SendsNothing, "")
}

type Actuator struct {
	mu     sync.Mutex
	clock  clock.Clock
	log    *slog.Logger
	active map[string]model.Receipt // target -> receipt
}

func New() *Actuator {
	return &Actuator{active: map[string]model.Receipt{}, clock: clock.Real{}, log: slog.Default()}
}

func (a *Actuator) Provision(_ context.Context, d module.Deps, _ module.Config) error {
	if d.Clock != nil {
		a.clock = d.Clock
	}
	if d.Log != nil {
		a.log = d.Log
	}
	return nil
}

func (a *Actuator) Kinds() []model.ActionKind {
	return []model.ActionKind{model.ActBlockIP, model.ActBlockSet}
}

func (a *Actuator) Apply(_ context.Context, act model.Action) (model.Receipt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.clock.Now()
	r := model.Receipt{ActionID: act.ID, Kind: act.Kind, Target: act.Target, Applied: now, Expires: now.Add(act.TTL)}
	a.active[act.Target] = r
	a.log.Info("dryrun: would apply", "kind", act.Kind, "target", act.Target, "ttl", act.TTL)
	return r, nil
}

func (a *Actuator) Revert(_ context.Context, r model.Receipt) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.active, r.Target)
	a.log.Info("dryrun: would revert", "kind", r.Kind, "target", r.Target)
	return nil
}

func (a *Actuator) Reconcile(_ context.Context, active []model.Receipt) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.active = map[string]model.Receipt{}
	for _, r := range active {
		a.active[r.Target] = r
	}
	return nil
}

// Active returns the currently "blocked" targets (for tests).
func (a *Actuator) Active() map[string]time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := map[string]time.Time{}
	for k, r := range a.active {
		out[k] = r.Expires
	}
	return out
}
