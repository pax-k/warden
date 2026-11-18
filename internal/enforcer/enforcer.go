// Package enforcer executes actions. Local runs actuators in-process; Server
// exposes Local over a unix socket (run as root by `warden enforcer`); Client
// is what the unprivileged daemon uses to talk to it.
package enforcer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// Enforcer is implemented by Local and Client.
type Enforcer interface {
	Apply(ctx context.Context, a model.Action) (model.Receipt, error)
	Revert(ctx context.Context, r model.Receipt) error
	Reconcile(ctx context.Context, active []model.Receipt) error
}

// Local validates actions independently of the daemon and dispatches them to
// actuators.
type Local struct {
	mu         sync.Mutex
	actuators  map[model.ActionKind]module.Actuator
	neverTouch []netip.Prefix
	maxTTL     time.Duration
	clock      clock.Clock
	log        *slog.Logger
}

// NewLocal builds a Local enforcer. neverTouch is re-checked for every action.
func NewLocal(acts []module.Actuator, neverTouch []netip.Prefix, maxTTL time.Duration, clk clock.Clock, log *slog.Logger) (*Local, error) {
	l := &Local{actuators: map[model.ActionKind]module.Actuator{}, clock: clk, log: log}
	l.setLimits(neverTouch, maxTTL)
	for _, a := range acts {
		for _, k := range a.Kinds() {
			if _, dup := l.actuators[k]; dup {
				return nil, fmt.Errorf("enforcer: two actuators handle %s", k)
			}
			l.actuators[k] = a
		}
	}
	return l, nil
}

func (l *Local) setLimits(neverTouch []netip.Prefix, maxTTL time.Duration) {
	// Always protect loopback, even if the caller forgot.
	base, _ := policy.ParsePrefixes(policy.AlwaysNeverTouch)
	l.neverTouch = append(base, neverTouch...)
	l.maxTTL = maxTTL
	if l.maxTTL <= 0 || l.maxTTL > policy.HardMaxTTL {
		l.maxTTL = policy.HardMaxTTL
	}
}

// SetLimits replaces the never-touch list and TTL cap (config reload). It does
// not remove bans already in place; protected addresses are only checked on
// new actions and on reconcile.
func (l *Local) SetLimits(neverTouch []netip.Prefix, maxTTL time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.setLimits(neverTouch, maxTTL)
	l.log.Info("limits reloaded", "never_touch", len(l.neverTouch), "max_ttl", l.maxTTL)
}

// ErrRefused is returned when the enforcer's own checks reject an action.
var ErrRefused = errors.New("enforcer refused action")

func (l *Local) validate(kind model.ActionKind, target string, ttl time.Duration) error {
	if _, ok := l.actuators[kind]; !ok {
		return fmt.Errorf("%w: no actuator for %s", ErrRefused, kind)
	}
	if kind == model.ActBlockIP {
		addr, err := netip.ParseAddr(target)
		if err != nil {
			return fmt.Errorf("%w: bad ip %q", ErrRefused, target)
		}
		if policy.Protected(addr, l.neverTouch) {
			return fmt.Errorf("%w: %s is in never_touch", ErrRefused, target)
		}
		if ttl <= 0 || ttl > l.maxTTL {
			return fmt.Errorf("%w: ttl %s out of range (0, %s]", ErrRefused, ttl, l.maxTTL)
		}
	}
	return nil
}

func (l *Local) Apply(ctx context.Context, a model.Action) (model.Receipt, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.validate(a.Kind, a.Target, a.TTL); err != nil {
		l.log.Warn("refused", "action", a.ID, "kind", a.Kind, "target", a.Target, "err", err)
		return model.Receipt{}, err
	}
	r, err := l.actuators[a.Kind].Apply(ctx, a)
	if err != nil {
		return model.Receipt{}, err
	}
	l.log.Info("applied", "action", a.ID, "kind", a.Kind, "target", a.Target, "ttl", a.TTL)
	return r, nil
}

func (l *Local) Revert(ctx context.Context, r model.Receipt) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	act, ok := l.actuators[r.Kind]
	if !ok {
		return fmt.Errorf("%w: no actuator for %s", ErrRefused, r.Kind)
	}
	l.log.Info("reverting", "action", r.ActionID, "kind", r.Kind, "target", r.Target)
	return act.Revert(ctx, r)
}

func (l *Local) Reconcile(ctx context.Context, active []model.Receipt) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock.Now()
	byKind := map[model.ActionKind][]model.Receipt{}
	for _, r := range active {
		if !r.Expires.After(now) {
			continue
		}
		if err := l.validate(r.Kind, r.Target, r.Expires.Sub(now)); err != nil {
			l.log.Warn("reconcile: dropping receipt", "target", r.Target, "err", err)
			continue
		}
		byKind[r.Kind] = append(byKind[r.Kind], r)
	}
	var errs []error
	seen := map[module.Actuator]bool{}
	for _, a := range l.actuators {
		if seen[a] {
			continue
		}
		seen[a] = true
		var rs []model.Receipt
		for _, k := range a.Kinds() {
			rs = append(rs, byKind[k]...)
		}
		if err := a.Reconcile(ctx, rs); err != nil {
			errs = append(errs, err)
		}
	}
	l.log.Info("reconciled", "active", len(active))
	return errors.Join(errs...)
}
