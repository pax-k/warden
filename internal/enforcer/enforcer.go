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
	"regexp"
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
	caps       FeedCaps
	sets       map[string]model.Receipt // feed sets in place, by name
	clock      clock.Clock
	log        *slog.Logger
}

// FeedCaps bound feed sets (ADR 0007). They come from the enforcer's own
// config, so a compromised daemon or a poisoned feed can block at most this
// much.
type FeedCaps struct {
	MaxSets           int `yaml:"max_sets"`
	MaxPrefixesPerSet int `yaml:"max_prefixes_per_set"`
	MaxPrefixes       int `yaml:"max_prefixes"`
}

// DefaultFeedCaps are used for unset caps.
var DefaultFeedCaps = FeedCaps{MaxSets: 8, MaxPrefixesPerSet: 100_000, MaxPrefixes: 200_000}

// SetFeedCaps replaces the feed set caps; zero fields take the defaults.
func (l *Local) SetFeedCaps(c FeedCaps) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if c.MaxSets <= 0 {
		c.MaxSets = DefaultFeedCaps.MaxSets
	}
	if c.MaxPrefixesPerSet <= 0 {
		c.MaxPrefixesPerSet = DefaultFeedCaps.MaxPrefixesPerSet
	}
	if c.MaxPrefixes <= 0 {
		c.MaxPrefixes = DefaultFeedCaps.MaxPrefixes
	}
	l.caps = c
}

// NewLocal builds a Local enforcer. neverTouch is re-checked for every action.
func NewLocal(acts []module.Actuator, neverTouch []netip.Prefix, maxTTL time.Duration, clk clock.Clock, log *slog.Logger) (*Local, error) {
	l := &Local{actuators: map[model.ActionKind]module.Actuator{}, sets: map[string]model.Receipt{}, caps: DefaultFeedCaps, clock: clk, log: log}
	l.setLimits(neverTouch, maxTTL)
	for _, a := range acts {
		for _, k := range a.Kinds() {
			if !validated[k] {
				return nil, fmt.Errorf("enforcer: an actuator handles %s, which the enforcer has no checks for", k)
			}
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

var feedNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,40}$`)

// validateSet checks a block_set: a feed name, canonical prefixes that
// overlap nothing in never_touch (the daemon must already have split them;
// a set that would be cut again is refused, not repaired), and the caps.
func (l *Local) validateSet(target string, ttl time.Duration, set *model.SetSpec) error {
	if !feedNameRE.MatchString(target) {
		return fmt.Errorf("%w: bad feed name %q", ErrRefused, target)
	}
	if set == nil || len(set.Prefixes) == 0 || set.Count != len(set.Prefixes) {
		return fmt.Errorf("%w: block_set %s carries no prefixes or a wrong count", ErrRefused, target)
	}
	if ttl <= 0 || ttl > l.maxTTL {
		return fmt.Errorf("%w: ttl %s out of range (0, %s]", ErrRefused, ttl, l.maxTTL)
	}
	if len(set.Prefixes) > l.caps.MaxPrefixesPerSet {
		return fmt.Errorf("%w: block_set %s has %d prefixes, more than max_prefixes_per_set %d", ErrRefused, target, len(set.Prefixes), l.caps.MaxPrefixesPerSet)
	}
	others, total := 0, len(set.Prefixes)
	for name, r := range l.sets {
		if name != target {
			others++
			if r.Set != nil {
				total += r.Set.Count
			}
		}
	}
	if others+1 > l.caps.MaxSets {
		return fmt.Errorf("%w: %d feed sets already in place (max_sets %d)", ErrRefused, others, l.caps.MaxSets)
	}
	if total > l.caps.MaxPrefixes {
		return fmt.Errorf("%w: feed sets would hold %d prefixes, more than max_prefixes %d", ErrRefused, total, l.caps.MaxPrefixes)
	}
	ps, err := policy.ParseSet(set.Prefixes)
	if err != nil {
		return fmt.Errorf("%w: block_set %s: %v", ErrRefused, target, err)
	}
	if _, touched := policy.SplitAround(ps, l.neverTouch); touched > 0 {
		return fmt.Errorf("%w: block_set %s: %d prefixes overlap never_touch", ErrRefused, target, touched)
	}
	return nil
}

func (l *Local) validate(kind model.ActionKind, target string, ttl time.Duration, set *model.SetSpec) error {
	if _, ok := l.actuators[kind]; !ok {
		return fmt.Errorf("%w: no actuator for %s", ErrRefused, kind)
	}
	switch kind {
	case model.ActBlockSet:
		return l.validateSet(target, ttl, set)
	case model.ActBlockIP:
		addr, err := netip.ParseAddr(target)
		if err != nil {
			return fmt.Errorf("%w: bad ip %q", ErrRefused, target)
		}
		if err := policy.CheckBanAddr(addr); err != nil {
			return fmt.Errorf("%w: %s: %v", ErrRefused, target, err)
		}
		if policy.Protected(addr, l.neverTouch) {
			return fmt.Errorf("%w: %s is in never_touch", ErrRefused, target)
		}
		if ttl <= 0 || ttl > l.maxTTL {
			return fmt.Errorf("%w: ttl %s out of range (0, %s]", ErrRefused, ttl, l.maxTTL)
		}
		return nil
	default:
		// A kind without checks here is refused, never passed through: every
		// new target kind needs its never_touch and TTL checks in the
		// enforcer as well as the daemon.
		return fmt.Errorf("%w: the enforcer has no checks for %s", ErrRefused, kind)
	}
}

// validated are the action kinds validate checks. NewLocal refuses
// actuators that handle any other kind.
var validated = map[model.ActionKind]bool{model.ActBlockIP: true, model.ActBlockSet: true}

func (l *Local) Apply(ctx context.Context, a model.Action) (model.Receipt, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.validate(a.Kind, a.Target, a.TTL, a.Set); err != nil {
		l.log.Warn("refused", "action", a.ID, "kind", a.Kind, "target", a.Target, "err", err)
		return model.Receipt{}, err
	}
	r, err := l.actuators[a.Kind].Apply(ctx, a)
	if err != nil {
		return model.Receipt{}, err
	}
	if a.Kind == model.ActBlockSet {
		r.Set = &model.SetSpec{Hash: a.Set.Hash, Count: a.Set.Count}
		l.sets[a.Target] = r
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
	if err := act.Revert(ctx, r); err != nil {
		return err
	}
	if r.Kind == model.ActBlockSet {
		delete(l.sets, r.Target)
	}
	return nil
}

// FlushFeeds empties feed sets left in the kernel by a previous enforcer. It
// runs once at startup: their receipts died with that process, so nothing
// would ever expire them. The daemon restores current feeds by reconciling
// as soon as it sees the new epoch. Bans keep their kernel timeouts.
func (l *Local) FlushFeeds(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, ok := l.actuators[model.ActBlockSet].(interface{ FlushFeeds(context.Context) error })
	if !ok {
		return nil
	}
	return f.FlushFeeds(ctx)
}

// Run removes feed sets whose time is up, so a feed that stops updating, or
// a daemon that stops, never leaves a stale set behind (bans expire in the
// kernel on their own).
func (l *Local) Run(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			l.expireSets(ctx)
		}
	}
}

func (l *Local) expireSets(ctx context.Context) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock.Now()
	for name, r := range l.sets {
		if r.Expires.After(now) {
			continue
		}
		if act, ok := l.actuators[model.ActBlockSet]; ok {
			if err := act.Revert(ctx, r); err != nil {
				l.log.Error("expire feed set", "feed", name, "err", err)
				continue
			}
		}
		delete(l.sets, name)
		l.log.Info("feed set expired", "feed", name)
	}
}

func (l *Local) Reconcile(ctx context.Context, active []model.Receipt) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock.Now()
	byKind := map[model.ActionKind][]model.Receipt{}
	l.sets = map[string]model.Receipt{}
	for _, r := range active {
		if !r.Expires.After(now) {
			continue
		}
		if err := l.validate(r.Kind, r.Target, r.Expires.Sub(now), r.Set); err != nil {
			l.log.Warn("reconcile: dropping receipt", "target", r.Target, "err", err)
			continue
		}
		if r.Kind == model.ActBlockSet {
			l.sets[r.Target] = model.Receipt{ActionID: r.ActionID, Kind: r.Kind, Target: r.Target, Applied: r.Applied, Expires: r.Expires,
				Set: &model.SetSpec{Hash: r.Set.Hash, Count: r.Set.Count}}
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
