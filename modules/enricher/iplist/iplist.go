// Package iplist marks events whose source address is on an IP reputation
// list (Spamhaus DROP, abuse.ch Feodo, blocklist.de, CINS Army, or your own), from
// copies that `warden intel update` keeps in the data dir.
//
// Fields set on events from a listed public address:
//
//	intel.lists       comma-separated list names, e.g. "blocklist-de,spamhaus-drop"
//	intel.confidence  0-3, the highest confidence of those lists
//	intel.count       how many independent providers list it (lists of one
//	                  provider, such as feodo and threatfox, count once)
//	net.anon          anonymiser label from lists with `anon:` set, e.g. "tor"
//	                  (tor-exits); not part of the three fields above
//
// A hit is evidence for rules and the analyst, not a verdict: nothing is
// blocked only because an address is listed.
package iplist

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/intel"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("enricher.iplist", func() module.Module { return &Enricher{} })
	module.DeclareSends("enricher.iplist", module.SendsOwn, "the list publishers (from warden intel update)")
}

// DefaultDir is where `warden intel update` writes by default.
const DefaultDir = "/var/lib/warden/intel"

// ListRef is a list in the config: a built-in name, or a mapping that
// overrides or defines a list.
type ListRef struct{ intel.List }

// UnmarshalYAML accepts "spamhaus-drop" or {name: ..., url: ..., ...}.
func (r *ListRef) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		r.Name = n.Value
		return nil
	}
	return n.Decode(&r.List)
}

// Config is enricher.iplist's config block.
type Config struct {
	Dir         string        `yaml:"dir"`
	Lists       []ListRef     `yaml:"lists"`
	ReloadEvery time.Duration `yaml:"reload_every"`
}

// ParseConfig decodes and validates a config block (also used by `warden
// intel update`).
func ParseConfig(c module.Config) (Config, []intel.List, error) {
	cfg := Config{Dir: DefaultDir, ReloadEvery: 5 * time.Minute}
	if c != nil {
		if err := c.Decode(&cfg); err != nil {
			return cfg, nil, err
		}
	}
	var lists []intel.List
	seen := map[string]bool{}
	for _, r := range cfg.Lists {
		l := r.List.Defaults()
		if err := l.Validate(); err != nil {
			return cfg, nil, err
		}
		if seen[l.Name] {
			return cfg, nil, fmt.Errorf("intel list %s is listed twice", l.Name)
		}
		seen[l.Name] = true
		lists = append(lists, l)
	}
	return cfg, lists, nil
}

// Enricher implements module.Enricher and module.Runner.
type Enricher struct {
	cfg   Config
	lists []intel.List
	set   atomic.Pointer[intel.Set]
	// status is every configured list's state at the last reload, including
	// lists that are not in use, for the daemon's health.
	status atomic.Pointer[[]intel.ListStatus]
	log    *slog.Logger
	clock  clock.Clock
}

func (e *Enricher) Provision(_ context.Context, d module.Deps, c module.Config) error {
	cfg, lists, err := ParseConfig(c)
	if err != nil {
		return err
	}
	if len(lists) == 0 {
		return fmt.Errorf("enricher.iplist: no lists configured (built-in: %s)", builtinNames())
	}
	e.cfg, e.lists, e.log, e.clock = cfg, lists, d.Log, d.Clock
	if e.log == nil {
		e.log = slog.Default()
	}
	if e.clock == nil {
		e.clock = clock.Real{}
	}
	e.reload()
	return nil
}

// IntelSources implements intel.Provider: the lists `warden intel update`
// downloads for this block.
func (e *Enricher) IntelSources(c module.Config) ([]intel.Source, error) {
	cfg, lists, err := ParseConfig(c)
	if err != nil {
		return nil, err
	}
	return intel.ListSources(cfg.Dir, lists), nil
}

var _ intel.Provider = (*Enricher)(nil)

// Feeds returns the lists marked block_set and where they are stored, for the
// engine's feed sets (ADR 0007).
func (e *Enricher) Feeds() (dir string, lists []intel.List) {
	for _, l := range e.lists {
		if l.BlockSet {
			lists = append(lists, l)
		}
	}
	return e.cfg.Dir, lists
}

func builtinNames() string {
	var n []string
	for _, l := range intel.Builtin {
		n = append(n, l.Name)
	}
	return strings.Join(n, ", ")
}

// reload loads changed lists; the last good copy of each stays on error.
func (e *Enricher) reload() bool {
	prev := e.set.Load()
	set, status, err := intel.Load(e.cfg.Dir, e.lists, e.clock.Now(), prev)
	if err != nil {
		e.log.Warn("intel: some lists did not load", "err", err)
	}
	changed := prev == nil
	for _, st := range status {
		if st.Problem != "" {
			if prev == nil {
				e.log.Warn("intel: list not in use", "list", st.Name, "why", st.Problem)
			}
			continue
		}
		if prev == nil || !sameStatus(prev, st) {
			changed = true
		}
	}
	if len(set.Status()) != len(prev.Status()) {
		changed = true
	}
	e.set.Store(set)
	e.status.Store(&status)
	if changed {
		e.log.Info("intel: lists loaded", "lists", len(set.Status()))
	}
	return changed
}

func sameStatus(s *intel.Set, st intel.ListStatus) bool {
	for _, o := range s.Status() {
		if o.Name == st.Name {
			return o.Updated.Equal(st.Updated) && o.Prefixes == st.Prefixes
		}
	}
	return false
}

// Enrich implements module.Enricher.
func (e *Enricher) Enrich(ev *model.Event) {
	a := ev.SrcIP
	if !a.IsValid() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsMulticast() {
		return
	}
	hit, ok := e.set.Load().Lookup(a)
	if !ok {
		return
	}
	if ev.Fields == nil {
		ev.Fields = map[string]string{}
	}
	if len(hit.Lists) > 0 {
		ev.Fields["intel.lists"] = strings.Join(hit.Lists, ",")
		ev.Fields["intel.confidence"] = strconv.Itoa(hit.Confidence)
		ev.Fields["intel.count"] = strconv.Itoa(hit.Count)
	}
	if len(hit.Anon) > 0 {
		ev.Fields["net.anon"] = strings.Join(hit.Anon, ",")
	}
}

// Run implements module.Runner: it picks up lists that `warden intel update`
// replaced, and drops lists that grew older than their max_age.
func (e *Enricher) Run(ctx context.Context) error {
	if e.cfg.ReloadEvery <= 0 {
		return nil
	}
	t := time.NewTicker(e.cfg.ReloadEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			e.reload()
		}
	}
}

// Status reports the lists in use.
func (e *Enricher) Status() []intel.ListStatus { return e.set.Load().Status() }

// ExplainAddr reports the lists in use that contain a, with the download
// time of each copy (core's intel check).
func (e *Enricher) ExplainAddr(a netip.Addr) []intel.ListHit { return e.set.Load().Explain(a) }

// ListStatuses reports every configured list at the last reload, including
// lists that are missing, expired or broken (core's intel health).
func (e *Enricher) ListStatuses() []intel.ListStatus {
	if p := e.status.Load(); p != nil {
		return *p
	}
	return nil
}
