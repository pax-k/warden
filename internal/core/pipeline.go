package core

import (
	"context"
	"errors"
	"net/netip"
	"sort"
	"strings"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// Pipeline is the stateless-to-the-caller part of the hot path: parsers,
// enrichers and detectors (parse → enrich → detect). The engine and
// `warden rules test` share it.
type Pipeline struct {
	parsers   []namedParser
	enrichers []namedEnricher
	detectors []namedDetector
}

type namedEnricher struct {
	name string
	e    module.Enricher
}

// NewPipeline provisions the configured parsers and detectors.
func NewPipeline(ctx context.Context, cfg *config.Config, deps module.Deps) (*Pipeline, error) {
	p := &Pipeline{}
	var errs []error
	for _, s := range cfg.Parsers {
		m, err := Provision[module.Parser](ctx, s, deps)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		p.parsers = append(p.parsers, namedParser{s.DisplayName(), m})
	}
	for _, s := range cfg.Enrichers {
		en, err := Provision[module.Enricher](ctx, s, deps)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		p.enrichers = append(p.enrichers, namedEnricher{s.DisplayName(), en})
	}
	for _, s := range cfg.Detectors {
		d, err := Provision[module.Detector](ctx, s, deps)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		p.detectors = append(p.detectors, namedDetector{s.DisplayName(), d})
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	if len(p.parsers) == 0 {
		return nil, errors.New("core: no parsers configured")
	}
	return p, nil
}

// Parse routes a record to the parsers that accept it (by tag or journald
// identifier). Untagged records try every parser. It returns the events, the
// name of the parser that produced them, and the number of parse errors.
func (p *Pipeline) Parse(r *model.RawRecord) ([]model.Event, string, int) {
	tried, errs := false, 0
	for _, np := range p.parsers {
		if !np.p.Accepts(r) {
			continue
		}
		tried = true
		evs, err := np.p.Parse(r)
		if err != nil {
			errs++
			continue
		}
		if len(evs) > 0 {
			return evs, np.name, errs
		}
	}
	if tried || r.Tag != "" {
		return nil, "", errs
	}
	for _, np := range p.parsers {
		if evs, err := np.p.Parse(r); err == nil && len(evs) > 0 {
			return evs, np.name, errs
		}
	}
	return nil, "", errs
}

// Routed reports whether any parser accepts the record.
func (p *Pipeline) Routed(r *model.RawRecord) bool {
	for _, np := range p.parsers {
		if np.p.Accepts(r) {
			return true
		}
	}
	return false
}

// Enrich runs every enricher on one event, in config order.
func (p *Pipeline) Enrich(ev *model.Event) {
	for _, en := range p.enrichers {
		en.e.Enrich(ev)
	}
}

// Runners returns the pipeline modules that have background work.
func (p *Pipeline) Runners() map[string]module.Runner {
	out := map[string]module.Runner{}
	for _, en := range p.enrichers {
		if r, ok := en.e.(module.Runner); ok {
			out[en.name] = r
		}
	}
	for _, d := range p.detectors {
		if r, ok := d.d.(module.Runner); ok {
			out[d.name] = r
		}
	}
	return out
}

// Detect runs every detector on one event.
func (p *Pipeline) Detect(ev *model.Event) []model.Signal {
	var out []model.Signal
	for _, d := range p.detectors {
		out = append(out, d.d.Observe(ev)...)
	}
	return out
}

// Rules lists the rules of every detector that can describe them.
func (p *Pipeline) Rules() []module.RuleInfo {
	var out []module.RuleInfo
	for _, d := range p.detectors {
		rl, ok := d.d.(module.RuleLister)
		if !ok {
			continue
		}
		for _, r := range rl.Rules() {
			r.Detector = d.name
			out = append(out, r)
		}
	}
	return out
}

// BenignLookup is implemented by enrichers that know benign networks
// (enricher.warninglist).
type BenignLookup interface {
	Benign(addr netip.Addr) []string
}

// CVELookup is implemented by enrichers that know CVE exploitation data
// (enricher.cve).
type CVELookup interface {
	CVEFact(id string) (model.CVEFact, bool)
}

// CVEFacts returns what is known about the given CVE ids, KEV entries first,
// then by EPSS; unknown ids are left out.
func (p *Pipeline) CVEFacts(ids []string) []model.CVEFact {
	if p == nil || len(ids) == 0 {
		return nil
	}
	var out []model.CVEFact
	seen := map[string]bool{}
	for _, en := range p.enrichers {
		l, ok := en.e.(CVELookup)
		if !ok {
			continue
		}
		for _, id := range ids {
			if seen[id] {
				continue
			}
			if f, ok := l.CVEFact(id); ok {
				seen[id] = true
				out = append(out, f)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].KEV != out[j].KEV {
			return out[i].KEV
		}
		return out[i].EPSS > out[j].EPSS
	})
	return out
}

// EdgeLookup is implemented by enrichers that know CDN/WAF edges
// (enricher.cdncheck).
type EdgeLookup interface {
	Edge(addr netip.Addr) string
}

// Edge returns "kind:provider" when addr is a CDN or WAF edge.
func (p *Pipeline) Edge(addr netip.Addr) string {
	if p == nil {
		return ""
	}
	for _, en := range p.enrichers {
		if l, ok := en.e.(EdgeLookup); ok {
			if s := l.Edge(addr); s != "" {
				return s
			}
		}
	}
	return ""
}

// EdgeStats is implemented by enrichers that count how much web traffic
// arrives through CDN or WAF edges.
type EdgeStats interface {
	EdgeShare() (share float64, provider string, total int)
}

func (p *Pipeline) edgeStats() EdgeStats {
	if p == nil {
		return nil
	}
	for _, en := range p.enrichers {
		if s, ok := en.e.(EdgeStats); ok {
			return s
		}
	}
	return nil
}

// intelLists returns the enricher that reports IP list states, if any.
func (p *Pipeline) intelLists() IntelLists {
	if p == nil {
		return nil
	}
	for _, en := range p.enrichers {
		if s, ok := en.e.(IntelLists); ok {
			return s
		}
	}
	return nil
}

// Benign returns the warninglists addr is on, from every enricher that knows.
func (p *Pipeline) Benign(addr netip.Addr) string {
	if p == nil {
		return ""
	}
	var names []string
	for _, en := range p.enrichers {
		if b, ok := en.e.(BenignLookup); ok {
			names = append(names, b.Benign(addr)...)
		}
	}
	return strings.Join(names, ",")
}
