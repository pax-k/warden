package core

import (
	"context"
	"errors"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// Pipeline is the stateless-to-the-caller part of the hot path: parsers and
// detectors. The engine and `warden rules test` share it.
type Pipeline struct {
	parsers   []namedParser
	detectors []namedDetector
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
