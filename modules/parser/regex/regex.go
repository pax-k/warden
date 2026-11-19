// Package regex is parser.regex: log lines matched by named-capture regular
// expressions from config and mapped onto events. Captures named src_ip,
// user and time fill those event fields; every other capture becomes a field.
package regex

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/pax-k/warden/modules/parser/internal/mapping"
	"github.com/pax-k/warden/modules/parser/internal/syslog"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("parser.regex", func() module.Module { return &Parser{} })
	module.DeclareSends("parser.regex", module.SendsNothing, "")
}

// maxPatterns bounds one instance's pattern list.
const maxPatterns = 256

// Pattern is one line shape. The first pattern that matches wins.
type Pattern struct {
	Name  string `yaml:"name"`
	Match string `yaml:"match"` // RE2 syntax, with (?P<name>…) captures
	Kind  string `yaml:"kind"`
	// TimeLayout parses the "time" capture: a Go layout, or rfc3339 (the
	// default), unix, unix_ms, unix_us, unix_ns, common.
	TimeLayout string `yaml:"time_layout"`
	// Fields are set on every event of this pattern (service: myapp).
	Fields map[string]string `yaml:"fields"`
}

type config struct {
	mapping.Route `yaml:",inline"`
	// Syslog strips a syslog header ("Nov 18 10:00:01 host app[1]: ") from
	// file lines first; its time is used when no time is captured. With
	// idents set, the header's program name must be one of them.
	Syslog   bool      `yaml:"syslog"`
	Patterns []Pattern `yaml:"patterns"`
}

type compiled struct {
	Pattern
	re     *regexp.Regexp
	names  []string
	needIP bool
}

// Parser is parser.regex.
type Parser struct {
	cfg   config
	pats  []compiled
	deps  module.Deps
	clock clock.Clock
	kinds []string
}

func (p *Parser) Provision(_ context.Context, d module.Deps, c module.Config) error {
	var cfg config
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	p.deps, p.clock = d, d.Clock
	if p.clock == nil {
		p.clock = clock.Real{}
	}
	pats, err := compile(cfg)
	if err != nil {
		return fmt.Errorf("parser.regex: %w", err)
	}
	p.cfg, p.pats = cfg, pats
	seen := map[string]bool{}
	for _, cp := range pats {
		if !seen[cp.Kind] {
			seen[cp.Kind] = true
			p.kinds = append(p.kinds, cp.Kind)
		}
	}
	return nil
}

func compile(cfg config) ([]compiled, error) {
	if cfg.Route.Empty() {
		if len(cfg.Patterns) > 0 {
			return nil, errors.New("patterns need tags or idents to route records")
		}
		return nil, nil // unconfigured (fixture runs provision every parser): accepts nothing
	}
	if len(cfg.Patterns) == 0 {
		return nil, errors.New("patterns: at least one is required")
	}
	if len(cfg.Patterns) > maxPatterns {
		return nil, fmt.Errorf("patterns: at most %d", maxPatterns)
	}
	out := make([]compiled, 0, len(cfg.Patterns))
	for i, pt := range cfg.Patterns {
		name := pt.Name
		if name == "" {
			name = fmt.Sprintf("#%d", i+1)
		}
		re, err := regexp.Compile(pt.Match)
		if err != nil || pt.Match == "" {
			return nil, fmt.Errorf("pattern %s: match: %v", name, err)
		}
		if err := mapping.CheckKind(pt.Kind); err != nil {
			return nil, fmt.Errorf("pattern %s: %w", name, err)
		}
		if err := mapping.CheckTimeLayout(pt.TimeLayout); err != nil {
			return nil, fmt.Errorf("pattern %s: %w", name, err)
		}
		names := re.SubexpNames()
		captured := map[string]bool{}
		for _, n := range names[1:] {
			if n == "" {
				continue
			}
			if err := mapping.CheckField(n, true); err != nil {
				return nil, fmt.Errorf("pattern %s: capture %w", name, err)
			}
			captured[n] = true
		}
		if len(captured)+len(pt.Fields) > mapping.MaxFields {
			return nil, fmt.Errorf("pattern %s: at most %d fields", name, mapping.MaxFields)
		}
		for k := range pt.Fields {
			if err := mapping.CheckField(k, false); err != nil {
				return nil, fmt.Errorf("pattern %s: fields: %w", name, err)
			}
			if captured[k] {
				return nil, fmt.Errorf("pattern %s: field %q is both captured and static", name, k)
			}
		}
		needIP := strings.HasPrefix(pt.Kind, "auth.") || pt.Kind == model.KindHTTPRequest
		if needIP && !captured[mapping.SrcIP] {
			return nil, fmt.Errorf("pattern %s: kind %s needs a (?P<src_ip>…) capture", name, pt.Kind)
		}
		pt.Name = name
		out = append(out, compiled{Pattern: pt, re: re, names: names, needIP: needIP})
	}
	return out, nil
}

// Accepts implements module.Parser.
func (p *Parser) Accepts(r *model.RawRecord) bool { return len(p.pats) > 0 && p.cfg.Route.Accepts(r) }

// Emits implements module.KindEmitter.
func (p *Parser) Emits() []string { return p.kinds }

func (p *Parser) count(reason string) {
	p.deps.Add(`warden_parser_dropped_total{parser="`+p.name()+`",reason="`+reason+`"}`, 1)
}

func (p *Parser) name() string {
	if p.deps.Name != "" {
		return p.deps.Name
	}
	return "parser.regex"
}

// Parse implements module.Parser.
func (p *Parser) Parse(r *model.RawRecord) ([]model.Event, error) {
	// The pipeline offers untagged records to every parser without asking
	// Accepts, so routing is checked here too: a line from another program
	// must never match these patterns.
	if !p.Accepts(r) {
		return nil, nil
	}
	if len(r.Line) > mapping.MaxLine {
		p.count("too_long")
		return nil, nil
	}
	if !p.cfg.Route.Trusted(r) {
		p.count("untrusted")
		return nil, nil
	}
	msg, rec := r.Line, *r
	if p.cfg.Syslog && r.Meta["ident"] == "" {
		h, m, ok := syslog.Parse(r.Line, p.clock.Now())
		if !ok || (len(p.cfg.Idents) > 0 && !contains(p.cfg.Idents, h.Ident)) {
			return nil, nil
		}
		msg, rec.Time = m, h.Time
	}
	for i := range p.pats {
		cp := &p.pats[i]
		m := cp.re.FindStringSubmatch(msg)
		if m == nil {
			continue
		}
		v := mapping.Values{Fields: map[string]string{}}
		for j, n := range cp.names {
			if j == 0 || n == "" || m[j] == "" {
				continue
			}
			switch n {
			case mapping.SrcIP:
				v.SrcIP = m[j]
			case mapping.User:
				v.User = m[j]
			case mapping.Time:
				v.Time = m[j]
			default:
				v.Fields[n] = m[j]
			}
		}
		ev, problem := mapping.Event(&rec, cp.Kind, cp.TimeLayout, v, cp.Fields, cp.needIP, p.clock)
		if problem != "" {
			p.count(string(problem))
			return nil, nil
		}
		return []model.Event{ev}, nil
	}
	return nil, nil
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
