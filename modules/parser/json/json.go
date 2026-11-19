// Package json is parser.json: one JSON object per line (Caddy, Traefik,
// Docker, application logs) mapped onto events by paths from config.
package json

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/pax-k/warden/modules/parser/internal/mapping"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("parser.json", func() module.Module { return &Parser{} })
	module.DeclareSends("parser.json", module.SendsNothing, "")
}

// maxDepth bounds how deep a path may reach.
const maxDepth = 16

type config struct {
	mapping.Route `yaml:",inline"`
	Kind          string `yaml:"kind"`
	// SrcIP, User and Time are paths ("request.remote_ip").
	SrcIP string `yaml:"src_ip"`
	User  string `yaml:"user"`
	Time  string `yaml:"time"`
	// TimeFormat parses Time: a Go layout, or rfc3339 (the default), unix,
	// unix_ms, unix_us, unix_ns, common.
	TimeFormat string `yaml:"time_format"`
	// Fields maps an event field name to a path.
	Fields map[string]string `yaml:"fields"`
	// Static fields are set on every event.
	Static map[string]string `yaml:"static"`
	// Match keeps only objects whose path has this value (logger: http.log.access).
	Match map[string]string `yaml:"match"`
}

type path []string

func splitPath(s string) (path, error) {
	if s == "" {
		return nil, nil
	}
	p := strings.Split(s, ".")
	if len(p) > maxDepth {
		return nil, fmt.Errorf("path %q is deeper than %d", s, maxDepth)
	}
	for _, seg := range p {
		if seg == "" {
			return nil, fmt.Errorf("path %q has an empty segment", s)
		}
	}
	return p, nil
}

// Parser is parser.json.
type Parser struct {
	cfg           config
	srcIP, user   path
	tm            path
	fields        map[string]path
	match         map[string]path
	needIP, ready bool
	deps          module.Deps
	clock         clock.Clock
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
	if err := p.setup(cfg); err != nil {
		return fmt.Errorf("parser.json: %w", err)
	}
	return nil
}

func (p *Parser) setup(cfg config) error {
	if cfg.Route.Empty() {
		if cfg.Kind != "" {
			return errors.New("kind needs tags or idents to route records")
		}
		return nil // unconfigured: accepts nothing
	}
	if err := mapping.CheckKind(cfg.Kind); err != nil {
		return err
	}
	if err := mapping.CheckTimeLayout(cfg.TimeFormat); err != nil {
		return err
	}
	if len(cfg.Fields)+len(cfg.Static) > mapping.MaxFields {
		return fmt.Errorf("at most %d fields", mapping.MaxFields)
	}
	var err error
	if p.srcIP, err = splitPath(cfg.SrcIP); err != nil {
		return fmt.Errorf("src_ip: %w", err)
	}
	if p.user, err = splitPath(cfg.User); err != nil {
		return fmt.Errorf("user: %w", err)
	}
	if p.tm, err = splitPath(cfg.Time); err != nil {
		return fmt.Errorf("time: %w", err)
	}
	p.fields = map[string]path{}
	for name, ps := range cfg.Fields {
		if err := mapping.CheckField(name, false); err != nil {
			return fmt.Errorf("fields: %w", err)
		}
		if _, static := cfg.Static[name]; static {
			return fmt.Errorf("field %q is both mapped and static", name)
		}
		if p.fields[name], err = splitPath(ps); err != nil || ps == "" {
			return fmt.Errorf("fields.%s: %v", name, err)
		}
	}
	for name := range cfg.Static {
		if err := mapping.CheckField(name, false); err != nil {
			return fmt.Errorf("static: %w", err)
		}
	}
	p.match = map[string]path{}
	for ps := range cfg.Match {
		if p.match[ps], err = splitPath(ps); err != nil {
			return fmt.Errorf("match: %w", err)
		}
	}
	p.needIP = strings.HasPrefix(cfg.Kind, "auth.") || cfg.Kind == model.KindHTTPRequest
	if p.needIP && p.srcIP == nil {
		return fmt.Errorf("kind %s needs src_ip", cfg.Kind)
	}
	p.cfg, p.ready = cfg, true
	return nil
}

// Accepts implements module.Parser.
func (p *Parser) Accepts(r *model.RawRecord) bool { return p.ready && p.cfg.Route.Accepts(r) }

// Emits implements module.KindEmitter.
func (p *Parser) Emits() []string {
	if !p.ready {
		return nil
	}
	return []string{p.cfg.Kind}
}

func (p *Parser) count(reason string) {
	name := p.deps.Name
	if name == "" {
		name = "parser.json"
	}
	p.deps.Add(`warden_parser_dropped_total{parser="`+name+`",reason="`+reason+`"}`, 1)
}

// Parse implements module.Parser.
func (p *Parser) Parse(r *model.RawRecord) ([]model.Event, error) {
	// Untagged records reach every parser without Accepts (the pipeline's
	// fallback), so routing is checked here too.
	if !p.Accepts(r) {
		return nil, nil
	}
	line := strings.TrimSpace(r.Line)
	if line == "" || line[0] != '{' {
		return nil, nil
	}
	if len(line) > mapping.MaxLine {
		p.count("too_long")
		return nil, nil
	}
	if !p.cfg.Route.Trusted(r) {
		p.count("untrusted")
		return nil, nil
	}
	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		p.count("bad_json")
		return nil, nil
	}
	for ps, pth := range p.match {
		if v, ok := lookup(obj, pth); !ok || v != p.cfg.Match[ps] {
			return nil, nil
		}
	}
	v := mapping.Values{Fields: map[string]string{}}
	v.SrcIP, _ = lookup(obj, p.srcIP)
	v.User, _ = lookup(obj, p.user)
	v.Time, _ = lookup(obj, p.tm)
	for name, pth := range p.fields {
		if s, ok := lookup(obj, pth); ok {
			v.Fields[name] = s
		}
	}
	ev, problem := mapping.Event(r, p.cfg.Kind, p.cfg.TimeFormat, v, p.cfg.Static, p.needIP, p.clock)
	if problem != "" {
		p.count(string(problem))
		return nil, nil
	}
	return []model.Event{ev}, nil
}

// lookup follows a path through objects and arrays (a numeric segment
// indexes an array; an array reached at the end of the path gives its first
// element) and renders a scalar as a string. Objects, empty arrays and
// nulls give no value.
func lookup(v any, p path) (string, bool) {
	if p == nil {
		return "", false
	}
	for _, seg := range p {
		switch x := v.(type) {
		case map[string]any:
			v = x[seg]
		case []any:
			i, err := strconv.Atoi(seg)
			if err != nil || i < 0 || i >= len(x) {
				return "", false
			}
			v = x[i]
		default:
			return "", false
		}
	}
	if a, ok := v.([]any); ok {
		if len(a) == 0 {
			return "", false
		}
		v = a[0]
	}
	switch x := v.(type) {
	case string:
		return x, true
	case json.Number:
		return x.String(), true
	case bool:
		return strconv.FormatBool(x), true
	}
	return "", false
}
