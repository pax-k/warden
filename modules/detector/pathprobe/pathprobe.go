// Package pathprobe scores HTTP requests for well-known scanner and exploit
// paths and fires when a client's score crosses a threshold.
package pathprobe

import (
	"context"
	_ "embed"
	"fmt"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/modules/detector/internal/window"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() { module.Register("detector.pathprobe", func() module.Module { return &Detector{} }) }

// Pattern is a case-insensitive substring of the normalized path or raw URI.
type Pattern struct {
	Contains string `yaml:"contains"`
	Weight   int    `yaml:"weight"`
}

// PackYAML is the built-in "pathprobe-defaults" rule pack DefaultPatterns come from.
//
//go:embed pack.yaml
var PackYAML []byte

// DefaultPatterns cover common scanners (read from PackYAML). Weight 3+ means
// "one hit is enough" with the default threshold.
var DefaultPatterns = mustLoadDefaults()

func mustLoadDefaults() []Pattern {
	var p struct {
		Patterns []Pattern `yaml:"pathprobe"`
	}
	if err := yaml.Unmarshal(PackYAML, &p); err != nil || len(p.Patterns) == 0 {
		panic(fmt.Sprintf("pathprobe: built-in pack is invalid: %v", err))
	}
	return p.Patterns
}

type config struct {
	Patterns      []Pattern      `yaml:"patterns"`       // replaces defaults if set
	ExtraPatterns []Pattern      `yaml:"extra_patterns"` // added to defaults
	Threshold     int            `yaml:"threshold"`
	Window        time.Duration  `yaml:"window"`
	Severity      model.Severity `yaml:"severity"`
	BlockTTL      time.Duration  `yaml:"block_ttl"`
	NoPropose     bool           `yaml:"no_propose"`
}

type Detector struct {
	cfg    config
	ruleID string
	win    *window.Windows
}

// RuleID is the rule id of the configured detector.pathprobe.
const RuleID = "http-path-probe"

// Options configure a detector built with New.
type Options struct {
	Threshold int
	Window    time.Duration
	Severity  model.Severity
	BlockTTL  time.Duration
	NoPropose bool
}

// New builds a path-probe detector for the given patterns under its own rule
// id (used for rule packs). Zero options take the defaults (threshold 3,
// window 10m, severity medium).
func New(ruleID string, patterns []Pattern, o Options) (*Detector, error) {
	if ruleID == "" || len(patterns) == 0 {
		return nil, fmt.Errorf("pathprobe: rule id and patterns are required")
	}
	cfg := config{Patterns: append([]Pattern{}, patterns...), Threshold: o.Threshold, Window: o.Window,
		Severity: o.Severity, BlockTTL: o.BlockTTL, NoPropose: o.NoPropose}
	if cfg.Threshold == 0 {
		cfg.Threshold = 3
	}
	if cfg.Window == 0 {
		cfg.Window = 10 * time.Minute
	}
	if cfg.Severity == 0 {
		cfg.Severity = model.SevMedium
	}
	d := &Detector{ruleID: ruleID}
	return d, d.setup(cfg)
}

// ValidatePatterns checks patterns as New and Provision would.
func ValidatePatterns(ps []Pattern) error {
	for i, p := range ps {
		if strings.TrimSpace(p.Contains) == "" {
			return fmt.Errorf("pathprobe pattern %d: contains is empty", i)
		}
		if p.Weight < 0 {
			return fmt.Errorf("pathprobe pattern %q: weight must be >= 0", p.Contains)
		}
	}
	return nil
}

func (d *Detector) Provision(_ context.Context, _ module.Deps, c module.Config) error {
	cfg := config{Threshold: 3, Window: 10 * time.Minute, Severity: model.SevMedium}
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	if len(cfg.Patterns) == 0 {
		cfg.Patterns = append([]Pattern{}, DefaultPatterns...)
	}
	cfg.Patterns = append(cfg.Patterns, cfg.ExtraPatterns...)
	d.ruleID = RuleID
	return d.setup(cfg)
}

func (d *Detector) setup(cfg config) error {
	if err := ValidatePatterns(cfg.Patterns); err != nil {
		return err
	}
	for i := range cfg.Patterns {
		cfg.Patterns[i].Contains = strings.ToLower(cfg.Patterns[i].Contains)
		if cfg.Patterns[i].Weight <= 0 {
			cfg.Patterns[i].Weight = 1
		}
	}
	if cfg.Threshold <= 0 || cfg.Window <= 0 {
		return fmt.Errorf("pathprobe: threshold and window must be > 0")
	}
	d.cfg = cfg
	d.win = window.New(cfg.Window, 0)
	return nil
}

func (d *Detector) Observe(e *model.Event) []model.Signal {
	if e.Kind != model.KindHTTPRequest || !e.SrcIP.IsValid() {
		return nil
	}
	p := e.Fields["path"]
	uri := strings.ToLower(e.Fields["uri"])
	weight, hit := 0, ""
	for _, pat := range d.cfg.Patterns {
		if strings.Contains(p, pat.Contains) || strings.Contains(uri, pat.Contains) {
			if pat.Weight > weight {
				weight, hit = pat.Weight, pat.Contains
			}
		}
	}
	if weight == 0 {
		return nil
	}
	// Weight-1 patterns name software a site may really run (/wp-login.php,
	// /wp-admin, /xmlrpc.php, /cgi-bin/…). On a site that runs it they are
	// ordinary requests, so they count only when the server answered with an
	// error (it is not there) or the status is unknown. A WordPress user
	// loading the login page and its assets is not a probe.
	if weight == 1 && answered(e.Fields["status"]) {
		return nil
	}
	key := e.SrcIP.String()
	score := d.win.Add(key, e.Time, hit, weight, e.ID, false)
	if score < d.cfg.Threshold {
		return nil
	}
	ids, ok := d.win.Fire(key, e.Time)
	if !ok {
		return nil
	}
	s := model.Signal{
		ID:       model.NewID(e.Time),
		Time:     e.Time,
		RuleID:   d.ruleID,
		Severity: d.cfg.Severity,
		Key:      "src_ip:" + key,
		Summary:  fmt.Sprintf("%s: probe score %d from %s within %s (last match %q)", d.ruleID, score, key, d.cfg.Window, hit),
		EventIDs: ids,
		Labels:   probeLabels,
	}
	if !d.cfg.NoPropose {
		s.Proposes = []model.Proposal{{Kind: model.ActBlockIP, Target: key, TTL: d.cfg.BlockTTL, Reason: s.Summary, By: "rule:" + d.ruleID, Labels: probeLabels}}
	}
	return []model.Signal{s}
}

// Rules implements module.RuleLister.
func (d *Detector) Rules() []module.RuleInfo {
	info := module.RuleInfo{
		ID: d.ruleID, Severity: d.cfg.Severity,
		Description: "Requests for paths that only scanners ask for (.env, .git, traversal, …, and software the site does not run)",
		Summary:     fmt.Sprintf("probe score %d per src_ip within %s (%d patterns)", d.cfg.Threshold, d.cfg.Window, len(d.cfg.Patterns)),
	}
	if !d.cfg.NoPropose {
		info.Proposes = model.ActBlockIP
	}
	return []module.RuleInfo{info}
}

// answered reports whether an HTTP status means the resource exists (2xx, 3xx).
func answered(status string) bool {
	return len(status) == 3 && (status[0] == '2' || status[0] == '3')
}

// probeLabels: asking for paths only scanners know is a strong signal, and the
// request completed a TCP handshake, so the address is not forged.
var probeLabels = &model.Labels{Confidence: 2, Spoofable: 0, Attack: []string{"T1595.003"}, AttackVersion: "v19"}
