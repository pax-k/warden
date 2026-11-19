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

func init() {
	module.Register("detector.pathprobe", func() module.Module { return &Detector{} })
	module.DeclareSends("detector.pathprobe", module.SendsNothing, "")
}

// Pattern is a case-insensitive substring of the normalized path or raw URI.
type Pattern struct {
	Contains string `yaml:"contains"`
	Weight   int    `yaml:"weight"`
	// CVE and Ref name what the path probes for (packs generated from
	// Nuclei templates: CVE ids and template ids). A CVE pattern answered
	// with 2xx also raises <pack>-cve-probe-answered.
	CVE []string `yaml:"cve,omitempty"`
	Ref []string `yaml:"ref,omitempty"`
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
	// Kind is the event kind scored (default http.req).
	Kind string `yaml:"kind"`
	// Fields names the event fields read: path (normalized, also decides
	// "answered" for CVE patterns), uri (the raw target) and status.
	Fields Fields `yaml:"fields"`
	// Key is the event field the score is kept per (default src_ip). A
	// block_ip is proposed only when the key is src_ip.
	Key string `yaml:"key"`
	// Labels replace the default ones (confidence 2, spoofable 0, T1595.003).
	Labels *model.Labels `yaml:"labels"`
}

// Fields names the event fields pathprobe reads.
type Fields struct {
	Path   string `yaml:"path"`
	URI    string `yaml:"uri"`
	Status string `yaml:"status"`
}

func (c *config) defaults() {
	if c.Kind == "" {
		c.Kind = model.KindHTTPRequest
	}
	if c.Fields.Path == "" {
		c.Fields.Path = model.FieldPath
	}
	if c.Fields.URI == "" {
		c.Fields.URI = model.FieldURI
	}
	if c.Fields.Status == "" {
		c.Fields.Status = model.FieldStatus
	}
	if c.Key == "" {
		c.Key = "src_ip"
	}
}

type Detector struct {
	cfg      config
	ruleID   string
	win      *window.Windows
	match    *matcher
	hasCVE   bool
	labels   *model.Labels
	answered map[string]time.Time // key|pattern -> last cve-probe-answered signal
	// lastSweep and onShed bound the answered map (see answeredSignal).
	lastSweep time.Time
	onShed    func()
}

// maxAnswered caps the answered map: keys are attacker-chosen (source and
// pattern), so many sources probing a site that answers 2xx must not grow it
// without bound. Past the cap new pairs are shed and counted.
const maxAnswered = 50_000

// CountShed reports keys the detector refuses at its caps as
// warden_detector_keys_shed_total{rule=...}.
func (d *Detector) CountShed(deps module.Deps) {
	name := `warden_detector_keys_shed_total{rule="` + d.ruleID + `"}`
	d.onShed = func() { deps.Add(name, 1) }
	d.win.OnShed = d.onShed
}

// AnsweredRuleID is the rule id of the signal for a CVE probe answered 2xx.
func AnsweredRuleID(ruleID string) string {
	return strings.TrimSuffix(ruleID, "-path-probe") + "-cve-probe-answered"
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
	// Kind, Fields, Key and Labels as in the module config; zero values take
	// the defaults (http.req, path/uri/status, src_ip, the probe labels).
	Kind   string
	Fields Fields
	Key    string
	Labels *model.Labels
}

// New builds a path-probe detector for the given patterns under its own rule
// id (used for rule packs). Zero options take the defaults (threshold 3,
// window 10m, severity medium).
func New(ruleID string, patterns []Pattern, o Options) (*Detector, error) {
	if ruleID == "" || len(patterns) == 0 {
		return nil, fmt.Errorf("pathprobe: rule id and patterns are required")
	}
	cfg := config{Patterns: append([]Pattern{}, patterns...), Threshold: o.Threshold, Window: o.Window,
		Severity: o.Severity, BlockTTL: o.BlockTTL, NoPropose: o.NoPropose,
		Kind: o.Kind, Fields: o.Fields, Key: o.Key, Labels: o.Labels}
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

func (d *Detector) Provision(_ context.Context, deps module.Deps, c module.Config) error {
	cfg := config{Threshold: 3, Window: 10 * time.Minute, Severity: model.SevMedium}
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	if len(cfg.Patterns) == 0 {
		cfg.Patterns = append([]Pattern{}, DefaultPatterns...)
	}
	cfg.Patterns = append(cfg.Patterns, cfg.ExtraPatterns...)
	d.ruleID = RuleID
	if err := d.setup(cfg); err != nil {
		return err
	}
	d.CountShed(deps)
	return nil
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
	cfg.defaults()
	if !model.KnownKind(cfg.Kind) {
		return fmt.Errorf("pathprobe: kind %q is not a declared event kind", cfg.Kind)
	}
	if l := cfg.Labels; l != nil {
		if l.Confidence < 0 || l.Confidence > 3 || l.Spoofable < 0 || l.Spoofable > 3 {
			return fmt.Errorf("pathprobe: labels confidence and spoofable must be 0-3")
		}
		d.labels = l
	} else {
		d.labels = probeLabels
	}
	d.cfg = cfg
	d.win = window.New(cfg.Window, 0, cfg.Threshold)
	keys := make([]string, len(cfg.Patterns))
	for i, p := range cfg.Patterns {
		keys[i] = p.Contains
		if len(p.CVE) > 0 {
			d.hasCVE = true
		}
	}
	d.match = newMatcher(keys)
	d.answered = map[string]time.Time{}
	return nil
}

func (d *Detector) Observe(e *model.Event) []model.Signal {
	if e.Kind != d.cfg.Kind {
		return nil
	}
	key := e.Field(d.cfg.Key)
	if key == "" {
		return nil
	}
	weight, hit := 0, ""
	var cves []string
	var cveHit string // longest CVE pattern found in the path itself
	seen := map[int]bool{}
	visit := func(inPath bool) func(int) {
		return func(i int) {
			pat := &d.cfg.Patterns[i]
			if len(pat.CVE) > 0 && inPath && len(pat.Contains) > len(cveHit) {
				cveHit = pat.Contains
			}
			if seen[i] {
				return
			}
			seen[i] = true
			if pat.Weight > weight || (pat.Weight == weight && pat.Contains > hit) {
				weight, hit = pat.Weight, pat.Contains
			}
			cves = append(cves, pat.CVE...)
		}
	}
	d.match.find(strings.ToLower(e.Fields[d.cfg.Fields.Path]), visit(true))
	d.match.find(strings.ToLower(e.Fields[d.cfg.Fields.URI]), visit(false))
	if weight == 0 {
		return nil
	}
	var out []model.Signal
	labels := d.labels
	status := e.Fields[d.cfg.Fields.Status]
	if len(cves) > 0 {
		l := *d.labels
		l.CVE = (&model.Labels{}).Merge(&model.Labels{CVE: cves}).CVE
		labels = &l
		// Answered only counts for the path itself: a payload in the query
		// string of a page that exists says nothing about the software.
		if cveHit != "" && succeeded(status) {
			out = append(out, d.answeredSignal(e, key, status, cveHit, labels)...)
		}
	}
	// Weight-1 patterns name software a site may really run (/wp-login.php,
	// /wp-admin, /xmlrpc.php, /cgi-bin/…). On a site that runs it they are
	// ordinary requests, so they count only when the server answered with an
	// error (it is not there) or the status is unknown. A WordPress user
	// loading the login page and its assets is not a probe.
	if weight == 1 && answered(status) {
		return nil
	}
	score := d.win.Add(key, e.Time, hit, weight, e.ID, false)
	if score < d.cfg.Threshold {
		return out
	}
	ids, ok := d.win.Fire(key, e.Time)
	if !ok {
		return out
	}
	s := model.Signal{
		ID:       model.NewID(e.Time),
		Time:     e.Time,
		RuleID:   d.ruleID,
		Severity: d.cfg.Severity,
		Key:      d.cfg.Key + ":" + key,
		Summary:  fmt.Sprintf("%s: probe score %d from %s within %s (last match %q)", d.ruleID, score, key, d.cfg.Window, hit),
		EventIDs: ids,
		Labels:   labels,
	}
	if d.proposes() {
		s.Proposes = []model.Proposal{{Kind: model.ActBlockIP, Target: key, TTL: d.cfg.BlockTTL, Reason: s.Summary, By: "rule:" + d.ruleID, Labels: labels}}
	}
	return append(out, s)
}

// answeredSignal: a CVE probe the server answered with 2xx means the host may
// run the vulnerable software, so the operator should look now. Critical,
// notify only (the requester is handled by the path-probe score). At most
// once per source and pattern per window.
func (d *Detector) answeredSignal(e *model.Event, key, status, pattern string, labels *model.Labels) []model.Signal {
	k := key + "|" + pattern
	if last, ok := d.answered[k]; ok && e.Time.Sub(last) < d.cfg.Window {
		return nil
	}
	// Sweep once the map is large, at most once per window/16: sweeping on
	// every call while every entry is live only burns the hot path.
	if len(d.answered) > 10000 && (d.lastSweep.IsZero() || e.Time.Sub(d.lastSweep) >= max(d.cfg.Window/16, time.Second)) {
		d.lastSweep = e.Time
		for kk, t := range d.answered {
			if e.Time.Sub(t) >= d.cfg.Window {
				delete(d.answered, kk)
			}
		}
	}
	if _, ok := d.answered[k]; !ok && len(d.answered) >= maxAnswered {
		if d.onShed != nil {
			d.onShed()
		}
		return nil
	}
	d.answered[k] = e.Time
	rid := AnsweredRuleID(d.ruleID)
	return []model.Signal{{
		ID:       model.NewID(e.Time),
		Time:     e.Time,
		RuleID:   rid,
		Severity: model.SevCritical,
		Key:      d.cfg.Key + ":" + key,
		Summary:  fmt.Sprintf("%s: %s answered %s to a probe for %s (%q)", rid, key, status, strings.Join(labels.CVE, ", "), pattern),
		EventIDs: []string{e.ID},
		Labels:   labels,
	}}
}

// Rules implements module.RuleLister.
func (d *Detector) Rules() []module.RuleInfo {
	info := module.RuleInfo{
		ID: d.ruleID, Severity: d.cfg.Severity,
		Description: "Requests for paths that only scanners ask for (.env, .git, traversal, …, and software the site does not run)",
		Summary:     fmt.Sprintf("probe score %d per %s within %s (%d patterns)", d.cfg.Threshold, d.cfg.Key, d.cfg.Window, len(d.cfg.Patterns)),
	}
	if d.proposes() {
		info.Proposes = model.ActBlockIP
	}
	out := []module.RuleInfo{info}
	if d.hasCVE {
		out = append(out, module.RuleInfo{
			ID: AnsweredRuleID(d.ruleID), Severity: model.SevCritical,
			Description: "A probe for a known CVE path that the server answered 2xx: the host may run the vulnerable software",
			Summary:     "CVE path-probe pattern and status 2xx, per " + d.cfg.Key + " and pattern within " + d.cfg.Window.String(),
		})
	}
	return out
}

// proposes reports whether fires propose a block: only for addresses.
func (d *Detector) proposes() bool { return !d.cfg.NoPropose && d.cfg.Key == "src_ip" }

// answered reports whether an HTTP status means the resource exists (2xx, 3xx).
func answered(status string) bool {
	return len(status) == 3 && (status[0] == '2' || status[0] == '3')
}

// succeeded reports a 2xx status. Only that counts as a CVE probe answered:
// many sites redirect every unknown path (to HTTPS, a login page or an SPA
// shell), so a 3xx says nothing about the vulnerable software being there.
func succeeded(status string) bool {
	return len(status) == 3 && status[0] == '2'
}

// probeLabels: asking for paths only scanners know is a strong signal, and the
// request completed a TCP handshake, so the address is not forged.
var probeLabels = &model.Labels{Confidence: 2, Spoofable: 0, Attack: []string{"T1595.003"}, AttackVersion: "v19"}
