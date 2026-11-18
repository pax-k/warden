// Package pathprobe scores HTTP requests for well-known scanner and exploit
// paths and fires when a client's score crosses a threshold.
package pathprobe

import (
	"context"
	"fmt"
	"strings"
	"time"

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

// DefaultPatterns cover common scanners. Weight 3+ means "one hit is enough"
// with the default threshold.
var DefaultPatterns = []Pattern{
	{"/.env", 2}, {"/.git/", 2}, {"/.aws/", 2}, {"/.ssh/", 3}, {"/.htpasswd", 2},
	{"/wp-login.php", 1}, {"/wp-admin", 1}, {"/xmlrpc.php", 1}, {"/wp-config", 2},
	{"/phpmyadmin", 1}, {"/pma/", 1}, {"/adminer", 1}, {"/phpinfo", 1},
	{"/vendor/phpunit", 3}, {"/cgi-bin/", 1}, {"/boaform", 2}, {"/hnap1", 2},
	{"/actuator/", 1}, {"/server-status", 1}, {"/.ds_store", 1}, {"/config.json", 1},
	{"../", 3}, {"..%2f", 3}, {"/etc/passwd", 3}, {"/proc/self", 3},
	{"<script", 2}, {"union select", 3}, {"${jndi:", 3}, {"/shell", 1},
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
	cfg config
	win *window.Windows
}

const RuleID = "http-path-probe"

func (d *Detector) Provision(_ context.Context, _ module.Deps, c module.Config) error {
	cfg := config{Threshold: 3, Window: 10 * time.Minute, Severity: model.SevMedium}
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	if len(cfg.Patterns) == 0 {
		cfg.Patterns = append([]Pattern{}, DefaultPatterns...)
	}
	cfg.Patterns = append(cfg.Patterns, cfg.ExtraPatterns...)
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
		RuleID:   RuleID,
		Severity: d.cfg.Severity,
		Key:      "src_ip:" + key,
		Summary:  fmt.Sprintf("%s: probe score %d from %s within %s (last match %q)", RuleID, score, key, d.cfg.Window, hit),
		EventIDs: ids,
	}
	if !d.cfg.NoPropose {
		s.Proposes = []model.Proposal{{Kind: model.ActBlockIP, Target: key, TTL: d.cfg.BlockTTL, Reason: s.Summary, By: "rule:" + RuleID}}
	}
	return []model.Signal{s}
}

// Rules implements module.RuleLister.
func (d *Detector) Rules() []module.RuleInfo {
	info := module.RuleInfo{
		ID: RuleID, Severity: d.cfg.Severity,
		Description: "Requests for paths that only scanners ask for (.env, .git, wp-login, traversal, …)",
		Summary:     fmt.Sprintf("probe score %d per src_ip within %s (%d patterns)", d.cfg.Threshold, d.cfg.Window, len(d.cfg.Patterns)),
	}
	if !d.cfg.NoPropose {
		info.Proposes = model.ActBlockIP
	}
	return []module.RuleInfo{info}
}
