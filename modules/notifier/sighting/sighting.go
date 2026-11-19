// Package sighting tells a threat-intel platform what this host saw (I6): a
// sighting for each incident at or above a severity, and a negative
// (false-positive) sighting when the operator rejects a proposal or lifts a
// ban. Targets: MISP (sightings/add) and a STIX 2.1 file (one bundle per
// line, which OpenCTI's STIX import connector and TAXII pipelines ingest).
//
// Opt-in, and minimal by design: only the address, counts, times and rule
// ids leave the host; never log lines, usernames, paths or hostnames.
package sighting

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("notifier.sighting", func() module.Module { return &Notifier{} })
	module.DeclareSends("notifier.sighting", module.SendsAttacker, "the configured MISP or STIX target (addresses, counts, times, rule ids)")
}

type config struct {
	Target string `yaml:"target"` // misp | stix-file
	URL    string `yaml:"url"`    // misp: base URL
	KeyEnv string `yaml:"key_env"`
	Path   string `yaml:"path"` // stix-file: JSON lines of STIX bundles
	// MaxBytes rotates the stix file once it would pass this size: path
	// becomes path.1, path.1 becomes path.2, and so on up to Keep files.
	// 0, the default, never rotates.
	MaxBytes    int64          `yaml:"max_bytes"`
	Keep        int            `yaml:"keep"` // rotated files kept (default 3 when max_bytes is set)
	MinSeverity model.Severity `yaml:"min_severity"`
	Source      string         `yaml:"source"` // sighting source / identity name
	Negative    *bool          `yaml:"negative"`
	Timeout     time.Duration  `yaml:"timeout"`
}

// Notifier implements module.Notifier and module.ReportFilter.
type Notifier struct {
	cfg    config
	client *http.Client
	mu     sync.Mutex // stix-file appends
}

func (n *Notifier) Provision(_ context.Context, d module.Deps, c module.Config) error {
	cfg := config{MinSeverity: model.SevHigh, Timeout: 20 * time.Second}
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	if cfg.Source == "" {
		cfg.Source = "warden"
		if d.Host != "" {
			cfg.Source = "warden " + d.Host
		}
	}
	switch cfg.Target {
	case "misp":
		if !strings.HasPrefix(cfg.URL, "https://") && !strings.HasPrefix(cfg.URL, "http://") {
			return errors.New("notifier.sighting: misp needs url")
		}
		if cfg.KeyEnv == "" || os.Getenv(cfg.KeyEnv) == "" {
			return errors.New("notifier.sighting: misp needs key_env naming a set environment variable")
		}
	case "stix-file":
		if cfg.Path == "" {
			return errors.New("notifier.sighting: stix-file needs path")
		}
		if cfg.MaxBytes < 0 || cfg.Keep < 0 {
			return errors.New("notifier.sighting: max_bytes and keep must not be negative")
		}
		if cfg.MaxBytes > 0 && cfg.Keep == 0 {
			cfg.Keep = 3
		}
	default:
		return errors.New("notifier.sighting: target must be misp or stix-file")
	}
	n.cfg, n.client = cfg, &http.Client{Timeout: cfg.Timeout}
	return nil
}

func (n *Notifier) negative() bool { return n.cfg.Negative == nil || *n.cfg.Negative }

// Wants implements module.ReportFilter: incidents and operator feedback.
func (n *Notifier) Wants(k model.ReportKind) bool {
	return k == model.ReportIncident || (n.negative() && model.FeedbackReport(k))
}

// sighting is what leaves the host.
type sighting struct {
	IP        string
	Negative  bool
	Count     int
	First     time.Time
	Last      time.Time
	Rules     []string
	Reference string // incident or action id, for idempotent ids
}

func (n *Notifier) Notify(ctx context.Context, r model.Report) error {
	var ss []sighting
	switch {
	case r.Kind == model.ReportIncident && r.Incident != nil:
		inc := r.Incident
		if inc.Severity < n.cfg.MinSeverity {
			return nil
		}
		ip := srcIP(inc.Key)
		if ip == "" {
			return nil
		}
		rules := map[string]bool{}
		var rl []string
		for _, s := range inc.Signals {
			if !rules[s.RuleID] {
				rules[s.RuleID] = true
				rl = append(rl, s.RuleID)
			}
		}
		ss = append(ss, sighting{IP: ip, Count: len(inc.Signals), First: inc.Opened, Last: inc.Updated, Rules: rl, Reference: inc.ID})
	case model.FeedbackReport(r.Kind):
		for _, a := range r.Actions {
			if a.Kind != model.ActBlockIP {
				continue
			}
			if _, err := netip.ParseAddr(a.Target); err != nil {
				continue
			}
			ss = append(ss, sighting{IP: a.Target, Negative: true, Count: 1, First: r.Time, Last: r.Time, Rules: ruleOf(a.By), Reference: a.ID + "/" + string(r.Kind)})
		}
	}
	var errs []error
	for _, s := range ss {
		var err error
		if n.cfg.Target == "misp" {
			err = n.misp(ctx, s)
		} else {
			err = n.stixFile(s)
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func srcIP(key string) string {
	for _, part := range strings.Split(key, "|") {
		if ip, ok := strings.CutPrefix(part, "src_ip:"); ok {
			if a, err := netip.ParseAddr(ip); err == nil {
				return a.Unmap().String()
			}
		}
	}
	return ""
}

func ruleOf(by string) []string {
	if r, ok := strings.CutPrefix(by, "rule:"); ok {
		return []string{r}
	}
	return nil
}

// misp posts to /sightings/add: type 0 is a sighting, 1 a false positive.
func (n *Notifier) misp(ctx context.Context, s sighting) error {
	typ := "0"
	if s.Negative {
		typ = "1"
	}
	body, _ := json.Marshal(map[string]any{"values": []string{s.IP}, "type": typ, "source": n.cfg.Source, "timestamp": s.Last.Unix()})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(n.cfg.URL, "/")+"/sightings/add", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", os.Getenv(n.cfg.KeyEnv))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("notifier.sighting: MISP %s: %.200s", resp.Status, b)
	}
	return nil
}

// stixID makes a deterministic STIX id, so a resent sighting is the same
// object.
func stixID(typ, seed string) string {
	h := sha256.Sum256([]byte(seed))
	b := h[:16]
	b[6] = (b[6] & 0x0f) | 0x50 // version 5 style
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%s--%x-%x-%x-%x-%x", typ, b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// Bundle builds the STIX 2.1 bundle for one sighting: the warden identity,
// an indicator for the address, and the sighting of it.
func (n *Notifier) Bundle(s sighting) map[string]any {
	ts := func(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }
	identity := map[string]any{"type": "identity", "spec_version": "2.1", "id": stixID("identity", n.cfg.Source),
		"created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z", "name": n.cfg.Source, "identity_class": "system"}
	kind := "ipv4-addr"
	if a, _ := netip.ParseAddr(s.IP); a.Is6() {
		kind = "ipv6-addr"
	}
	indicator := map[string]any{"type": "indicator", "spec_version": "2.1", "id": stixID("indicator", s.IP),
		"created": ts(s.First), "modified": ts(s.First), "name": s.IP, "pattern_type": "stix",
		"pattern": fmt.Sprintf("[%s:value = '%s']", kind, s.IP), "valid_from": ts(s.First)}
	sight := map[string]any{"type": "sighting", "spec_version": "2.1", "id": stixID("sighting", s.Reference+s.IP),
		"created": ts(s.Last), "modified": ts(s.Last), "first_seen": ts(s.First), "last_seen": ts(s.Last),
		"count": s.Count, "sighting_of_ref": indicator["id"], "where_sighted_refs": []string{identity["id"].(string)}}
	if len(s.Rules) > 0 {
		sight["description"] = "warden rules: " + strings.Join(s.Rules, ", ")
	}
	if s.Negative {
		sight["x_opencti_negative"] = true // OpenCTI's false-positive marker
	}
	return map[string]any{"type": "bundle", "id": stixID("bundle", s.Reference+s.IP), "objects": []any{identity, indicator, sight}}
}

func (n *Notifier) stixFile(s sighting) error {
	b, err := json.Marshal(n.Bundle(s))
	if err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.rotate(int64(len(b) + 1)); err != nil {
		return err
	}
	f, err := os.OpenFile(n.cfg.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}

// rotate shifts path to path.1 (and older copies up, dropping the last) when
// writing next more bytes would take the file past max_bytes. Caller holds
// n.mu.
func (n *Notifier) rotate(next int64) error {
	if n.cfg.MaxBytes <= 0 {
		return nil
	}
	st, err := os.Stat(n.cfg.Path)
	if err != nil || st.Size() == 0 || st.Size()+next <= n.cfg.MaxBytes {
		return nil // missing or empty: nothing to rotate
	}
	_ = os.Remove(fmt.Sprintf("%s.%d", n.cfg.Path, n.cfg.Keep))
	for i := n.cfg.Keep - 1; i >= 1; i-- {
		_ = os.Rename(fmt.Sprintf("%s.%d", n.cfg.Path, i), fmt.Sprintf("%s.%d", n.cfg.Path, i+1))
	}
	return os.Rename(n.cfg.Path, n.cfg.Path+".1")
}
