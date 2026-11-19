// Package cve knows which CVEs are exploited in the wild (CISA KEV) and how
// likely exploitation is (FIRST EPSS). It changes nothing on events: the
// engine asks it about the CVE ids that path-probe packs put on signals
// (labels.cve), for evidence, for the policy `kev` match and for the
// cve_info tool of the analyst and the chat agent.
//
// Both datasets come from `warden intel update` (sources cisa-kev and
// first-epss, no key needed) and are reloaded when they change. Without
// them the module answers nothing. The same command keeps the feed that
// says which CVEs a package update fixes, for auditor.updates: the Debian
// Security Tracker's on Debian, Canonical's USN OVAL on Ubuntu. Every
// dataset is a CVESource (sources.go).
package cve

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pax-k/warden/internal/intel"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("enricher.cve", func() module.Module { return &Enricher{} })
	module.DeclareSends("enricher.cve", module.SendsOwn, "cisa.gov, empiricalsecurity.com, and security-tracker.debian.org or security-metadata.canonical.com (from warden intel update)")
}

// Names, defaults and licences of the sources.
const (
	KEVURL        = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	EPSSURL       = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
	KEVName       = "cisa-kev"
	EPSSName      = "first-epss"
	KEVLicence    = "CISA Known Exploited Vulnerabilities catalog, US government public data (https://www.cisa.gov/known-exploited-vulnerabilities-catalog)"
	EPSSLicence   = "EPSS scores by FIRST (https://www.first.org/epss), free to use with attribution"
	DebianName    = "debian-security"
	DebianLicence = "Debian Security Tracker data (https://security-tracker.debian.org), free to use"
	UbuntuName    = "ubuntu-security"
	UbuntuLicence = "Ubuntu Security Notices OVAL by Canonical Ltd, CC BY-SA 4.0 (https://security-metadata.canonical.com/oval/)"
)

// Key turns "CVE-2021-41773" into a number that sorts like the id.
func Key(id string) (uint64, bool) {
	rest, ok := strings.CutPrefix(strings.ToUpper(strings.TrimSpace(id)), "CVE-")
	if !ok {
		return 0, false
	}
	y, n, ok := strings.Cut(rest, "-")
	if !ok || len(y) != 4 || len(n) < 4 || len(n) > 8 {
		return 0, false
	}
	yy, err1 := strconv.ParseUint(y, 10, 64)
	nn, err2 := strconv.ParseUint(n, 10, 64)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return yy*100_000_000 + nn, true
}

type kevEntry struct {
	Added      string `json:"added"`
	Ransomware bool   `json:"ransomware,omitempty"`
}

type epssRow struct {
	key       uint64
	epss, pct float32
}

// ParseKEV reads the CISA catalogue into the stored form (id -> entry).
func ParseKEV(b []byte) (map[string]kevEntry, error) {
	var doc struct {
		Count int `json:"count"`
		Vulns []struct {
			ID         string `json:"cveID"`
			Added      string `json:"dateAdded"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("cisa-kev: not the KEV JSON format: %w", err)
	}
	out := map[string]kevEntry{}
	for _, v := range doc.Vulns {
		if _, ok := Key(v.ID); ok {
			out[strings.ToUpper(v.ID)] = kevEntry{Added: v.Added, Ransomware: strings.EqualFold(v.Ransomware, "Known")}
		}
	}
	if len(out) < 100 {
		return nil, fmt.Errorf("cisa-kev: only %d entries; the format may have changed", len(out))
	}
	return out, nil
}

// Bounds on the decompressed EPSS file.
const (
	maxEPSSBytes = 256 << 20
	maxEPSSRows  = 1_000_000
)

// ParseEPSS reads the gzipped EPSS CSV: a "#model_version:...,score_date:..."
// line, a header, then cve,epss,percentile rows.
func ParseEPSS(gz []byte) ([]epssRow, string, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, "", fmt.Errorf("first-epss: %w", err)
	}
	// Only the download is size-capped; a gzip bomb of valid rows would
	// otherwise exhaust memory. The real file is about 10 MB and 300k rows.
	lr := &io.LimitedReader{R: zr, N: maxEPSSBytes + 1}
	sc := bufio.NewScanner(lr)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var rows []epssRow
	date, header, bad := "", false, 0
	for sc.Scan() {
		if lr.N <= 0 {
			return nil, "", fmt.Errorf("first-epss: more than %d MiB uncompressed; refusing", maxEPSSBytes>>20)
		}
		if len(rows) >= maxEPSSRows {
			return nil, "", fmt.Errorf("first-epss: more than %d rows; refusing", maxEPSSRows)
		}
		line := sc.Text()
		if strings.HasPrefix(line, "#") {
			if _, d, ok := strings.Cut(line, "score_date:"); ok {
				date, _, _ = strings.Cut(d, "T")
			}
			continue
		}
		if !header {
			if line != "cve,epss,percentile" {
				return nil, "", fmt.Errorf("first-epss: unexpected header %q; the format changed", line)
			}
			header = true
			continue
		}
		f := strings.Split(line, ",")
		if len(f) != 3 {
			bad++
			continue
		}
		k, ok := Key(f[0])
		e, err1 := strconv.ParseFloat(f[1], 32)
		p, err2 := strconv.ParseFloat(f[2], 32)
		if !ok || err1 != nil || err2 != nil {
			bad++
			continue
		}
		rows = append(rows, epssRow{key: k, epss: float32(e), pct: float32(p)})
	}
	if err := sc.Err(); err != nil {
		return nil, "", fmt.Errorf("first-epss: %w", err)
	}
	if len(rows) < 1000 || bad > len(rows)/100 {
		return nil, "", fmt.Errorf("first-epss: %d rows, %d unreadable; the format may have changed", len(rows), bad)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].key < rows[j].key })
	return rows, date, nil
}

// Config is enricher.cve's config block.
type Config struct {
	Dir         string        `yaml:"dir"`
	KEVURL      string        `yaml:"kev_url"`
	EPSSURL     string        `yaml:"epss_url"`
	Refresh     time.Duration `yaml:"refresh"`
	ReloadEvery time.Duration `yaml:"reload_every"`
	// DebianRelease selects the Debian Security Tracker feed that maps
	// pending updates to CVEs (auditor.updates). Default: this host's
	// codename on Debian, none elsewhere; "none" turns it off.
	DebianRelease string `yaml:"debian_release"`
	// UbuntuRelease does the same with Canonical's USN OVAL. Default: this
	// host's codename on Ubuntu (and derivatives that name one), none
	// elsewhere; "none" turns it off.
	UbuntuRelease string `yaml:"ubuntu_release"`
	// MinRatio is the shrink guard per source: a download with fewer than
	// this share of the last copy's entries is refused and the last copy
	// stays (`warden intel update --allow-shrink` accepts it once). Default
	// DefaultMinRatio for every source.
	MinRatio map[string]float64 `yaml:"min_ratio"`
}

var codenameRE = regexp.MustCompile(`^[a-z]{2,20}$`)

// DefaultMinRatio is each source's shrink guard unless min_ratio says
// otherwise: a catalogue that loses a fifth overnight is more likely broken.
const DefaultMinRatio = 0.8

// ParseConfig decodes a config block with defaults.
func ParseConfig(c module.Config) (Config, error) {
	cfg := Config{Dir: "/var/lib/warden/intel", KEVURL: KEVURL, EPSSURL: EPSSURL, Refresh: 24 * time.Hour, ReloadEvery: 10 * time.Minute}
	if c != nil {
		if err := c.Decode(&cfg); err != nil {
			return cfg, err
		}
	}
	if cfg.Refresh < time.Hour || cfg.ReloadEvery <= 0 {
		return cfg, errors.New("enricher.cve: refresh must be >= 1h and reload_every > 0")
	}
	for key, v := range map[string]string{"debian_release": cfg.DebianRelease, "ubuntu_release": cfg.UbuntuRelease} {
		if v != "" && v != "none" && !codenameRE.MatchString(v) {
			return cfg, fmt.Errorf("enricher.cve: %s %q is not a release codename (lowercase letters, like bookworm or noble), or none", key, v)
		}
	}
	known := []string{KEVName, EPSSName, DebianName, UbuntuName}
	for name, r := range cfg.MinRatio {
		if !slices.Contains(known, name) {
			return cfg, fmt.Errorf("enricher.cve: min_ratio: unknown source %q (one of %s)", name, strings.Join(known, ", "))
		}
		if r <= 0 || r > 1 {
			return cfg, fmt.Errorf("enricher.cve: min_ratio.%s is above 0 and at most 1 (0.01 all but turns the shrink guard off)", name)
		}
	}
	return cfg, nil
}

func (c Config) minRatio(name string) float64 {
	if r, ok := c.MinRatio[name]; ok {
		return r
	}
	return DefaultMinRatio
}

// Enricher implements module.Enricher (a no-op per event) and module.Runner.
type Enricher struct {
	cfg    Config
	db     atomic.Pointer[DB]
	stamps string // meta update times of the loaded copies
	log    *slog.Logger
	clock  clock.Clock
}

func (e *Enricher) Provision(_ context.Context, d module.Deps, c module.Config) error {
	cfg, err := ParseConfig(c)
	if err != nil {
		return err
	}
	e.cfg, e.log, e.clock = cfg, d.Log, d.Clock
	if e.log == nil {
		e.log = slog.Default()
	}
	if e.clock == nil {
		e.clock = clock.Real{}
	}
	e.db.Store(&DB{})
	e.reload()
	return nil
}

func (e *Enricher) stampsNow() string {
	var b strings.Builder
	for _, n := range factSources {
		m, _ := intel.ReadMeta(e.cfg.Dir, n)
		b.WriteString(m.Updated.String() + "|")
	}
	return b.String()
}

func (e *Enricher) reload() {
	st := e.stampsNow()
	if st == e.stamps {
		return
	}
	db, err := LoadFacts(e.cfg.Dir)
	if err != nil {
		e.log.Warn("cve data: part did not load; keeping what loaded", "err", err)
	}
	if db.Count(KEVName) == 0 && db.Count(EPSSName) == 0 && err != nil {
		return // keep the previous copy
	}
	e.db.Store(db)
	e.stamps = st
	e.log.Info("cve data loaded", "kev", db.Count(KEVName), "epss", db.Count(EPSSName))
}

func (e *Enricher) Run(ctx context.Context) error {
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

// Enrich does nothing: events carry no CVE ids. Signals do (labels.cve).
func (e *Enricher) Enrich(*model.Event) {}

// CVEFact answers for one CVE id.
func (e *Enricher) CVEFact(id string) (model.CVEFact, bool) { return e.db.Load().Lookup(id) }

// IntelSources implements intel.Provider.
func (e *Enricher) IntelSources(c module.Config) ([]intel.Source, error) {
	cfg, err := ParseConfig(c)
	if err != nil {
		return nil, err
	}
	return Sources(cfg), nil
}

var _ intel.Provider = (*Enricher)(nil)
