// Package cve knows which CVEs are exploited in the wild (CISA KEV) and how
// likely exploitation is (FIRST EPSS). It changes nothing on events: the
// engine asks it about the CVE ids that path-probe packs put on signals
// (labels.cve), for evidence, for the policy `kev` match and for the
// cve_info tool of the analyst and the chat agent.
//
// Both datasets come from `warden intel update` (sources cisa-kev and
// first-epss, no key needed) and are reloaded when they change. Without
// them the module answers nothing.
package cve

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pax-k/warden/internal/intel"
	"github.com/pax-k/warden/internal/intel/debsecan"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("enricher.cve", func() module.Module { return &Enricher{} })
	module.DeclareSends("enricher.cve", module.SendsOwn, "cisa.gov, empiricalsecurity.com and security-tracker.debian.org (from warden intel update)")
}

// Defaults for the two sources.
const (
	KEVURL        = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	EPSSURL       = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
	KEVName       = "cisa-kev"
	EPSSName      = "first-epss"
	KEVLicence    = "CISA Known Exploited Vulnerabilities catalog, US government public data (https://www.cisa.gov/known-exploited-vulnerabilities-catalog)"
	EPSSLicence   = "EPSS scores by FIRST (https://www.first.org/epss), free to use with attribution"
	DebianName    = "debian-security"
	DebianLicence = "Debian Security Tracker data (https://security-tracker.debian.org), free to use"
)

// DebianRelease returns this host's Debian codename from /etc/os-release, or
// "" on other systems (Ubuntu has no equivalent feed).
func DebianRelease() string {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	id, code := "", ""
	for _, l := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(l, "=")
		v = strings.Trim(v, `"`)
		switch k {
		case "ID":
			id = v
		case "VERSION_CODENAME":
			code = v
		}
	}
	if id != "debian" {
		return ""
	}
	return code
}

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

// DB is an immutable snapshot of both datasets.
type DB struct {
	kev      map[uint64]kevEntry
	epss     []epssRow // sorted by key
	epssDate string
}

// Lookup returns what is known about one CVE.
func (d *DB) Lookup(id string) (model.CVEFact, bool) {
	k, ok := Key(id)
	if d == nil || !ok {
		return model.CVEFact{}, false
	}
	f := model.CVEFact{ID: strings.ToUpper(strings.TrimSpace(id))}
	found := false
	if e, ok := d.kev[k]; ok {
		f.KEV, f.KEVAdded, f.Ransomware, found = true, e.Added, e.Ransomware, true
	}
	i := sort.Search(len(d.epss), func(i int) bool { return d.epss[i].key >= k })
	if i < len(d.epss) && d.epss[i].key == k {
		f.EPSS, f.Percentile, f.EPSSDate, found = float64(d.epss[i].epss), float64(d.epss[i].pct), d.epssDate, true
	}
	return f, found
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
}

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
	return cfg, nil
}

func dataPath(dir, name string) string {
	ext := ".json"
	switch name {
	case EPSSName:
		ext = ".csv.gz"
	case DebianName:
		ext = ".zlib"
	}
	return filepath.Join(dir, name+ext)
}

// source is one of the two datasets as an intel.Source.
type source struct {
	name, url, licence string
	cfg                Config
	maxBytes           int64
}

func (s source) Name() string           { return s.name }
func (s source) Licence() string        { return s.licence }
func (s source) Refresh() time.Duration { return s.cfg.Refresh }
func (s source) LastUpdate() (time.Time, bool) {
	m, ok := intel.ReadMeta(s.cfg.Dir, s.name)
	return m.Updated, ok
}

func (s source) Update(ctx context.Context, client *http.Client, now time.Time) (intel.Result, error) {
	body, err := intel.Download(ctx, client, s.name, s.url, s.maxBytes)
	if err != nil {
		return intel.Result{}, err
	}
	var out []byte
	var n int
	switch s.name {
	case KEVName:
		kev, err := ParseKEV(body)
		if err != nil {
			return intel.Result{}, err
		}
		n = len(kev)
		if out, err = json.Marshal(kev); err != nil {
			return intel.Result{}, err
		}
	case DebianName:
		db, err := debsecan.Parse(body)
		if err != nil {
			return intel.Result{}, err
		}
		n, out = db.Vulns(), body
	default:
		rows, _, err := ParseEPSS(body)
		if err != nil {
			return intel.Result{}, err
		}
		n, out = len(rows), body
	}
	if prev, ok := intel.ReadMeta(s.cfg.Dir, s.name); ok && n < prev.Prefixes*8/10 {
		return intel.Result{}, fmt.Errorf("%s: %d entries, down more than 20%% from %d; keeping the last copy", s.name, n, prev.Prefixes)
	}
	if err := os.MkdirAll(s.cfg.Dir, 0o755); err != nil {
		return intel.Result{}, err
	}
	if err := intel.WriteAtomic(dataPath(s.cfg.Dir, s.name), out); err != nil {
		return intel.Result{}, err
	}
	sum := sha256.Sum256(out)
	err = intel.WriteMeta(s.cfg.Dir, intel.Meta{Name: s.name, URL: s.url, Updated: now.UTC(), Prefixes: n, SHA256: hex.EncodeToString(sum[:])})
	return intel.Result{Count: n, Unit: "CVEs"}, err
}

// Sources returns the `warden intel update` sources for a config: KEV,
// EPSS, and the Debian feed on Debian hosts.
func Sources(cfg Config) []intel.Source {
	out := []intel.Source{
		source{name: KEVName, url: cfg.KEVURL, licence: KEVLicence, cfg: cfg, maxBytes: 32 << 20},
		source{name: EPSSName, url: cfg.EPSSURL, licence: EPSSLicence, cfg: cfg, maxBytes: 64 << 20},
	}
	rel := cfg.DebianRelease
	if rel == "" {
		rel = DebianRelease()
	}
	if rel != "" && rel != "none" {
		out = append(out, source{name: DebianName, url: debsecan.URL(rel), licence: DebianLicence, cfg: cfg, maxBytes: 64 << 20})
	}
	return out
}

// LoadDebian reads the stored Debian feed, if there is one, for this host's
// release (or the given one).
func LoadDebian(dir, release string) (*debsecan.DB, error) {
	b, err := os.ReadFile(dataPath(dir, DebianName))
	if err != nil {
		return nil, err
	}
	db, err := debsecan.Parse(b)
	if err != nil {
		return nil, err
	}
	if release == "" {
		release = DebianRelease()
	}
	db.SetRelease(release)
	return db, nil
}

// Load reads both stored datasets; a missing one is simply empty.
func Load(dir string) (*DB, error) {
	db := &DB{kev: map[uint64]kevEntry{}}
	var errs []error
	if b, err := os.ReadFile(dataPath(dir, KEVName)); err == nil {
		var kev map[string]kevEntry
		if err := json.Unmarshal(b, &kev); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", KEVName, err))
		}
		for id, e := range kev {
			if k, ok := Key(id); ok {
				db.kev[k] = e
			}
		}
	}
	if b, err := os.ReadFile(dataPath(dir, EPSSName)); err == nil {
		rows, date, err := ParseEPSS(b)
		if err != nil {
			errs = append(errs, err)
		}
		db.epss, db.epssDate = rows, date
	}
	return db, errors.Join(errs...)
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
	e.db.Store(&DB{kev: map[uint64]kevEntry{}})
	e.reload()
	return nil
}

func (e *Enricher) stampsNow() string {
	var b strings.Builder
	for _, n := range []string{KEVName, EPSSName} {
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
	db, err := Load(e.cfg.Dir)
	if err != nil {
		e.log.Warn("cve data: part did not load; keeping what loaded", "err", err)
	}
	if len(db.kev) == 0 && len(db.epss) == 0 && err != nil {
		return // keep the previous copy
	}
	e.db.Store(db)
	e.stamps = st
	e.log.Info("cve data loaded", "kev", len(db.kev), "epss", len(db.epss), "epss_date", db.epssDate)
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
