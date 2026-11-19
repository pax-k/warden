package cve

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pax-k/warden/internal/intel"
	"github.com/pax-k/warden/internal/intel/debsecan"
	"github.com/pax-k/warden/internal/intel/usnoval"
	"github.com/pax-k/warden/pkg/model"
)

// CVESource is one dataset about CVEs that `warden intel update` keeps
// (G7a): CISA KEV and FIRST EPSS say what is known about a CVE, and the
// Debian and Ubuntu feeds say which CVEs a package update fixes. Each source
// checks its own download and reads its own stored copy; the shrink guard,
// the atomic write and the metadata are the same for all of them (cveSource).
type CVESource interface {
	Name() string
	Licence() string
	URL() string
	// File is the stored copy's name in the intel directory.
	File() string
	MaxBytes() int64
	// Parse checks a download and returns what to store and how many
	// entries it has (what the shrink guard compares).
	Parse(body []byte) (stored []byte, n int, err error)
	// Load reads the stored copy.
	Load(stored []byte) (Part, error)
}

// Part is what one source's stored copy adds to a DB.
type Part struct {
	Name  string
	Count int
	// Fact is this source's share of what is known about one CVE (the KEV
	// fields, or the EPSS ones). DB.Lookup merges the shares.
	Fact func(key uint64) (model.CVEFact, bool)
	// Fixes lists the CVEs that upgrading a binary package from installed
	// to candidate fixes.
	Fixes func(bin, installed, candidate string) []string
}

// DB is an immutable snapshot of the loaded parts.
type DB struct{ parts []Part }

// Count is how many entries the named part has (0 when not loaded).
func (d *DB) Count(name string) int {
	if d == nil {
		return 0
	}
	for _, p := range d.parts {
		if p.Name == name {
			return p.Count
		}
	}
	return 0
}

// Lookup returns what the sources know about one CVE, merged.
func (d *DB) Lookup(id string) (model.CVEFact, bool) {
	k, ok := Key(id)
	if d == nil || !ok {
		return model.CVEFact{}, false
	}
	f := model.CVEFact{ID: strings.ToUpper(strings.TrimSpace(id))}
	found := false
	for _, p := range d.parts {
		if p.Fact == nil {
			continue
		}
		if g, ok := p.Fact(k); ok {
			found = true
			mergeFact(&f, g)
		}
	}
	return f, found
}

// mergeFact copies a partial fact's fields: a KEV share or an EPSS one.
func mergeFact(f *model.CVEFact, g model.CVEFact) {
	if g.KEV {
		f.KEV, f.KEVAdded, f.Ransomware = true, g.KEVAdded, g.Ransomware
		return
	}
	f.EPSS, f.Percentile, f.EPSSDate = g.EPSS, g.Percentile, g.EPSSDate
}

// Fixes returns the CVE ids that upgrading binary package bin from
// installed to candidate fixes, from every loaded fixes source.
func (d *DB) Fixes(bin, installed, candidate string) []string {
	if d == nil {
		return nil
	}
	var out []string
	for _, p := range d.parts {
		if p.Fixes != nil {
			out = append(out, p.Fixes(bin, installed, candidate)...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// HasFixes reports whether a fixes source (Debian, Ubuntu) is loaded.
func (d *DB) HasFixes() bool {
	if d == nil {
		return false
	}
	return slices.ContainsFunc(d.parts, func(p Part) bool { return p.Fixes != nil })
}

// The four sources.

type kevSource struct{ url string }

func (kevSource) Name() string    { return KEVName }
func (kevSource) Licence() string { return KEVLicence }
func (s kevSource) URL() string   { return s.url }
func (kevSource) File() string    { return KEVName + ".json" }
func (kevSource) MaxBytes() int64 { return 32 << 20 }
func (kevSource) Parse(b []byte) ([]byte, int, error) {
	kev, err := ParseKEV(b)
	if err != nil {
		return nil, 0, err
	}
	out, err := json.Marshal(kev)
	return out, len(kev), err
}
func (kevSource) Load(b []byte) (Part, error) {
	var kev map[string]kevEntry
	if err := json.Unmarshal(b, &kev); err != nil {
		return Part{}, err
	}
	m := make(map[uint64]kevEntry, len(kev))
	for id, e := range kev {
		if k, ok := Key(id); ok {
			m[k] = e
		}
	}
	return Part{Name: KEVName, Count: len(m), Fact: func(k uint64) (model.CVEFact, bool) {
		e, ok := m[k]
		return model.CVEFact{KEV: ok, KEVAdded: e.Added, Ransomware: e.Ransomware}, ok
	}}, nil
}

type epssSource struct{ url string }

func (epssSource) Name() string    { return EPSSName }
func (epssSource) Licence() string { return EPSSLicence }
func (s epssSource) URL() string   { return s.url }
func (epssSource) File() string    { return EPSSName + ".csv.gz" }
func (epssSource) MaxBytes() int64 { return 64 << 20 }
func (epssSource) Parse(b []byte) ([]byte, int, error) {
	rows, _, err := ParseEPSS(b)
	return b, len(rows), err
}
func (epssSource) Load(b []byte) (Part, error) {
	rows, date, err := ParseEPSS(b)
	if err != nil {
		return Part{}, err
	}
	return Part{Name: EPSSName, Count: len(rows), Fact: func(k uint64) (model.CVEFact, bool) {
		i := sort.Search(len(rows), func(i int) bool { return rows[i].key >= k })
		if i < len(rows) && rows[i].key == k {
			return model.CVEFact{EPSS: float64(rows[i].epss), Percentile: float64(rows[i].pct), EPSSDate: date}, true
		}
		return model.CVEFact{}, false
	}}, nil
}

type debianSource struct{ release string }

func (debianSource) Name() string    { return DebianName }
func (debianSource) Licence() string { return DebianLicence }
func (s debianSource) URL() string   { return debsecan.URL(s.release) }
func (debianSource) File() string    { return DebianName + ".zlib" }
func (debianSource) MaxBytes() int64 { return 64 << 20 }
func (debianSource) Parse(b []byte) ([]byte, int, error) {
	db, err := debsecan.Parse(b)
	if err != nil {
		return nil, 0, err
	}
	return b, db.Vulns(), nil
}
func (s debianSource) Load(b []byte) (Part, error) {
	db, err := debsecan.Parse(b)
	if err != nil {
		return Part{}, err
	}
	db.SetRelease(s.release)
	return Part{Name: DebianName, Count: db.Vulns(), Fixes: db.Fixes}, nil
}

type ubuntuSource struct {
	release string
	url     string // tests: a file:// copy instead of Canonical's
}

func (ubuntuSource) Name() string    { return UbuntuName }
func (ubuntuSource) Licence() string { return UbuntuLicence }
func (s ubuntuSource) URL() string {
	if s.url != "" {
		return s.url
	}
	return usnoval.URL(s.release)
}
func (ubuntuSource) File() string    { return UbuntuName + ".json.gz" }
func (ubuntuSource) MaxBytes() int64 { return 64 << 20 }
func (ubuntuSource) Parse(b []byte) ([]byte, int, error) {
	db, err := usnoval.Parse(b)
	if err != nil {
		return nil, 0, err
	}
	out, err := db.Store()
	return out, db.CVEs(), err
}
func (ubuntuSource) Load(b []byte) (Part, error) {
	db, err := usnoval.Load(b)
	if err != nil {
		return Part{}, err
	}
	return Part{Name: UbuntuName, Count: db.CVEs(), Fixes: db.FixesFor}, nil
}

// cveSource is a CVESource as an intel.Source: download, Parse, the shrink
// guard, then an atomic write and the metadata.
type cveSource struct {
	CVESource
	dir         string
	refresh     time.Duration
	minRatio    float64
	allowShrink bool
}

func (s cveSource) Refresh() time.Duration { return s.refresh }
func (s cveSource) LastUpdate() (time.Time, bool) {
	m, ok := intel.ReadMeta(s.dir, s.Name())
	return m.Updated, ok
}

// AllowShrink implements intel.ShrinkAllower (`--allow-shrink`).
func (s cveSource) AllowShrink() intel.Source { s.allowShrink = true; return s }

func (s cveSource) Update(ctx context.Context, client *http.Client, now time.Time) (intel.Result, error) {
	body, err := intel.Download(ctx, client, s.Name(), s.URL(), s.MaxBytes())
	if err != nil {
		return intel.Result{}, err
	}
	out, n, err := s.Parse(body)
	if err != nil {
		return intel.Result{}, err
	}
	if n == 0 {
		return intel.Result{}, fmt.Errorf("%s: no entries; keeping the last copy", s.Name())
	}
	if prev, ok := intel.ReadMeta(s.dir, s.Name()); ok && !s.allowShrink && prev.Prefixes >= intel.ShrinkMinPrev && float64(n) < s.minRatio*float64(prev.Prefixes) {
		return intel.Result{}, fmt.Errorf("%s: %d entries, under min_ratio %.2f of the last copy's %d; keeping the last copy (--allow-shrink accepts it once)",
			s.Name(), n, s.minRatio, prev.Prefixes)
	}
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return intel.Result{}, err
	}
	if err := intel.WriteAtomic(filepath.Join(s.dir, s.File()), out); err != nil {
		return intel.Result{}, err
	}
	sum := sha256.Sum256(out)
	err = intel.WriteMeta(s.dir, intel.Meta{Name: s.Name(), URL: s.URL(), Updated: now.UTC(), Prefixes: n, SHA256: hex.EncodeToString(sum[:])})
	return intel.Result{Count: n, Unit: "CVEs"}, err
}

var _ intel.ShrinkAllower = cveSource{}

// factSources are the sources the enricher reloads (it needs no fixes).
var factSources = []string{KEVName, EPSSName}

// CVESources returns the sources for a config: KEV and EPSS always, the
// Debian feed on Debian and the Ubuntu one on Ubuntu (or as configured).
func CVESources(cfg Config) []CVESource {
	out := []CVESource{kevSource{url: cfg.KEVURL}, epssSource{url: cfg.EPSSURL}}
	id, code, ubuntu := OSRelease()
	if rel := pick(cfg.DebianRelease, id == "debian", code); rel != "" {
		out = append(out, debianSource{release: rel})
	}
	if rel := pick(cfg.UbuntuRelease, ubuntu != "", ubuntu); rel != "" {
		out = append(out, ubuntuSource{release: rel})
	}
	return out
}

// pick returns the configured release, the host's when none is set and the
// host runs that distribution, or "" for none.
func pick(configured string, host bool, hostCode string) string {
	switch {
	case configured == "none":
		return ""
	case configured != "":
		return configured
	case host:
		return hostCode
	}
	return ""
}

// Sources returns the `warden intel update` sources for a config.
func Sources(cfg Config) []intel.Source {
	var out []intel.Source
	for _, s := range CVESources(cfg) {
		out = append(out, cveSource{CVESource: s, dir: cfg.Dir, refresh: cfg.Refresh, minRatio: cfg.minRatio(s.Name())})
	}
	return out
}

// OSRelease reads /etc/os-release: the distribution id, its codename, and
// the Ubuntu codename on Ubuntu and derivatives that name their base
// (UBUNTU_CODENAME), "" elsewhere.
func OSRelease() (id, codename, ubuntu string) {
	for _, p := range osReleasePaths {
		if b, err := os.ReadFile(p); err == nil {
			return parseOSRelease(string(b))
		}
	}
	return "", "", ""
}

// osReleasePaths is where os-release(5) says to look, in order.
var osReleasePaths = []string{"/etc/os-release", "/usr/lib/os-release"}

func parseOSRelease(s string) (id, codename, ubuntu string) {
	for _, l := range strings.Split(s, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			id = v
		case "VERSION_CODENAME":
			codename = v
		case "UBUNTU_CODENAME":
			ubuntu = v
		}
	}
	if ubuntu == "" && id == "ubuntu" {
		ubuntu = codename
	}
	return id, codename, ubuntu
}

// Load reads every stored copy for this host's sources: KEV, EPSS, and the
// Debian or Ubuntu feed of the release os-release names. A missing copy is
// simply absent; one that does not load is reported and skipped, and so is
// a fixes feed older than MaxFixesAge (`warden intel update` refreshes it
// daily; an old one, say after the feed was turned off, would quietly miss
// every newer fix).
func Load(dir string) (*DB, error) { return load(Config{Dir: dir}, nil, time.Now()) }

// LoadConfig is Load with a config's releases (debian_release,
// ubuntu_release).
func LoadConfig(cfg Config) (*DB, error) { return load(cfg, nil, time.Now()) }

// LoadFacts reads only KEV and EPSS.
func LoadFacts(dir string) (*DB, error) { return load(Config{Dir: dir}, factSources, time.Now()) }

// MaxFixesAge is how old a Debian or Ubuntu feed copy may be and still be
// used (as lists' default max_age).
const MaxFixesAge = 7 * 24 * time.Hour

func load(cfg Config, only []string, now time.Time) (*DB, error) {
	db := &DB{}
	var errs []error
	for _, s := range CVESources(cfg) {
		if only != nil && !slices.Contains(only, s.Name()) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(cfg.Dir, s.File()))
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("%s: %w", s.Name(), err))
			}
			continue
		}
		p, err := s.Load(b)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", s.Name(), err))
			continue
		}
		if p.Fixes != nil {
			if m, ok := intel.ReadMeta(cfg.Dir, s.Name()); ok && now.Sub(m.Updated) > MaxFixesAge {
				errs = append(errs, fmt.Errorf("%s: the copy is from %s, older than %s; run warden intel update", s.Name(), m.Updated.Format(time.DateOnly), MaxFixesAge))
				continue
			}
		}
		db.parts = append(db.parts, p)
	}
	return db, errors.Join(errs...)
}
