// Package cdncheck marks events whose source address belongs to a CDN, a WAF
// or a cloud provider, from ProjectDiscovery cdncheck's range data (MIT).
//
// Fields set on events from such an address:
//
//	cdn.kind      waf | cdn | cloud (waf wins over cdn over cloud)
//	cdn.provider  e.g. cloudflare, cloudfront, aws
//
// A CDN or WAF edge forwards many sites' users, so banning it blocks them
// all and misses the attacker behind it: policy denies block_ip on such an
// address unless an operator rule names it (`match: {edge: ...}`). `cloud`
// is evidence only; a lot of attack traffic comes from cloud hosts.
//
// The ranges come from an embedded snapshot, replaced by a newer copy from
// `warden intel update` (source "cdncheck") when there is one. Only the data
// file is used, not the cdncheck Go library.
package cdncheck

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"go4.org/netipx"

	"github.com/pax-k/warden/internal/intel"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

//go:generate go run gen.go

func init() {
	module.Register("enricher.cdncheck", func() module.Module { return &Enricher{} })
	module.DeclareSends("enricher.cdncheck", module.SendsOwn, "raw.githubusercontent.com (the cdncheck ranges, from warden intel update)")
}

// Pinned upstream. Bump Ref, run `go generate`, and review the diff.
const (
	Upstream   = "projectdiscovery/cdncheck"
	Ref        = "v1.4.0"
	DefaultURL = "https://raw.githubusercontent.com/" + Upstream + "/" + Ref + "/sources_data.json"
	Licence    = "ProjectDiscovery cdncheck " + Ref + " sources_data.json, MIT licence (https://github.com/projectdiscovery/cdncheck)"
	// SourceName is the `warden intel update` source and the file name in dir.
	SourceName = "cdncheck"
)

// Kinds in lookup order: the first that holds an address wins.
var Kinds = []string{"waf", "cdn", "cloud"}

//go:embed snapshot.json.gz
var snapshotGz []byte

// Snapshot is the stored form: the range data of one upstream release.
type Snapshot struct {
	Source  string                         `json:"source"`
	Ref     string                         `json:"ref"`
	Fetched time.Time                      `json:"fetched"`
	Kinds   map[string]map[string][]string `json:"kinds"`
}

// ParseUpstream reads cdncheck's sources_data.json and checks it looks like
// the format this code was written for: cdn, waf and cloud maps of provider
// to CIDR lists, each non-empty, with Cloudflare among the WAFs. Anything
// else fails loudly so the last good copy stays in use.
func ParseUpstream(b []byte) (Snapshot, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return Snapshot{}, fmt.Errorf("cdncheck data is not a JSON object: %w", err)
	}
	s := Snapshot{Source: Upstream, Kinds: map[string]map[string][]string{}}
	for _, k := range Kinds {
		r, ok := raw[k]
		if !ok {
			return Snapshot{}, fmt.Errorf("cdncheck data has no %q section; the format changed", k)
		}
		var m map[string][]string
		if err := json.Unmarshal(r, &m); err != nil {
			return Snapshot{}, fmt.Errorf("cdncheck %q section is not provider -> CIDR lists; the format changed: %w", k, err)
		}
		s.Kinds[k] = m
	}
	if _, err := s.build(); err != nil {
		return Snapshot{}, err
	}
	return s, nil
}

// Table answers lookups; it is immutable once built.
type Table struct {
	kinds    []kindSets
	prefixes int
	ref      string
	fetched  time.Time
}

type kindSets struct {
	kind      string
	all       *netipx.IPSet
	providers []providerSet
}

type providerSet struct {
	name string
	set  *netipx.IPSet
}

func (s Snapshot) build() (*Table, error) {
	t := &Table{ref: s.Ref, fetched: s.Fetched}
	for _, k := range Kinds {
		provs := s.Kinds[k]
		if len(provs) == 0 {
			return nil, fmt.Errorf("cdncheck %q section is empty", k)
		}
		names := make([]string, 0, len(provs))
		for n := range provs {
			names = append(names, n)
		}
		sort.Strings(names)
		ks := kindSets{kind: k}
		var all netipx.IPSetBuilder
		bad, n := 0, 0
		for _, name := range names {
			var b netipx.IPSetBuilder
			for _, c := range provs[name] {
				p, err := netip.ParsePrefix(c)
				if err != nil {
					a, aerr := netip.ParseAddr(c)
					if aerr != nil {
						bad++
						continue
					}
					p = netip.PrefixFrom(a, a.BitLen())
				}
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-unmapBits(p.Addr())).Masked()
				b.AddPrefix(p)
				all.AddPrefix(p)
				n++
			}
			set, err := b.IPSet()
			if err != nil {
				return nil, err
			}
			ks.providers = append(ks.providers, providerSet{name: name, set: set})
		}
		if bad > n/100 {
			return nil, fmt.Errorf("cdncheck %q: %d of %d entries do not parse", k, bad, bad+n)
		}
		set, err := all.IPSet()
		if err != nil {
			return nil, err
		}
		ks.all = set
		t.kinds = append(t.kinds, ks)
		t.prefixes += n
	}
	if !t.has("waf", "cloudflare") {
		return nil, errors.New("cdncheck data lists no Cloudflare WAF ranges; refusing it")
	}
	return t, nil
}

func unmapBits(a netip.Addr) int {
	if a.Is4In6() {
		return 96
	}
	return 0
}

func (t *Table) has(kind, provider string) bool {
	for _, k := range t.kinds {
		if k.kind != kind {
			continue
		}
		for _, p := range k.providers {
			if p.name == provider {
				return true
			}
		}
	}
	return false
}

// Lookup reports the kind and provider of addr, if any.
func (t *Table) Lookup(addr netip.Addr) (kind, provider string, ok bool) {
	if t == nil {
		return "", "", false
	}
	addr = addr.Unmap()
	for _, k := range t.kinds {
		if !k.all.Contains(addr) {
			continue
		}
		for _, p := range k.providers {
			if p.set.Contains(addr) {
				return k.kind, p.name, true
			}
		}
	}
	return "", "", false
}

// Embedded returns the snapshot compiled into the binary.
func Embedded() (Snapshot, error) {
	zr, err := gzip.NewReader(bytes.NewReader(snapshotGz))
	if err != nil {
		return Snapshot{}, err
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		return Snapshot{}, err
	}
	var s Snapshot
	return s, json.Unmarshal(b, &s)
}

// Config is enricher.cdncheck's config block.
type Config struct {
	Dir         string        `yaml:"dir"`
	URL         string        `yaml:"url"`
	Refresh     time.Duration `yaml:"refresh"`
	ReloadEvery time.Duration `yaml:"reload_every"`
	MaxBytes    int64         `yaml:"max_bytes"`
}

// ParseConfig decodes a config block with defaults.
func ParseConfig(c module.Config) (Config, error) {
	cfg := Config{Dir: "/var/lib/warden/intel", URL: DefaultURL, Refresh: 24 * time.Hour, ReloadEvery: 5 * time.Minute, MaxBytes: 32 << 20}
	if c != nil {
		if err := c.Decode(&cfg); err != nil {
			return cfg, err
		}
	}
	if cfg.Refresh < time.Hour || cfg.ReloadEvery <= 0 || cfg.MaxBytes <= 0 {
		return cfg, errors.New("enricher.cdncheck: refresh must be >= 1h; reload_every and max_bytes > 0")
	}
	return cfg, nil
}

// Source is the `warden intel update` source that refreshes the data.
type Source struct{ Config }

func (s Source) Name() string           { return SourceName }
func (s Source) Licence() string        { return Licence }
func (s Source) Refresh() time.Duration { return s.Config.Refresh }

func (s Source) LastUpdate() (time.Time, bool) {
	m, ok := intel.ReadMeta(s.Dir, SourceName)
	return m.Updated, ok
}

func (s Source) Update(ctx context.Context, client *http.Client, now time.Time) (intel.Result, error) {
	body, err := intel.Download(ctx, client, SourceName, s.URL, s.MaxBytes)
	if err != nil {
		return intel.Result{}, err
	}
	snap, err := ParseUpstream(body)
	if err != nil {
		return intel.Result{}, err
	}
	snap.Ref, snap.Fetched = s.URL, now.UTC()
	t, _ := snap.build()
	out, err := json.Marshal(snap)
	if err != nil {
		return intel.Result{}, err
	}
	if err := os.MkdirAll(s.Dir, 0o755); err != nil {
		return intel.Result{}, err
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(out); err != nil {
		return intel.Result{}, err
	}
	if err := zw.Close(); err != nil {
		return intel.Result{}, err
	}
	if err := intel.WriteAtomic(dataPath(s.Dir), gz.Bytes()); err != nil {
		return intel.Result{}, err
	}
	_ = os.Remove(legacyPath(s.Dir)) // the uncompressed copy written before v0.4
	sum := sha256.Sum256(out)
	err = intel.WriteMeta(s.Dir, intel.Meta{Name: SourceName, URL: s.URL, Updated: now.UTC(), Prefixes: t.prefixes, SHA256: hex.EncodeToString(sum[:])})
	return intel.Result{Count: t.prefixes, Unit: "prefixes"}, err
}

// dataPath is the refreshed copy, stored gzip like the embedded one (about
// a tenth of the size). legacyPath is where v0.3 wrote it uncompressed.
func dataPath(dir string) string   { return filepath.Join(dir, SourceName+".json.gz") }
func legacyPath(dir string) string { return filepath.Join(dir, SourceName+".json") }

// readCopy reads the refreshed copy, falling back to an uncompressed one
// left by v0.3.
func readCopy(dir string) ([]byte, error) {
	f, err := os.Open(dataPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return os.ReadFile(legacyPath(dir))
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(zr, maxCopy))
}

// maxCopy bounds the decompressed copy (the upstream file is a few MB).
const maxCopy = 256 << 20

// Enricher implements module.Enricher and module.Runner.
type Enricher struct {
	cfg   Config
	table atomic.Pointer[Table]
	log   *slog.Logger
	clock clock.Clock
	stats edgeStats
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
	return e.reload()
}

// IntelSources implements intel.Provider.
func (e *Enricher) IntelSources(c module.Config) ([]intel.Source, error) {
	cfg, err := ParseConfig(c)
	if err != nil {
		return nil, err
	}
	return []intel.Source{Source{cfg}}, nil
}

var _ intel.Provider = (*Enricher)(nil)

// reload loads the downloaded copy when it is newer than the current table,
// else keeps what is loaded (the embedded snapshot at first).
func (e *Enricher) reload() error {
	cur := e.table.Load()
	if cur == nil {
		snap, err := Embedded()
		if err != nil {
			return fmt.Errorf("enricher.cdncheck: embedded snapshot: %w", err)
		}
		t, err := snap.build()
		if err != nil {
			return fmt.Errorf("enricher.cdncheck: embedded snapshot: %w", err)
		}
		e.table.Store(t)
		cur = t
	}
	m, ok := intel.ReadMeta(e.cfg.Dir, SourceName)
	if !ok || !m.Updated.After(cur.fetched) {
		return nil
	}
	b, err := readCopy(e.cfg.Dir)
	if err == nil {
		var snap Snapshot
		if err = json.Unmarshal(b, &snap); err == nil {
			var t *Table
			if t, err = snap.build(); err == nil {
				e.table.Store(t)
				e.log.Info("cdncheck ranges loaded", "from", snap.Ref, "fetched", snap.Fetched, "prefixes", t.prefixes)
				return nil
			}
		}
	}
	e.log.Warn("cdncheck: downloaded copy does not load; keeping the current ranges", "err", err)
	return nil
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

func (e *Enricher) Enrich(ev *model.Event) {
	if !ev.SrcIP.IsValid() {
		return
	}
	a := ev.SrcIP.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return
	}
	kind, prov, ok := e.table.Load().Lookup(a)
	if ev.Kind == model.KindHTTPRequest {
		e.stats.add(ev.Time, ok && kind != "cloud", prov)
	}
	if !ok {
		return
	}
	if ev.Fields == nil {
		ev.Fields = map[string]string{}
	}
	ev.Fields["cdn.kind"], ev.Fields["cdn.provider"] = kind, prov
}

// Edge reports whether addr is a CDN or WAF edge ("waf:cloudflare"); cloud
// addresses and unknown ones return "".
func (e *Enricher) Edge(addr netip.Addr) string {
	kind, prov, ok := e.table.Load().Lookup(addr)
	if !ok || kind == "cloud" {
		return ""
	}
	return kind + ":" + prov
}

// EdgeShare reports, over the last 24 hours of web requests, the share that
// came from CDN or WAF edges, the most common provider and the total.
func (e *Enricher) EdgeShare() (share float64, provider string, total int) {
	return e.stats.share(e.clock.Now())
}

// edgeStats counts web requests per hour, and how many came from edges.
type edgeStats struct {
	mu      sync.Mutex
	buckets [24]struct {
		hour        int64
		total, edge int
		providers   map[string]int
	}
}

func (s *edgeStats) add(t time.Time, edge bool, provider string) {
	h := t.Unix() / 3600
	s.mu.Lock()
	defer s.mu.Unlock()
	b := &s.buckets[h%24]
	switch {
	case h < b.hour:
		return // older than what this slot holds now (events can arrive out of order)
	case h > b.hour:
		b.hour, b.total, b.edge, b.providers = h, 0, 0, nil
	}
	b.total++
	if edge {
		b.edge++
		if b.providers == nil {
			b.providers = map[string]int{}
		}
		b.providers[provider]++
	}
}

func (s *edgeStats) share(now time.Time) (float64, string, int) {
	h := now.Unix() / 3600
	s.mu.Lock()
	defer s.mu.Unlock()
	total, edge := 0, 0
	provs := map[string]int{}
	for i := range s.buckets {
		b := &s.buckets[i]
		if b.hour <= h-24 || b.hour > h {
			continue
		}
		total += b.total
		edge += b.edge
		for p, n := range b.providers {
			provs[p] += n
		}
	}
	if total == 0 {
		return 0, "", 0
	}
	top, best := "", 0
	for p, n := range provs {
		if n > best || (n == best && p < top) {
			top, best = p, n
		}
	}
	return float64(edge) / float64(total), top, total
}
