package cdncheck

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/intel"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func TestEmbeddedSnapshot(t *testing.T) {
	snap, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if snap.Ref != Ref {
		t.Fatalf("snapshot ref %q, want %q (run go generate)", snap.Ref, Ref)
	}
	tab, err := snap.build()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ ip, kind, prov string }{
		{"104.16.1.1", "waf", "cloudflare"},
		{"2606:4700::1", "waf", "cloudflare"},
		{"::ffff:104.16.1.1", "waf", "cloudflare"},
		{"3.5.140.2", "cloud", "aws"},
		{"103.244.50.9", "cdn", "fastly"},
		{"185.143.232.1", "waf", "arvancloud"}, // listed as waf, cdn and cloud: waf wins
		{"192.0.2.1", "", ""},
	} {
		k, p, ok := tab.Lookup(netip.MustParseAddr(tt.ip))
		if k != tt.kind || p != tt.prov || ok != (tt.kind != "") {
			t.Errorf("%s: got %s/%s %v, want %s/%s", tt.ip, k, p, ok, tt.kind, tt.prov)
		}
	}
}

func upstream(cloudflare ...string) string {
	b, _ := json.Marshal(map[string]any{
		"cdn":    map[string][]string{"fastly": {"151.101.0.0/16"}},
		"waf":    map[string][]string{"cloudflare": cloudflare},
		"cloud":  map[string][]string{"aws": {"3.5.140.0/22"}},
		"common": map[string][]string{"akamai": {"akamaiedge.net"}},
	})
	return string(b)
}

func TestParseUpstream(t *testing.T) {
	if _, err := ParseUpstream([]byte(upstream("198.51.100.0/24"))); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"not json":         "<html>",
		"no waf section":   `{"cdn":{"x":["1.2.3.0/24"]},"cloud":{"x":["1.2.3.0/24"]}}`,
		"changed shape":    `{"cdn":[["1.2.3.0/24"]],"waf":{"cloudflare":["1.2.3.0/24"]},"cloud":{"x":["1.2.3.0/24"]}}`,
		"empty section":    `{"cdn":{},"waf":{"cloudflare":["1.2.3.0/24"]},"cloud":{"x":["1.2.3.0/24"]}}`,
		"no cloudflare":    `{"cdn":{"x":["1.2.3.0/24"]},"waf":{"incapsula":["1.2.3.0/24"]},"cloud":{"x":["1.2.3.0/24"]}}`,
		"garbage prefixes": upstream("nope", "also-nope", "198.51.100.0/24"),
	} {
		if _, err := ParseUpstream([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestUpdateReloadAndLastGood(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "upstream.json")
	os.WriteFile(src, []byte(upstream("198.51.100.0/24")), 0o644)
	now := time.Now().UTC()
	cfg := Config{Dir: filepath.Join(dir, "intel"), URL: "file://" + src, Refresh: 24 * time.Hour, ReloadEvery: time.Minute, MaxBytes: 1 << 20}

	e := &Enricher{}
	c := map[string]any{"dir": cfg.Dir, "url": cfg.URL}
	if err := e.Provision(context.Background(), module.Deps{Clock: clock.Real{}}, yamlConfig(c)); err != nil {
		t.Fatal(err)
	}
	if e.Edge(netip.MustParseAddr("104.16.1.1")) != "waf:cloudflare" {
		t.Fatal("embedded snapshot not used before any download")
	}
	srcs, err := e.IntelSources(yamlConfig(c))
	if err != nil || len(srcs) != 1 || srcs[0].Name() != SourceName {
		t.Fatalf("sources: %v %v", srcs, err)
	}
	res := intel.UpdateSources(context.Background(), nil, srcs, now, false)
	if res[0].Err != nil || res[0].Count != 3 {
		t.Fatalf("update: %+v", res[0])
	}
	// The download is newer than the snapshot, so it replaces it.
	e.reload()
	if got := e.Edge(netip.MustParseAddr("198.51.100.7")); got != "waf:cloudflare" {
		t.Fatalf("downloaded ranges not loaded: %q", got)
	}
	if got := e.Edge(netip.MustParseAddr("104.16.1.1")); got != "" {
		t.Fatalf("old ranges still used: %q", got)
	}
	if got := e.Edge(netip.MustParseAddr("3.5.140.9")); got != "" {
		t.Fatalf("cloud is not an edge: %q", got)
	}
	m1, _ := intel.ReadMeta(cfg.Dir, SourceName)
	data1, err := os.ReadFile(filepath.Join(cfg.Dir, SourceName+".json.gz"))
	if err != nil || len(data1) < 2 || data1[0] != 0x1f || data1[1] != 0x8b {
		t.Fatalf("refreshed copy is not stored gzip: %v", err)
	}

	// Upstream changes its format: the update fails, the last good copy stays.
	os.WriteFile(src, []byte(`{"version":2,"ranges":[]}`), 0o644)
	res = intel.UpdateSources(context.Background(), nil, srcs, now.Add(48*time.Hour), false)
	if res[0].Err == nil || !strings.Contains(res[0].Err.Error(), "format changed") {
		t.Fatalf("schema change must fail loudly: %+v", res[0])
	}
	m2, _ := intel.ReadMeta(cfg.Dir, SourceName)
	data2, _ := os.ReadFile(filepath.Join(cfg.Dir, SourceName+".json.gz"))
	if m2 != m1 || string(data2) != string(data1) {
		t.Fatal("a failed update replaced the last good copy")
	}
}

func TestEnrichAndEdgeShare(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC))
	e := &Enricher{}
	if err := e.Provision(context.Background(), module.Deps{Clock: clk}, yamlConfig(map[string]any{"dir": t.TempDir()})); err != nil {
		t.Fatal(err)
	}
	ev := func(ip string, at time.Time) *model.Event {
		return &model.Event{Time: at, Kind: model.KindHTTPRequest, SrcIP: netip.MustParseAddr(ip), Fields: map[string]string{}}
	}
	cf := ev("104.16.1.1", clk.Now())
	e.Enrich(cf)
	if cf.Fields["cdn.kind"] != "waf" || cf.Fields["cdn.provider"] != "cloudflare" {
		t.Fatalf("fields: %v", cf.Fields)
	}
	priv := ev("10.1.2.3", clk.Now())
	e.Enrich(priv)
	if len(priv.Fields) != 0 {
		t.Fatalf("private address enriched: %v", priv.Fields)
	}
	// 2 days ago: outside the 24h window.
	for i := 0; i < 500; i++ {
		e.Enrich(ev("198.51.100.1", clk.Now().Add(-48*time.Hour)))
	}
	for i := 0; i < 99; i++ {
		e.Enrich(ev("104.16.1.1", clk.Now().Add(-time.Duration(i)*time.Minute)))
	}
	for i := 0; i < 50; i++ {
		e.Enrich(ev("198.51.100.1", clk.Now().Add(-time.Hour)))
	}
	share, prov, total := e.EdgeShare()
	// 1 + 99 Cloudflare and 50 direct requests; the old ones (same hour
	// slot, two days back, arriving late) must not reset the current counts.
	if total != 150 || prov != "cloudflare" || share < 0.666 || share > 0.667 {
		t.Fatalf("share %.3f %s %d", share, prov, total)
	}
}

func yamlConfig(m map[string]any) module.Config {
	b, _ := yaml.Marshal(m)
	var n yaml.Node
	if err := yaml.Unmarshal(b, &n); err != nil {
		panic(err)
	}
	return n.Content[0]
}

// A copy written uncompressed by v0.3 still loads, and the next update
// replaces it with the gzip one.
func TestLegacyUncompressedCopy(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "upstream.json")
	os.WriteFile(src, []byte(upstream("198.51.100.0/24")), 0o644)
	intelDir := filepath.Join(dir, "intel")
	c := map[string]any{"dir": intelDir, "url": "file://" + src}
	e := &Enricher{}
	if err := e.Provision(context.Background(), module.Deps{Clock: clock.Real{}}, yamlConfig(c)); err != nil {
		t.Fatal(err)
	}
	srcs, _ := e.IntelSources(yamlConfig(c))
	if res := intel.UpdateSources(context.Background(), nil, srcs, time.Now().UTC(), false); res[0].Err != nil {
		t.Fatal(res[0].Err)
	}
	// Turn the stored copy back into the v0.3 layout.
	b, err := readCopy(intelDir)
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(dataPath(intelDir))
	if err := os.WriteFile(legacyPath(intelDir), b, 0o644); err != nil {
		t.Fatal(err)
	}
	e2 := &Enricher{}
	if err := e2.Provision(context.Background(), module.Deps{Clock: clock.Real{}}, yamlConfig(c)); err != nil {
		t.Fatal(err)
	}
	if got := e2.Edge(netip.MustParseAddr("198.51.100.7")); got != "waf:cloudflare" {
		t.Fatalf("legacy copy not loaded: %q", got)
	}
	if res := intel.UpdateSources(context.Background(), nil, srcs, time.Now().UTC(), true); res[0].Err != nil {
		t.Fatal(res[0].Err)
	}
	if _, err := os.Stat(legacyPath(intelDir)); err == nil {
		t.Fatal("legacy copy left behind after an update")
	}
	if _, err := os.Stat(dataPath(intelDir)); err != nil {
		t.Fatal(err)
	}
}
