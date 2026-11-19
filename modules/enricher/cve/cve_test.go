package cve

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/intel"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/module"
)

func kevJSON(n int) string {
	var b strings.Builder
	b.WriteString(`{"title":"CISA Catalog","count":` + fmt.Sprint(n+1) + `,"vulnerabilities":[`)
	b.WriteString(`{"cveID":"CVE-2021-41773","dateAdded":"2021-11-03","knownRansomwareCampaignUse":"Known"}`)
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, `,{"cveID":"CVE-2020-%05d","dateAdded":"2022-01-01","knownRansomwareCampaignUse":"Unknown"}`, i)
	}
	b.WriteString(`]}`)
	return b.String()
}

func epssGz(t *testing.T, header string, n int) []byte {
	var raw bytes.Buffer
	raw.WriteString("#model_version:v2026.06.15,score_date:2026-11-18T12:00:28Z\n" + header + "\n")
	raw.WriteString("CVE-2021-41773,0.99992,0.99986\nCVE-2026-115731,0.5,0.9\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&raw, "CVE-2019-%05d,0.001,0.1\n", i)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(raw.Bytes())
	zw.Close()
	return gz.Bytes()
}

func TestKey(t *testing.T) {
	a, _ := Key("CVE-2021-41773")
	b, _ := Key("cve-2026-115731")
	c, _ := Key("CVE-2026-9999")
	if !(a < c && c < b) {
		t.Fatalf("keys do not sort like ids: %d %d %d", a, b, c)
	}
	for _, bad := range []string{"", "CVE-21-1", "CVE-2021-12", "GHSA-xxxx", "CVE-2021-123456789"} {
		if _, ok := Key(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestUpdateLoadLookup(t *testing.T) {
	dir := t.TempDir()
	kevF, epssF := filepath.Join(dir, "kev.json"), filepath.Join(dir, "epss.csv.gz")
	os.WriteFile(kevF, []byte(kevJSON(200)), 0o644)
	os.WriteFile(epssF, epssGz(t, "cve,epss,percentile", 2000), 0o644)
	cfg := Config{Dir: filepath.Join(dir, "intel"), KEVURL: "file://" + kevF, EPSSURL: "file://" + epssF, Refresh: 24 * time.Hour, ReloadEvery: time.Minute, DebianRelease: "none"}
	now := time.Now()
	res := intel.UpdateSources(context.Background(), nil, Sources(cfg), now, false)
	if res[0].Err != nil || res[0].Count != 201 || res[1].Err != nil || res[1].Count != 2002 {
		t.Fatalf("update: %+v %+v", res[0], res[1])
	}

	var n yaml.Node
	yaml.Unmarshal([]byte("dir: "+cfg.Dir), &n)
	e := &Enricher{}
	if err := e.Provision(context.Background(), module.Deps{Clock: clock.Real{}}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	f, ok := e.CVEFact("cve-2021-41773")
	if !ok || !f.KEV || f.KEVAdded != "2021-11-03" || !f.Ransomware || f.EPSS < 0.99 || f.EPSSDate != "2026-11-18" || f.ID != "CVE-2021-41773" {
		t.Fatalf("lookup: %+v %v", f, ok)
	}
	if f, ok := e.CVEFact("CVE-2026-115731"); !ok || f.KEV || f.EPSS != 0.5 {
		t.Fatalf("epss only: %+v", f)
	}
	if _, ok := e.CVEFact("CVE-1999-0001"); ok {
		t.Fatal("unknown id answered")
	}

	// A sudden drop of more than 20% keeps the last copy; --allow-shrink
	// accepts it once; a lower min_ratio accepts it for good.
	os.WriteFile(kevF, []byte(kevJSON(120)), 0o644)
	if res := intel.UpdateSources(context.Background(), nil, Sources(cfg)[:1], now.Add(48*time.Hour), false); res[0].Err == nil || !strings.Contains(res[0].Err.Error(), "min_ratio 0.80") {
		t.Fatalf("drop: %+v", res[0])
	}
	if db, _ := LoadFacts(cfg.Dir); db.Count(KEVName) != 201 {
		t.Fatalf("the last copy was not kept: %d", db.Count(KEVName))
	}
	low := cfg
	low.MinRatio = map[string]float64{KEVName: 0.5}
	if res := intel.UpdateSources(context.Background(), nil, Sources(low)[:1], now.Add(48*time.Hour), false); res[0].Err != nil || res[0].Count != 121 {
		t.Fatalf("min_ratio 0.5: %+v", res[0])
	}
	os.WriteFile(kevF, []byte(kevJSON(100)), 0o644)
	allow := Sources(cfg)[0].(intel.ShrinkAllower).AllowShrink()
	if res := intel.UpdateSources(context.Background(), nil, []intel.Source{allow}, now.Add(72*time.Hour), false); res[0].Err != nil || res[0].Count != 101 {
		t.Fatalf("--allow-shrink: %+v", res[0])
	}
	// A changed format fails loudly.
	os.WriteFile(epssF, epssGz(t, "cve,score", 2000), 0o644)
	if res := intel.UpdateSources(context.Background(), nil, Sources(cfg)[1:], now.Add(48*time.Hour), false); res[0].Err == nil || !strings.Contains(res[0].Err.Error(), "format changed") {
		t.Fatalf("format: %+v", res[0])
	}
	if _, err := ParseKEV([]byte(`{"vulnerabilities":[]}`)); err == nil {
		t.Fatal("empty KEV accepted")
	}
}
