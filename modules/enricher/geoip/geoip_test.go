package geoip

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/geo/geotest"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// WriteFixtures writes a country and an ASN database into dir under the
// DB-IP file names.
func writeFixtures(t *testing.T, dir string) {
	t.Helper()
	c, err := os.Create(filepath.Join(dir, "dbip-country-lite.mmdb"))
	if err != nil {
		t.Fatal(err)
	}
	if err := geotest.Write(c, "DBIP-Country-Lite", []geotest.Entry{
		{CIDR: "198.51.100.0/24", Country: "CN", CountryName: "China"},
		{CIDR: "203.0.113.0/24", Country: "DE", CountryName: "Germany"},
	}); err != nil {
		t.Fatal(err)
	}
	c.Close()
	a, err := os.Create(filepath.Join(dir, "dbip-asn-lite.mmdb"))
	if err != nil {
		t.Fatal(err)
	}
	if err := geotest.WriteASN(a, "DBIP-ASN-Lite (compat=GeoLite2-ASN)", []geotest.ASNEntry{
		{CIDR: "198.51.100.0/24", ASN: 4134, Org: "Chinanet"},
		{CIDR: "203.0.113.0/24", ASN: 24940, Org: "Hetzner Online GmbH"},
	}); err != nil {
		t.Fatal(err)
	}
	a.Close()
}

func provision(t *testing.T, dir string, extra string) *Enricher {
	t.Helper()
	var n yaml.Node
	if err := yaml.Unmarshal([]byte("dir: "+dir+"\n"+extra), &n); err != nil {
		t.Fatal(err)
	}
	e := &Enricher{}
	if err := e.Provision(context.Background(), module.Deps{Log: slog.Default()}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestEnrich(t *testing.T) {
	dir := t.TempDir()
	writeFixtures(t, dir)
	e := provision(t, dir, "")
	defer e.Set().Close()

	ev := &model.Event{SrcIP: netip.MustParseAddr("203.0.113.9")}
	e.Enrich(ev)
	want := map[string]string{"geo.country": "DE", "geo.asn": "24940", "geo.org": "Hetzner Online GmbH", "geo.hosting": "true", "geo.provider": "Hetzner"}
	for k, v := range want {
		if ev.Fields[k] != v {
			t.Errorf("%s = %q, want %q (all: %v)", k, ev.Fields[k], v, ev.Fields)
		}
	}
	ev = &model.Event{SrcIP: netip.MustParseAddr("198.51.100.4"), Fields: map[string]string{"status": "404"}}
	e.Enrich(ev)
	if ev.Fields["geo.country"] != "CN" || ev.Fields["geo.hosting"] != "" || ev.Fields["status"] != "404" {
		t.Fatalf("residential network: %v", ev.Fields)
	}
	for _, ip := range []string{"10.0.0.5", "127.0.0.1", "fe80::1", "192.168.1.1"} {
		ev := &model.Event{SrcIP: netip.MustParseAddr(ip)}
		e.Enrich(ev)
		if len(ev.Fields) != 0 {
			t.Errorf("%s should not be enriched: %v", ip, ev.Fields)
		}
	}
	e.Enrich(&model.Event{}) // no source address: no panic
}

func TestMissingFilesThenReload(t *testing.T) {
	dir := t.TempDir()
	e := provision(t, dir, "reload_every: 20ms\n") // no files yet: must still start
	defer e.Set().Close()
	ev := &model.Event{SrcIP: netip.MustParseAddr("203.0.113.9")}
	e.Enrich(ev)
	if len(ev.Fields) != 0 {
		t.Fatal("enriched without databases")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.Run(ctx)
	writeFixtures(t, dir)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		ev := &model.Event{SrcIP: netip.MustParseAddr("203.0.113.9")}
		e.Enrich(ev)
		if ev.Fields["geo.country"] == "DE" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("databases written after start were never picked up")
}
