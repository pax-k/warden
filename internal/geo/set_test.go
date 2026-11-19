package geo

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/geo/geotest"
)

func writeFile(t *testing.T, p string, build func(*bytes.Buffer) error) {
	t.Helper()
	var b bytes.Buffer
	if err := build(&b); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func countryDB(country string) func(*bytes.Buffer) error {
	return func(b *bytes.Buffer) error {
		return geotest.Write(b, "DBIP-Country-Lite", []geotest.Entry{{CIDR: "198.51.100.0/24", Country: country, CountryName: country}})
	}
}

func asnDB(asn uint32, org string) func(*bytes.Buffer) error {
	return func(b *bytes.Buffer) error {
		return geotest.WriteASN(b, "DBIP-ASN-Lite (compat=GeoLite2-ASN)", []geotest.ASNEntry{{CIDR: "198.51.100.0/24", ASN: asn, Org: org}})
	}
}

func TestSetMergeAndReload(t *testing.T) {
	old := closeGrace
	closeGrace = 0
	defer func() { closeGrace = old }()

	dir := t.TempDir()
	cp, ap := filepath.Join(dir, "c.mmdb"), filepath.Join(dir, "a.mmdb")
	writeFile(t, cp, countryDB("DE"))

	s, err := OpenSet(cp, ap) // ASN file missing: still usable
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Loaded() != 1 {
		t.Fatalf("loaded %d, want 1", s.Loaded())
	}
	ip := netip.MustParseAddr("198.51.100.7")
	if info, ok := s.Lookup(ip); !ok || info.Country != "DE" || info.ASN != 0 {
		t.Fatalf("country-only lookup: %+v %v", info, ok)
	}

	writeFile(t, ap, asnDB(24940, "Hetzner Online GmbH"))
	if changed, err := s.Reload(); err != nil || !changed {
		t.Fatalf("reload after new file: changed=%v err=%v", changed, err)
	}
	info, ok := s.Lookup(ip)
	if !ok || info.Country != "DE" || info.ASN != 24940 || info.Org != "Hetzner Online GmbH" {
		t.Fatalf("merged lookup: %+v", info)
	}
	if !strings.Contains(s.Type(), "Country") || !strings.Contains(s.Type(), "ASN") {
		t.Fatalf("type: %s", s.Type())
	}

	// Unchanged files are not reopened.
	if changed, _ := s.Reload(); changed {
		t.Fatal("reload without changes reported a change")
	}
	// A changed file is picked up.
	time.Sleep(10 * time.Millisecond)
	writeFile(t, cp, countryDB("FR"))
	_ = os.Chtimes(cp, time.Now().Add(time.Second), time.Now().Add(time.Second))
	if changed, _ := s.Reload(); !changed {
		t.Fatal("changed file not reloaded")
	}
	if info, _ := s.Lookup(ip); info.Country != "FR" {
		t.Fatalf("after reload: %+v", info)
	}
	// A broken replacement keeps the previous database.
	if err := os.WriteFile(cp, []byte("not a database"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reload(); err == nil {
		t.Fatal("expected an error for a broken file")
	}
	if info, _ := s.Lookup(ip); info.Country != "FR" {
		t.Fatalf("broken file replaced a good database: %+v", info)
	}
}

func TestHostingProvider(t *testing.T) {
	if HostingProvider(24940, "") != "Hetzner" || HostingProvider(1, "DigitalOcean, LLC") == "" || HostingProvider(3320, "Deutsche Telekom AG") != "" {
		t.Fatal("hosting classification")
	}
}

func gz(t *testing.T, build func(*bytes.Buffer) error) []byte {
	t.Helper()
	var raw, out bytes.Buffer
	if err := build(&raw); err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(&out)
	_, _ = zw.Write(raw.Bytes())
	_ = zw.Close()
	return out.Bytes()
}

func TestUpdateDBIP(t *testing.T) {
	country := gz(t, countryDB("NL"))
	asn := gz(t, asnDB(16276, "OVH SAS"))
	var requested []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested = append(requested, r.URL.Path)
		switch r.URL.Path {
		case "/dbip-country-lite-2026-11.mmdb.gz": // this month is out for country
			_, _ = w.Write(country)
		case "/dbip-asn-lite-2026-10.mmdb.gz": // ASN only last month's
			_, _ = w.Write(asn)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	now := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
	paths, err := UpdateDBIP(context.Background(), srv.Client(), srv.URL, dir, now)
	if err != nil || len(paths) != 2 {
		t.Fatalf("update: %v %v (requested %v)", paths, err, requested)
	}
	s, err := OpenSet(paths...)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if info, _ := s.Lookup(netip.MustParseAddr("198.51.100.1")); info.Country != "NL" || info.ASN != 16276 {
		t.Fatalf("downloaded data: %+v", info)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*")); len(left) != 0 {
		t.Fatalf("temp files left behind: %v", left)
	}
}

func TestUpdateRejectsWrongType(t *testing.T) {
	wrong := gz(t, asnDB(1, "x")) // served under the country name
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "country") {
			_, _ = w.Write(wrong)
			return
		}
		_, _ = w.Write([]byte("garbage, not gzip"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "dbip-country-lite.mmdb"), []byte("previous"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := UpdateDBIP(context.Background(), srv.Client(), srv.URL, dir, time.Now()); err == nil {
		t.Fatal("expected errors")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "dbip-country-lite.mmdb")); string(b) != "previous" {
		t.Fatal("a bad download replaced the existing file")
	}
}

func TestSharedSet(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "country.mmdb")
	writeFile(t, p, countryDB("DE"))
	a, err := Shared(p)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Shared(p)
	if a != b {
		t.Fatal("same files gave two sets")
	}
	if c, _ := Shared(p, filepath.Join(dir, "asn.mmdb")); c == a {
		t.Fatal("other files gave the same set")
	} else {
		c.Close()
	}
	a.Close() // one reference left
	if info, ok := b.Lookup(netip.MustParseAddr("198.51.100.7")); !ok || info.Country != "DE" {
		t.Fatalf("after first close: %+v %v", info, ok)
	}
	b.Close()
	if b.Loaded() != 0 {
		t.Fatal("last close left databases open")
	}
	d, _ := Shared(p)
	defer d.Close()
	if d == a {
		t.Fatal("closed set was handed out again")
	}
}
