package geo_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/pax-k/warden/internal/geo"
	"github.com/pax-k/warden/internal/geo/geotest"
)

func testDB(t *testing.T) *geo.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.mmdb")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	err = geotest.Write(f, "test-City", []geotest.Entry{
		{CIDR: "198.51.100.0/25", Country: "NL", CountryName: "Netherlands", City: "Amsterdam", Lat: 52.37, Lon: 4.9},
		{CIDR: "203.0.113.0/24", Country: "SG", CountryName: "Singapore"}, // country only
		{CIDR: "2001:db8::/32", Country: "JP", CountryName: "Japan", City: "Tokyo", Lat: 35.68, Lon: 139.69},
	})
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	db, err := geo.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestLookup(t *testing.T) {
	db := testDB(t)
	if db.Type() != "test-City" {
		t.Fatalf("type %q", db.Type())
	}
	info, ok := db.Lookup(netip.MustParseAddr("198.51.100.77"))
	if !ok || info.Country != "NL" || info.City != "Amsterdam" || info.Lat == nil || *info.Lat != 52.37 || *info.Lon != 4.9 {
		t.Fatalf("city record: %+v %v", info, ok)
	}
	// IPv4-mapped IPv6 finds the IPv4 record.
	if info, ok := db.Lookup(netip.MustParseAddr("::ffff:198.51.100.77")); !ok || info.Country != "NL" {
		t.Fatalf("mapped address: %+v %v", info, ok)
	}
	// Country-only records carry no coordinates rather than 0,0.
	info, ok = db.Lookup(netip.MustParseAddr("203.0.113.9"))
	if !ok || info.Country != "SG" || info.Lat != nil || info.Lon != nil || info.City != "" {
		t.Fatalf("country-only record: %+v %v", info, ok)
	}
	if info, ok := db.Lookup(netip.MustParseAddr("2001:db8::1")); !ok || info.City != "Tokyo" {
		t.Fatalf("ipv6: %+v %v", info, ok)
	}
	for _, miss := range []string{"198.51.100.200", "10.0.0.5", "127.0.0.1", "::1"} {
		if info, ok := db.Lookup(netip.MustParseAddr(miss)); ok {
			t.Errorf("%s should not be found: %+v", miss, info)
		}
	}
	if _, err := geo.Open(filepath.Join(t.TempDir(), "missing.mmdb")); err == nil {
		t.Fatal("opening a missing file should fail")
	}
}

func TestEndpoint(t *testing.T) {
	type reply struct {
		Enabled  bool                `json:"enabled"`
		Database string              `json:"database"`
		Results  map[string]geo.Info `json:"results"`
	}
	get := func(db *geo.DB, query string) reply {
		mux := http.NewServeMux()
		geo.Register(db)(mux)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/geo"+query, nil))
		var out reply
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s: %v", rec.Body, err)
		}
		return out
	}
	if out := get(nil, "?ips=198.51.100.77"); out.Enabled || len(out.Results) != 0 {
		t.Fatalf("without a database: %+v", out)
	}
	out := get(testDB(t), "?ips=198.51.100.77,not-an-ip,,10.0.0.5,::ffff:203.0.113.9")
	if !out.Enabled || out.Database != "test-City" || len(out.Results) != 2 {
		t.Fatalf("lookup: %+v", out)
	}
	if out.Results["198.51.100.77"].City != "Amsterdam" || out.Results["203.0.113.9"].Country != "SG" {
		t.Fatalf("results keyed by normalized address: %+v", out.Results)
	}
}
