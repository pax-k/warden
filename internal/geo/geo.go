// Package geo looks up where an address is and which network owns it, from
// MaxMind-format (.mmdb) databases such as DB-IP Lite or GeoLite2
// (City/Country and ASN). It is optional: the enricher.geoip module adds the
// results to events, and the dashboard shows them. Policy never acts on
// geography by itself; rules may match the enriched fields.
package geo

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"strings"

	"github.com/oschwald/maxminddb-golang/v2"
)

// Info is what is known about an address. Fields missing from the database
// (a country-only database has no city or coordinates) are left empty.
type Info struct {
	Country     string   `json:"country,omitempty"` // ISO 3166-1 alpha-2
	CountryName string   `json:"country_name,omitempty"`
	City        string   `json:"city,omitempty"`
	Lat         *float64 `json:"lat,omitempty"`
	Lon         *float64 `json:"lon,omitempty"`
	ASN         uint32   `json:"asn,omitempty"` // autonomous system number
	Org         string   `json:"org,omitempty"` // network owner
}

// names decodes only the English name: decoding the whole multi-language map
// allocated a map per database per event.
type names struct {
	En string `maxminddb:"en"`
}

type record struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
		Names   names  `maxminddb:"names"`
	} `maxminddb:"country"`
	City struct {
		Names names `maxminddb:"names"`
	} `maxminddb:"city"`
	Location struct {
		Latitude  *float64 `maxminddb:"latitude"`
		Longitude *float64 `maxminddb:"longitude"`
	} `maxminddb:"location"`
	ASN uint32 `maxminddb:"autonomous_system_number"`
	Org string `maxminddb:"autonomous_system_organization"`
}

// DB is an open database. It is safe for concurrent use.
type DB struct {
	r    *maxminddb.Reader
	kind string
}

// Open opens a .mmdb file.
func Open(path string) (*DB, error) {
	r, err := maxminddb.Open(path)
	if err != nil {
		return nil, fmt.Errorf("geoip database %s: %w", path, err)
	}
	return &DB{r: r, kind: r.Metadata.DatabaseType}, nil
}

// OpenInMemory reads a .mmdb file into memory. Unlike Open (which maps the
// file), the result is unaffected if the file is later rewritten in place,
// e.g. by `cp new.mmdb old.mmdb`, which could otherwise crash the process.
func OpenInMemory(path string) (*DB, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("geoip database %s: %w", path, err)
	}
	r, err := maxminddb.OpenBytes(b)
	if err != nil {
		return nil, fmt.Errorf("geoip database %s: %w", path, err)
	}
	return &DB{r: r, kind: r.Metadata.DatabaseType}, nil
}

// Close releases the database.
func (d *DB) Close() error { return d.r.Close() }

// Type is the database's self-declared type, e.g. "GeoLite2-City".
func (d *DB) Type() string { return d.kind }

// Lookup returns what the database knows about addr.
func (d *DB) Lookup(addr netip.Addr) (Info, bool) {
	res := d.r.Lookup(addr.Unmap())
	if res.Err() != nil || !res.Found() {
		return Info{}, false
	}
	var rec record
	if err := res.Decode(&rec); err != nil {
		return Info{}, false
	}
	info := Info{Country: rec.Country.ISOCode, CountryName: rec.Country.Names.En, City: rec.City.Names.En, ASN: rec.ASN, Org: rec.Org}
	if rec.Location.Latitude != nil && rec.Location.Longitude != nil {
		info.Lat, info.Lon = rec.Location.Latitude, rec.Location.Longitude
	}
	if info == (Info{}) {
		return info, false
	}
	return info, true
}

const maxBatch = 200

// Lookuper is a *DB or a *Set.
type Lookuper interface {
	Lookup(netip.Addr) (Info, bool)
	Type() string
}

// Register adds GET /v1/geo?ips=a,b,c to the control API. db may be nil, in
// which case the endpoint reports that lookups are not configured.
func Register(db Lookuper) func(*http.ServeMux) {
	return func(mux *http.ServeMux) {
		mux.HandleFunc("GET /v1/geo", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			out := struct {
				Enabled     bool            `json:"enabled"`
				Database    string          `json:"database,omitempty"`
				Attribution string          `json:"attribution,omitempty"`
				Results     map[string]Info `json:"results"`
			}{Results: map[string]Info{}}
			if db != nil && !isNil(db) {
				out.Enabled, out.Database = true, db.Type()
				out.Attribution = Attribution(db.Type())
				n := 0
				for _, s := range strings.Split(r.URL.Query().Get("ips"), ",") {
					if s == "" {
						continue
					}
					if n++; n > maxBatch {
						break
					}
					addr, err := netip.ParseAddr(s)
					if err != nil {
						continue
					}
					if info, ok := db.Lookup(addr); ok {
						out.Results[addr.Unmap().String()] = info
					}
				}
			}
			_ = json.NewEncoder(w).Encode(out)
		})
	}
}

// Attribution returns the credit line a database's licence asks for when its
// data is shown, or "" if none is needed.
func Attribution(dbType string) string {
	if strings.Contains(strings.ToLower(dbType), "dbip") || strings.Contains(strings.ToLower(dbType), "db-ip") {
		return "IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0"
	}
	return ""
}

func isNil(l Lookuper) bool {
	switch v := l.(type) {
	case *DB:
		return v == nil
	case *Set:
		return v == nil
	}
	return false
}
