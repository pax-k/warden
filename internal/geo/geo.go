// Package geo looks up where an address is, from a MaxMind-format (.mmdb)
// database such as GeoLite2 City/Country or DB-IP Lite. It is optional and
// purely cosmetic: detection and policy never depend on it.
package geo

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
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
}

type record struct {
	Country struct {
		ISOCode string            `maxminddb:"iso_code"`
		Names   map[string]string `maxminddb:"names"`
	} `maxminddb:"country"`
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
	Location struct {
		Latitude  *float64 `maxminddb:"latitude"`
		Longitude *float64 `maxminddb:"longitude"`
	} `maxminddb:"location"`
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
	info := Info{Country: rec.Country.ISOCode, CountryName: rec.Country.Names["en"], City: rec.City.Names["en"]}
	if rec.Location.Latitude != nil && rec.Location.Longitude != nil {
		info.Lat, info.Lon = rec.Location.Latitude, rec.Location.Longitude
	}
	if info == (Info{}) {
		return info, false
	}
	return info, true
}

const maxBatch = 200

// Register adds GET /v1/geo?ips=a,b,c to the control API. db may be nil, in
// which case the endpoint reports that lookups are not configured.
func Register(db *DB) func(*http.ServeMux) {
	return func(mux *http.ServeMux) {
		mux.HandleFunc("GET /v1/geo", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			out := struct {
				Enabled  bool            `json:"enabled"`
				Database string          `json:"database,omitempty"`
				Results  map[string]Info `json:"results"`
			}{Results: map[string]Info{}}
			if db != nil {
				out.Enabled, out.Database = true, db.Type()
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
