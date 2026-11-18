// Package geotest builds small MaxMind-format databases for tests and for the
// development dashboard. It is never linked into the warden binary.
package geotest

import (
	"io"
	"net"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
)

// Entry places a network somewhere. Zero Lat and Lon together with an empty
// City make a country-only record.
type Entry struct {
	CIDR        string
	Country     string
	CountryName string
	City        string
	Lat, Lon    float64
}

// Write builds a database of the given type from entries.
func Write(w io.Writer, dbType string, entries []Entry) error {
	tree, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType: dbType, RecordSize: 24,
		// Tests and the dev database use the documentation ranges (RFC 5737,
		// RFC 3849), which count as reserved.
		IncludeReservedNetworks: true,
	})
	if err != nil {
		return err
	}
	for _, e := range entries {
		_, network, err := net.ParseCIDR(e.CIDR)
		if err != nil {
			return err
		}
		rec := mmdbtype.Map{"country": mmdbtype.Map{
			"iso_code": mmdbtype.String(e.Country),
			"names":    mmdbtype.Map{"en": mmdbtype.String(e.CountryName)},
		}}
		if e.City != "" {
			rec["city"] = mmdbtype.Map{"names": mmdbtype.Map{"en": mmdbtype.String(e.City)}}
		}
		if e.City != "" || e.Lat != 0 || e.Lon != 0 {
			rec["location"] = mmdbtype.Map{"latitude": mmdbtype.Float64(e.Lat), "longitude": mmdbtype.Float64(e.Lon)}
		}
		if err := tree.Insert(network, rec); err != nil {
			return err
		}
	}
	_, err = tree.WriteTo(w)
	return err
}

// ASNEntry assigns a network to an autonomous system.
type ASNEntry struct {
	CIDR string
	ASN  uint32
	Org  string
}

// WriteASN builds an ASN database (GeoLite2-ASN / DB-IP ASN layout).
func WriteASN(w io.Writer, dbType string, entries []ASNEntry) error {
	tree, err := mmdbwriter.New(mmdbwriter.Options{DatabaseType: dbType, RecordSize: 24, IncludeReservedNetworks: true})
	if err != nil {
		return err
	}
	for _, e := range entries {
		_, network, err := net.ParseCIDR(e.CIDR)
		if err != nil {
			return err
		}
		rec := mmdbtype.Map{
			"autonomous_system_number":       mmdbtype.Uint32(e.ASN),
			"autonomous_system_organization": mmdbtype.String(e.Org),
		}
		if err := tree.Insert(network, rec); err != nil {
			return err
		}
	}
	_, err = tree.WriteTo(w)
	return err
}
