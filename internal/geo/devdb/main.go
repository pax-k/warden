// Command devdb writes testdata/dev-geo.mmdb: a made-up GeoIP database that
// places the documentation address ranges used by the sample logs at
// arbitrary cities, so the development dashboard has a map to show.
// The locations are fiction; these ranges are not routed anywhere.
//
//	go run ./internal/geo/devdb testdata/dev-geo.mmdb
package main

import (
	"fmt"
	"os"

	"github.com/pax-k/warden/internal/geo/geotest"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: devdb OUTPUT.mmdb")
		os.Exit(2)
	}
	entries := []geotest.Entry{
		{CIDR: "198.51.100.20/30", Country: "BR", CountryName: "Brazil", City: "São Paulo", Lat: -23.55, Lon: -46.63},
		{CIDR: "198.51.100.24/29", Country: "VN", CountryName: "Vietnam", City: "Hanoi", Lat: 21.03, Lon: 105.85},
		{CIDR: "198.51.100.77/32", Country: "NL", CountryName: "Netherlands", City: "Amsterdam", Lat: 52.37, Lon: 4.90},
		{CIDR: "198.51.100.88/32", Country: "US", CountryName: "United States", City: "Ashburn", Lat: 39.04, Lon: -77.49},
		{CIDR: "198.51.100.99/32", Country: "SG", CountryName: "Singapore", City: "Singapore", Lat: 1.35, Lon: 103.82},
		{CIDR: "203.0.113.0/26", Country: "IN", CountryName: "India", City: "Mumbai", Lat: 19.08, Lon: 72.88},
		{CIDR: "203.0.113.64/26", Country: "ZA", CountryName: "South Africa", City: "Johannesburg", Lat: -26.20, Lon: 28.05},
		{CIDR: "203.0.113.128/25", Country: "AU", CountryName: "Australia", City: "Sydney", Lat: -33.87, Lon: 151.21},
		{CIDR: "192.0.2.0/24", Country: "DE", CountryName: "Germany", City: "Frankfurt", Lat: 50.11, Lon: 8.68},
		{CIDR: "2001:db8::/32", Country: "JP", CountryName: "Japan", City: "Tokyo", Lat: 35.68, Lon: 139.69},
	}
	f, err := os.Create(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer f.Close()
	if err := geotest.Write(f, "warden-dev-demo", entries); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
