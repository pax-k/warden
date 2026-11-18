package main

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/geo"
)

func TestGeoipFiles(t *testing.T) {
	var cfg config.Config
	if err := yaml.Unmarshal([]byte(`
data_dir: /var/lib/warden
enrichers:
  - module: enricher.geoip
    config:
      files: [/opt/geo/GeoLite2-City.mmdb, /opt/geo/GeoLite2-ASN.mmdb]
`), &cfg); err != nil {
		t.Fatal(err)
	}
	withCfg := func() (*config.Config, error) { return &cfg, nil }
	noCfg := func() (*config.Config, error) { return nil, errors.New("no config") }
	dbip := func(dir string) []string {
		var out []string
		for _, f := range geo.DBIPFiles {
			out = append(out, filepath.Join(dir, f.FileName))
		}
		return out
	}

	if got, want := geoipFiles(withCfg, ""), []string{"/opt/geo/GeoLite2-City.mmdb", "/opt/geo/GeoLite2-ASN.mmdb"}; !reflect.DeepEqual(got, want) {
		t.Errorf("configured files: got %v, want %v", got, want)
	}
	if got, want := geoipFiles(withCfg, "/tmp/g"), dbip("/tmp/g"); !reflect.DeepEqual(got, want) {
		t.Errorf("--dir: got %v, want %v", got, want)
	}
	if got, want := geoipFiles(noCfg, ""), dbip("/var/lib/warden/geoip"); !reflect.DeepEqual(got, want) {
		t.Errorf("no config: got %v, want %v", got, want)
	}
}
