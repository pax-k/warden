package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pax-k/warden/internal/config"
)

func TestCheckDataFiles(t *testing.T) {
	root := t.TempDir()
	write := func(p string) {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{
		"var/lib/warden/intel/kept.txt", "var/lib/warden/intel/kept.meta.json",
		"var/lib/warden/intel/gone.txt", "var/lib/warden/intel/gone.meta.json",
		"var/lib/warden/intel/.kept.txt.123456",
		"var/lib/warden/geoip/dbip-country-lite.mmdb", "var/lib/warden/geoip/old-city.mmdb",
		"var/lib/warden/geoip/README.txt",
	} {
		write(p)
	}
	cfg, err := config.Parse([]byte(`
data_dir: /var/lib/warden
enrichers:
  - module: enricher.iplist
    config:
      dir: /var/lib/warden/intel
      lists: [{name: kept, url: "https://example.org/kept.txt"}]
  - module: enricher.geoip
policy: {mode: dryrun}
enforcer: {actuators: [{module: actuator.dryrun}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	rs := checkDataFiles(System{Root: root}, cfg)
	var got []string
	for _, r := range rs {
		if r.Status != Info {
			t.Errorf("%s is %s; leftover files are only info", r.Check, r.Status)
		}
		got = append(got, r.Check+": "+r.Detail)
	}
	all := strings.Join(got, "\n")
	for _, want := range []string{"gone.meta.json, gone.txt", "old-city.mmdb", ".kept.txt.123456"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
	for _, unwanted := range []string{"kept.meta.json", "dbip-country-lite", "README"} {
		if strings.Contains(strings.ReplaceAll(all, ".kept.txt.123456", ""), unwanted) {
			t.Errorf("%q reported:\n%s", unwanted, all)
		}
	}
}
