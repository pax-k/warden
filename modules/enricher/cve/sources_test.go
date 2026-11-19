package cve

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/intel"
)

func TestParseOSRelease(t *testing.T) {
	tests := []struct {
		name, in                 string
		id, codename, ubuntuCode string
	}{
		{"debian", "ID=debian\nVERSION_CODENAME=bookworm\n", "debian", "bookworm", ""},
		{"ubuntu", "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_CODENAME=noble\nUBUNTU_CODENAME=noble\n", "ubuntu", "noble", "noble"},
		{"ubuntu without UBUNTU_CODENAME", "ID=ubuntu\nVERSION_CODENAME=jammy\n", "ubuntu", "jammy", "jammy"},
		{"mint names its Ubuntu base", "ID=linuxmint\nVERSION_CODENAME=wilma\nUBUNTU_CODENAME=noble\nID_LIKE=\"ubuntu debian\"\n", "linuxmint", "wilma", "noble"},
		{"fedora", "ID=fedora\nVERSION_ID=41\n", "fedora", "", ""},
		{"quoted and spaced", "  ID='debian'\nVERSION_CODENAME=\"trixie\"\n", "debian", "trixie", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, code, u := parseOSRelease(tt.in)
			if id != tt.id || code != tt.codename || u != tt.ubuntuCode {
				t.Fatalf("got %q %q %q, want %q %q %q", id, code, u, tt.id, tt.codename, tt.ubuntuCode)
			}
		})
	}
}

func TestCVESourcesPerHost(t *testing.T) {
	dir := t.TempDir()
	defer func(p []string) { osReleasePaths = p }(osReleasePaths)
	osReleasePath := filepath.Join(dir, "os-release")
	osReleasePaths = []string{osReleasePath, filepath.Join(dir, "lib-os-release")}
	names := func(cfg Config) string {
		var out []string
		for _, s := range CVESources(cfg) {
			out = append(out, s.Name()+"@"+s.URL())
		}
		return strings.Join(out, " ")
	}
	tests := []struct {
		name, osRelease string
		cfg             Config
		want            []string // sources after KEV and EPSS, with a URL part
	}{
		{"debian host", "ID=debian\nVERSION_CODENAME=bookworm\n", Config{}, []string{"debian-security@https://security-tracker.debian.org/tracker/debsecan/release/1/bookworm"}},
		{"ubuntu host", "ID=ubuntu\nVERSION_CODENAME=noble\n", Config{}, []string{"ubuntu-security@https://security-metadata.canonical.com/oval/com.ubuntu.noble.usn.oval.xml.bz2"}},
		{"ubuntu, turned off", "ID=ubuntu\nVERSION_CODENAME=noble\n", Config{UbuntuRelease: "none"}, nil},
		{"ubuntu, another release", "ID=ubuntu\nVERSION_CODENAME=noble\n", Config{UbuntuRelease: "jammy"}, []string{"com.ubuntu.jammy.usn"}},
		{"fedora", "ID=fedora\n", Config{}, nil},
		{"no os-release, configured", "", Config{DebianRelease: "trixie", UbuntuRelease: "noble"}, []string{"debian-security@", "ubuntu-security@"}},
		{"only /usr/lib/os-release", "lib:ID=ubuntu\nVERSION_CODENAME=noble\n", Config{}, []string{"com.ubuntu.noble.usn"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			os.Remove(osReleasePaths[0])
			os.Remove(osReleasePaths[1])
			if lib, ok := strings.CutPrefix(tt.osRelease, "lib:"); ok {
				os.WriteFile(osReleasePaths[1], []byte(lib), 0o644)
			} else if tt.osRelease != "" {
				os.WriteFile(osReleasePath, []byte(tt.osRelease), 0o644)
			}
			got := names(tt.cfg)
			if !strings.HasPrefix(got, "cisa-kev@ first-epss@") || strings.Count(got, " ")-1 != len(tt.want) {
				t.Fatalf("sources = %s, want KEV, EPSS and %v", got, tt.want)
			}
			for _, w := range tt.want {
				if !strings.Contains(got, w) {
					t.Fatalf("sources = %s, want %s", got, w)
				}
			}
		})
	}
}

func TestMinRatioConfig(t *testing.T) {
	for in, wantErr := range map[string]string{
		"min_ratio: {ubuntu-security: 0.5, cisa-kev: 1}": "",
		"min_ratio: {nope: 0.5}":                         "unknown source",
		"min_ratio: {first-epss: 0}":                     "min_ratio.first-epss",
		"min_ratio: {first-epss: 1.5}":                   "min_ratio.first-epss",
		"ubuntu_release: none":                           "",
		"ubuntu_release: Noble":                          "ubuntu_release",
		"debian_release: \"bookworm/../x\"":              "debian_release",
	} {
		var n yaml.Node
		if err := yaml.Unmarshal([]byte(in), &n); err != nil {
			t.Fatal(err)
		}
		cfg, err := ParseConfig(n.Content[0])
		switch {
		case wantErr == "" && err != nil:
			t.Errorf("%s: %v", in, err)
		case wantErr != "" && (err == nil || !strings.Contains(err.Error(), wantErr)):
			t.Errorf("%s: err %v, want %q", in, err, wantErr)
		case wantErr == "" && strings.HasPrefix(in, "min_ratio") && (cfg.minRatio(UbuntuName) != 0.5 || cfg.minRatio(DebianName) != DefaultMinRatio):
			t.Errorf("%s: ratios %v", in, cfg.MinRatio)
		}
	}
}

// The Ubuntu source end to end: download (a file:// copy of a cut-down
// OVAL file), check, store, load; a truncated download is refused and the
// last good copy stays.
func TestUbuntuSource(t *testing.T) {
	dir := t.TempDir()
	good, err := os.ReadFile("testdata/ubuntu-usn.xml.bz2")
	if err != nil {
		t.Fatal(err)
	}
	feed := filepath.Join(dir, "feed.bz2")
	os.WriteFile(feed, good, 0o644)
	cfg := Config{Dir: filepath.Join(dir, "intel"), Refresh: 24 * time.Hour, DebianRelease: "none", UbuntuRelease: "noble"}
	src := cveSource{CVESource: ubuntuSource{release: "noble", url: "file://" + feed}, dir: cfg.Dir, refresh: cfg.Refresh, minRatio: DefaultMinRatio}
	now := time.Now()
	if r := intel.UpdateSources(context.Background(), nil, []intel.Source{src}, now, true); r[0].Err != nil || r[0].Count != 120 {
		t.Fatalf("update: %+v", r[0])
	}
	check := func() {
		t.Helper()
		db, err := LoadConfig(cfg)
		if err != nil || !db.HasFixes() || db.Count(UbuntuName) != 120 {
			t.Fatalf("load: %v %d", err, db.Count(UbuntuName))
		}
		if got := db.Fixes("libssl3t64", "3.0.13-0ubuntu3", "3.0.13-0ubuntu3.4"); !slices.Equal(got, []string{"CVE-2021-41773"}) {
			t.Fatalf("fixes = %v", got)
		}
	}
	check()
	os.WriteFile(feed, good[:len(good)/2], 0o644)
	if r := intel.UpdateSources(context.Background(), nil, []intel.Source{src}, now.Add(48*time.Hour), true); r[0].Err == nil {
		t.Fatal("a truncated feed was accepted")
	}
	check() // the last good copy stays

	// A copy older than MaxFixesAge is no longer used.
	if db, err := load(cfg, nil, now.Add(MaxFixesAge+time.Hour)); db.HasFixes() || err == nil || !strings.Contains(err.Error(), "older than") {
		t.Fatalf("old copy: fixes=%v err=%v", db.HasFixes(), err)
	}
}
