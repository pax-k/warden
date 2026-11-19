package rulestest

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/geo/geotest"
	"github.com/pax-k/warden/pkg/model"

	_ "github.com/pax-k/warden/modules/actuator/dryrun"
	_ "github.com/pax-k/warden/modules/detector/pathprobe"
	_ "github.com/pax-k/warden/modules/detector/threshold"
	_ "github.com/pax-k/warden/modules/enricher/geoip"
	_ "github.com/pax-k/warden/modules/parser/json"
	_ "github.com/pax-k/warden/modules/parser/nginx"
	_ "github.com/pax-k/warden/modules/parser/regex"
	_ "github.com/pax-k/warden/modules/parser/sshd"
)

func loadCfg(t *testing.T) *config.Config {
	t.Helper()
	root, _ := filepath.Abs(filepath.Join("..", ".."))
	t.Chdir(root)
	cfg, err := config.Load("testdata/replay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestRulesTest(t *testing.T) {
	cfg := loadCfg(t)
	lines := []string{
		"Nov 18 10:00:01 web1 sshd[1]: Failed password for root from 198.51.100.23 port 4 ssh2",
		"Nov 18 10:00:01 web1 sshd[1]: Failed password for pax from 10.0.0.5 port 4 ssh2",
		"Nov 18 10:00:01 web1 CRON[1]: session opened",
	}
	res, err := Run(context.Background(), cfg, lines, Options{Repeat: 5, Now: time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 3 {
		t.Fatalf("want 3 results, got %d", len(res))
	}
	if r := res[0]; r.Parser != "parser.sshd" || len(r.Fired) != 1 || r.Fired[0].AtRepeat != 5 ||
		r.Fired[0].Decisions[0].Verdict != model.VerdictAuto {
		t.Fatalf("line 1: %+v", r)
	}
	if d := res[1].Fired[0].Decisions[0]; d.Verdict != model.VerdictDeny {
		t.Fatalf("never_touch line should be denied, got %+v", d)
	}
	if len(res[2].Events) != 0 {
		t.Fatal("cron line should not parse")
	}

	var buf bytes.Buffer
	Format(&buf, res, 5)
	out := buf.String()
	for _, want := range []string{"parser.sshd -> auth.fail src_ip=198.51.100.23 user=root", "fired ssh-bruteforce (high) at repeat 5",
		"policy: auto block_ip 198.51.100.23 ttl=1h0m0s", "policy: deny", "not parsed"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestTagRouting(t *testing.T) {
	cfg := loadCfg(t)
	line := `198.51.100.77 - - [18/Nov/2026:10:05:01 +0000] "GET /.git/config HTTP/1.1" 404 153 "-" "x"`
	res, err := Run(context.Background(), cfg, []string{line}, Options{Tag: "nginx", Repeat: 2})
	if err != nil {
		t.Fatal(err)
	}
	if res[0].Parser != "parser.nginx" || len(res[0].Fired) != 1 || res[0].Fired[0].Signal.RuleID != "http-path-probe" {
		t.Fatalf("got %+v", res[0])
	}
	// With the wrong tag nothing parses.
	res, _ = Run(context.Background(), cfg, []string{line}, Options{Tag: "sshd"})
	if len(res[0].Events) != 0 {
		t.Fatal("sshd tag should not parse an nginx line")
	}
}

func TestScannerUAFiresOnFirstRequest(t *testing.T) {
	cfg := loadCfg(t)
	line := `203.0.113.66 - - [18/Nov/2026:10:05:01 +0000] "GET /index.php?id=1%27 HTTP/1.1" 200 512 "-" "sqlmap/1.7.11#stable (https://sqlmap.org)"`
	res, err := Run(context.Background(), cfg, []string{line}, Options{Tag: "nginx"})
	if err != nil {
		t.Fatal(err)
	}
	r := res[0]
	if r.Events[0].Fields["ua_class"] != "scanner" || len(r.Fired) != 1 || r.Fired[0].Signal.RuleID != "http-scanner-ua" ||
		r.Fired[0].AtRepeat != 1 || r.Fired[0].Decisions[0].Verdict != model.VerdictAuto {
		t.Fatalf("want http-scanner-ua to fire on the first request with an auto block, got %+v", r)
	}
}

// GeoIP enrichment runs between parse and detect, so rules can match geo.*.
func TestGeoRuleThroughPipeline(t *testing.T) {
	cfg := loadCfg(t)
	dir := t.TempDir()
	c, _ := os.Create(filepath.Join(dir, "dbip-country-lite.mmdb"))
	_ = geotest.Write(c, "DBIP-Country-Lite", []geotest.Entry{{CIDR: "198.51.100.0/24", Country: "RU"}, {CIDR: "203.0.113.0/24", Country: "DE"}})
	c.Close()
	var n yaml.Node
	_ = yaml.Unmarshal([]byte("dir: "+dir), &n)
	cfg.Enrichers = []config.ModuleSpec{{Module: "enricher.geoip", Config: *n.Content[0]}}
	var rn yaml.Node
	_ = yaml.Unmarshal([]byte(`rules: [{id: geo-ssh, match: {kind: auth.fail, geo.country: "CN|RU"}, group_by: src_ip, count: 1, window: 1m, severity: medium}]`), &rn)
	cfg.Detectors = append(cfg.Detectors, config.ModuleSpec{Name: "geo", Module: "detector.threshold", Config: *rn.Content[0]})

	res, err := Run(context.Background(), cfg, []string{
		"Nov 18 10:00:01 web1 sshd[1]: Failed password for root from 198.51.100.23 port 4 ssh2",
		"Nov 18 10:00:02 web1 sshd[1]: Failed password for root from 203.0.113.23 port 4 ssh2",
	}, Options{Now: time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if res[0].Events[0].Fields["geo.country"] != "RU" || len(res[0].Fired) != 1 || res[0].Fired[0].Signal.RuleID != "geo-ssh" {
		t.Fatalf("RU source: %+v", res[0])
	}
	if res[1].Events[0].Fields["geo.country"] != "DE" || len(res[1].Fired) != 0 {
		t.Fatalf("DE source must not fire: %+v", res[1])
	}
}

// A pack of yr sections has no tests here: rules test says so and passes
// (I7c); a pack with neither tests nor self-testing sections still fails.
func TestFixturesYRPack(t *testing.T) {
	dir := t.TempDir()
	yr := filepath.Join(dir, "yr.yaml")
	if err := os.WriteFile(yr, []byte(`pack: {id: yrp, version: 1}
yara: {engine: yr, author: a, license: MIT, source: "rule a { condition: true }"}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if n, err := Fixtures(context.Background(), &out, yr, false); err != nil || n != 0 || !strings.Contains(out.String(), "engine yr runs only in warden scan") {
		t.Fatalf("yr pack: %d %v %q", n, err, out.String())
	}
	bare := filepath.Join(dir, "bare.yaml")
	if err := os.WriteFile(bare, []byte(`pack: {id: bare, version: 1}
yara: {author: a, license: MIT, source: "rule a { strings: $a = \"x\" condition: $a }"}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Fixtures(context.Background(), &out, bare, false); err == nil {
		t.Fatal("a yargo pack without tests passed")
	}
}
