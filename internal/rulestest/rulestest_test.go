package rulestest

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/pkg/model"

	_ "github.com/pax-k/warden/modules/actuator/dryrun"
	_ "github.com/pax-k/warden/modules/detector/pathprobe"
	_ "github.com/pax-k/warden/modules/detector/threshold"
	_ "github.com/pax-k/warden/modules/parser/nginx"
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
