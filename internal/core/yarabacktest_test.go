package core

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/enforcer"
	"github.com/pax-k/warden/internal/scan"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/modules/actuator/dryrun"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/module"
)

// A YARA pack's backtest (I7b): the first full scan after a version loads
// counts its hits on the clean copies and on unchanged files; they are
// never findings, and the pack listing shows them until the version changes.
func TestYaraBacktest(t *testing.T) {
	ctx := context.Background()
	installYara(t, "broad", `rule decode { meta: severity = "medium" strings: $a = "base64_decode" condition: $a }`)
	e, st, _ := newTestEngine(t, cfgYAML+"scan: {roots: [/var/www], clean_roots: [/srv/clean]}\n")
	e.SetPacks(nil, map[string]string{"broad-decode": "monitor"}, []PackInfo{{ID: "broad", Version: 1, Mode: "monitor", Hash: "h1", Rules: []string{"broad-decode"}}})
	sha := strings.Repeat("ab", 32)
	hit := func(path string, unchanged bool) scan.Hit {
		return scan.Hit{Rule: "broad-decode", Path: path, SHA256: sha, Unchanged: unchanged}
	}

	// The first run ever, without clean copies: nothing to compare with.
	if _, err := e.SubmitScan(ctx, scan.Report{Files: 3, Hits: []scan.Hit{hit("/var/www/a.php", false)}}); err != nil {
		t.Fatal(err)
	}
	if bt := e.Packs()[0].YaraBacktest; bt != nil {
		t.Fatalf("a backtest without a basis: %+v", bt)
	}

	rep := scan.Report{Files: 10, Previous: true,
		Hits: []scan.Hit{hit("/var/www/wp-includes/functions.php", true), hit("/var/www/uploads/x.php", false)},
		Clean: &scan.CleanRun{Roots: []string{"/srv/clean"}, Files: 2000, Hits: []scan.Hit{
			hit("/srv/clean/wp-includes/functions.php", false), hit("/srv/clean/wp-admin/x.php", false),
			hit("/var/www/not-clean.php", false), // outside clean_roots: refused
		}}}
	res, err := e.SubmitScan(ctx, rep)
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings != 2 { // the roots' hits only
		t.Fatalf("findings %d", res.Findings)
	}
	bt := e.Packs()[0].YaraBacktest
	if bt == nil || bt.Kind != "yara" || bt.CleanFiles != 2000 || bt.CleanHits != 2 || bt.UnchangedHits != 1 || bt.RuleHits["broad-decode"] != 3 || len(bt.Samples) != 3 {
		t.Fatalf("backtest %+v", bt)
	}
	if e.Metrics.Get("warden_scan_clean_hits_total") != 3 {
		t.Fatal("clean hits not counted")
	}
	// Later runs keep the first backtest of this version.
	if _, err := e.SubmitScan(ctx, scan.Report{Files: 10, Previous: true, Clean: &scan.CleanRun{Files: 2000}}); err != nil {
		t.Fatal(err)
	}
	if bt := e.Packs()[0].YaraBacktest; bt.CleanHits != 2 {
		t.Fatalf("overwritten: %+v", bt)
	}
	// It survives a restart; a new version gets a backtest of its own.
	e2, _ := reopenEngine(t, st, cfgYAML+"scan: {roots: [/var/www], clean_roots: [/srv/clean]}\n")
	e2.SetPacks(nil, nil, []PackInfo{{ID: "broad", Version: 1, Hash: "h1", Rules: []string{"broad-decode"}}})
	if bt := e2.Packs()[0].YaraBacktest; bt == nil || bt.CleanHits != 2 {
		t.Fatalf("after restart: %+v", bt)
	}
	e2.SetPacks(nil, nil, []PackInfo{{ID: "broad", Version: 2, Hash: "h2", Rules: []string{"broad-decode"}}})
	if bt := e2.Packs()[0].YaraBacktest; bt != nil {
		t.Fatalf("v2 has v1's backtest: %+v", bt)
	}
	if _, err := e2.SubmitScan(ctx, scan.Report{Files: 10, Previous: true, Partial: true, Clean: &scan.CleanRun{Files: 5}}); err != nil {
		t.Fatal(err)
	}
	if bt := e2.Packs()[0].YaraBacktest; bt != nil {
		t.Fatalf("a partial run recorded %+v", bt)
	}
	// A yr pack the run could not match with (I7c) gets no backtest.
	// NotRun only counts for yr packs (TestScanNotRun).
	installYaraEngine(t, "broad", `rule decode { meta: severity = "medium" condition: true }`, "yr")
	if _, err := e2.SubmitScan(ctx, scan.Report{Files: 10, Previous: true, NotRun: map[string]string{"broad": "engine yr: scan.yr is not set"}}); err != nil {
		t.Fatal(err)
	}
	if bt := e2.Packs()[0].YaraBacktest; bt != nil {
		t.Fatalf("a pack that did not run recorded %+v", bt)
	}
	// A pack that is gone loses its backtest; a mixed pack keeps its log one.
	e2.SetPacks(nil, nil, []PackInfo{{ID: "broad", Version: 2, Hash: "h2", Rules: []string{"broad-decode"}, Backtest: &BacktestSummary{Fires: 7}}})
	if _, err := e2.SubmitScan(ctx, scan.Report{Files: 10, Previous: true}); err != nil {
		t.Fatal(err)
	}
	if p := e2.Packs()[0]; p.YaraBacktest == nil || p.Backtest == nil || p.Backtest.Fires != 7 {
		t.Fatalf("mixed pack %+v", p)
	}
	e2.SetPacks(nil, nil, []PackInfo{{ID: "other", Version: 1, Hash: "x", Rules: []string{"broad-decode"}}})
	if _, err := e2.SubmitScan(ctx, scan.Report{Files: 10, Previous: true}); err != nil {
		t.Fatal(err)
	}
	e2.scan.btMu.Lock()
	_, kept := e2.scan.backtests["broad"]
	e2.scan.btMu.Unlock()
	if kept {
		t.Fatal("a removed pack's backtest was kept")
	}
}

// reopenEngine starts another engine on the same store, as after a restart.
func reopenEngine(t *testing.T, st *store.Store, yml string) (*Engine, error) {
	t.Helper()
	ctx := context.Background()
	cfg, err := config.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	act := dryrun.New()
	_ = act.Provision(ctx, module.Deps{Log: slog.Default(), Clock: clock.Real{}}, module.EmptyConfig{})
	enf, _ := enforcer.NewLocal([]module.Actuator{act}, cfg.NeverTouch(), 0, clock.Real{}, slog.Default())
	e, err := New(ctx, cfg, Options{Store: st, Enforcer: enf, Sources: []NamedSource{}})
	if err != nil {
		t.Fatal(err)
	}
	return e, nil
}
