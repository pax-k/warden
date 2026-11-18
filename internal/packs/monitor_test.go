package packs

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

const probePack = `
pack: {id: probe, version: 1}
threshold:
  - {id: probe-rule, match: {kind: auth.fail}, group_by: src_ip, count: 3, window: 1h, severity: high, propose: {kind: block_ip}}
`

func modeOf(e *core.Engine, rule string) string {
	for _, r := range e.RuleInfos() {
		if r.ID == rule {
			return r.Mode
		}
	}
	return "?"
}

func TestPromoteDemote(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	dir := t.TempDir()
	write(t, dir, "probe.yaml", probePack)
	r := newReloader(t, e, []string{dir}, st)
	r.Load(ctx)
	if modeOf(e, "probe-rule") != ModeMonitor {
		t.Fatal("new pack should start in monitor")
	}
	info, err := r.SetMode(ctx, "probe", ModeEnforce)
	if err != nil || info.Mode != ModeEnforce || !info.Promoted {
		t.Fatalf("promote: %v %+v", err, info)
	}
	if modeOf(e, "probe-rule") != ModeEnforce {
		t.Fatal("promotion not applied to the running rule")
	}
	if _, err := r.SetMode(ctx, "pathprobe-defaults", ModeMonitor); err == nil {
		t.Fatal("built-in packs cannot be demoted")
	}
	if _, err := r.SetMode(ctx, "nope", ModeEnforce); err == nil {
		t.Fatal("unknown pack")
	}

	// Survives a restart (same version)...
	r2 := newReloader(t, e, []string{dir}, st)
	r2.Load(ctx)
	if modeOf(e, "probe-rule") != ModeEnforce {
		t.Fatal("promotion lost after restart")
	}
	// ...but a new version starts again in its declared mode.
	write(t, dir, "probe.yaml", strings.Replace(probePack, "version: 1", "version: 2", 1))
	if _, err := r2.Reload(ctx, TriggerAPI); err != nil {
		t.Fatal(err)
	}
	if modeOf(e, "probe-rule") != ModeMonitor {
		t.Fatal("new pack version should be back in monitor until promoted")
	}
	if _, err := r2.SetMode(ctx, "probe", ModeEnforce); err != nil {
		t.Fatal(err)
	}
	if _, err := r2.SetMode(ctx, "probe", ModeMonitor); err != nil || modeOf(e, "probe-rule") != ModeMonitor {
		t.Fatal("demote")
	}
}

func seedFailures(t *testing.T, st *store.Store, ip string, n int, at time.Time) {
	t.Helper()
	for i := range n {
		ts := at.Add(time.Duration(i) * time.Second)
		st.AppendEvent(model.Event{ID: model.NewID(ts), Time: ts, Source: "auth", Kind: model.KindAuthFail, SrcIP: netip.MustParseAddr(ip), Raw: "x"})
	}
	st.Flush()
}

func TestBacktestOnLoad(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	now := time.Now()
	seedFailures(t, st, "198.51.100.30", 4, now.Add(-2*time.Hour))
	seedFailures(t, st, "198.51.100.31", 3, now.Add(-3*time.Hour))
	seedFailures(t, st, "198.51.100.32", 2, now.Add(-4*time.Hour))     // below count
	seedFailures(t, st, "198.51.100.33", 5, now.Add(-10*24*time.Hour)) // outside the window
	seedFailures(t, st, "127.0.0.1", 3, now.Add(-time.Hour))           // never_touch: refused

	dir := t.TempDir()
	write(t, dir, "probe.yaml", probePack)
	r := newReloader(t, e, []string{dir}, st)
	r.Load(ctx)
	r.WaitBacktests()
	var bt *core.BacktestSummary
	for _, p := range e.Packs() {
		if p.ID == "probe" {
			bt = p.Backtest
		}
	}
	if bt == nil || bt.Error != "" {
		t.Fatalf("no backtest attached: %+v", bt)
	}
	if bt.Fires != 3 || bt.Keys != 3 || bt.WouldBlock != 2 || bt.WouldDeny != 1 {
		t.Fatalf("backtest: %+v", bt)
	}
	full, ok := r.loadBacktest(ctx, "probe")
	if !ok || full.Result == nil || len(full.Result.Outcomes) != 3 {
		t.Fatalf("full result: %+v", full)
	}
	// An unchanged file is not backtested again on reload.
	before := full.Summary.At
	if _, err := r.Reload(ctx, TriggerAPI); err != nil {
		t.Fatal(err)
	}
	r.WaitBacktests()
	if again, _ := r.loadBacktest(ctx, "probe"); !again.Summary.At.Equal(before) {
		t.Fatal("unchanged pack was backtested again")
	}
}

func TestHTTPRoutes(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	seedFailures(t, st, "198.51.100.40", 3, time.Now().Add(-time.Hour))
	dir := t.TempDir()
	write(t, dir, "probe.yaml", probePack)
	r := newReloader(t, e, []string{dir}, st)
	r.Load(ctx)
	r.WaitBacktests()
	mux := http.NewServeMux()
	r.Register(st)(mux)
	do := func(method, path string, body string) (int, map[string]any) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(method, path, bytes.NewBufferString(body)))
		var v map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &v)
		return rec.Code, v
	}
	if code, v := do("POST", "/v1/packs/probe/promote", ""); code != 200 || v["mode"] != "enforce" {
		t.Fatalf("promote: %d %v", code, v)
	}
	if code, _ := do("POST", "/v1/packs/missing/promote", ""); code != 404 {
		t.Fatalf("unknown pack: %d", code)
	}
	if code, v := do("GET", "/v1/packs/probe/backtest", ""); code != 200 || v["summary"] == nil {
		t.Fatalf("backtest: %d %v", code, v)
	}
	if code, v := do("POST", "/v1/packs/backtest?since=7d", strings.Replace(probePack, "id: probe,", "id: candidate,", 1)); code != 200 || v["result"].(map[string]any)["would_block"].(float64) != 1 {
		t.Fatalf("ad-hoc backtest: %d %v", code, v)
	}
	if code, _ := do("POST", "/v1/packs/backtest", "pack: {id: x}"); code != 400 {
		t.Fatalf("invalid pack should be 400, got %d", code)
	}
	if code, _ := do("POST", "/v1/packs/backtest?since=400d", probePack); code != 400 {
		t.Fatalf("bad since should be 400, got %d", code)
	}
}
