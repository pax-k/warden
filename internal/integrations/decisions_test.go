package integrations

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/enforcer"
	"github.com/pax-k/warden/internal/intel"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/modules/actuator/dryrun"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"

	_ "github.com/pax-k/warden/modules/enricher/iplist"
)

// bouncerDecision mirrors the CrowdSec bouncer library's models.Decision
// (pointer fields, as decoded by go-cs-bouncer's StreamBouncer).
type bouncerDecision struct {
	Duration *string `json:"duration"`
	ID       int64   `json:"id"`
	Origin   *string `json:"origin"`
	Scenario *string `json:"scenario"`
	Scope    *string `json:"scope"`
	Type     *string `json:"type"`
	Value    *string `json:"value"`
	UUID     string  `json:"uuid"`
	Until    string  `json:"until"`
}

type streamResponse struct {
	New     []*bouncerDecision `json:"new"`
	Deleted []*bouncerDecision `json:"deleted"`
}

func get(t *testing.T, h http.Handler, path, key string, out any) int {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	req.Header.Set("X-Api-Key", key)
	req.Header.Set("User-Agent", "crowdsec-nginx-bouncer/v1.0.8")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if out != nil && rec.Code == 200 {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("%s: %v: %s", path, err, rec.Body.String())
		}
	}
	return rec.Code
}

func values(ds []*bouncerDecision) string {
	var v []string
	for _, d := range ds {
		v = append(v, *d.Scope+":"+*d.Value)
	}
	return strings.Join(v, ",")
}

func TestDecisionsStream(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	feed := filepath.Join(dir, "feed.txt")
	secret := filepath.Join(dir, "secret.txt")
	os.WriteFile(feed, []byte("203.0.113.0/24\n"), 0o644)
	os.WriteFile(secret, []byte("192.0.2.0/24\n"), 0o644)
	lists := []intel.List{{Name: "open-feed", URL: "file://" + feed, BlockSet: true}, {Name: "closed-feed", URL: "file://" + secret, BlockSet: true, NoRedistribute: true}}
	intelDir := filepath.Join(dir, "intel")
	for _, r := range intel.Update(ctx, nil, intelDir, lists, time.Now(), true) {
		if r.Err != nil {
			t.Fatal(r.Err)
		}
	}
	cfg, err := config.Parse([]byte(`
host: test
parsers: [{module: parser.sshd}]
enrichers:
  - module: enricher.iplist
    config:
      dir: ` + intelDir + `
      lists:
        - {name: open-feed, url: "file://` + feed + `", block_set: true}
        - {name: closed-feed, url: "file://` + secret + `", block_set: true, no_redistribute: true}
policy: {mode: enforce, default: auto}
enforcer: {actuators: [{module: actuator.dryrun}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	st, _ := store.Open(filepath.Join(dir, "w.db"), store.Options{Lossless: true})
	defer st.Close()
	act := dryrun.New()
	_ = act.Provision(ctx, module.Deps{Log: slog.Default(), Clock: clock.Real{}}, module.EmptyConfig{})
	enf, _ := enforcer.NewLocal([]module.Actuator{act}, cfg.NeverTouch(), 0, clock.Real{}, slog.Default())
	e, err := core.New(ctx, cfg, core.Options{Store: st, Enforcer: enf, Sources: []core.NamedSource{}})
	if err != nil {
		t.Fatal(err)
	}
	h := New(e, slog.Default()).Handler()
	bouncer, _, _ := e.CreateKey(ctx, "nginx-bouncer", []string{core.ScopeDecisionsRead})
	soar, _, _ := e.CreateKey(ctx, "soar", []string{core.ScopeProposalsWrite})

	if row, err := e.Propose(ctx, model.Proposal{Kind: model.ActBlockIP, Target: "198.51.100.10", TTL: time.Hour, By: "rule:t"}, ""); err != nil || row.Action.Status != model.ActionApplied {
		t.Fatalf("ban: %+v %v", row, err)
	}
	if _, err := e.Propose(ctx, model.Proposal{Kind: model.ActBlockIP, Target: "198.51.100.11", TTL: time.Hour, By: "analyst:x"}, ""); err != nil {
		t.Fatal(err) // pending: must not be served
	}
	for _, f := range []string{"open-feed", "closed-feed"} {
		if _, err := e.SetFeedMode(ctx, f, core.FeedEnforce); err != nil {
			t.Fatal(err)
		}
	}

	if code := get(t, h, "/v1/decisions/stream?startup=true", soar, nil); code != 403 {
		t.Fatalf("wrong scope: %d", code)
	}
	var r streamResponse
	get(t, h, "/v1/decisions/stream?startup=true", bouncer, &r)
	if values(r.New) != "Ip:198.51.100.10,Range:203.0.113.0/24" && values(r.New) != "Range:203.0.113.0/24,Ip:198.51.100.10" {
		t.Fatalf("startup: %s (pending and no_redistribute feeds must not appear)", values(r.New))
	}
	d := r.New[0]
	if *d.Type != "ban" || *d.Origin != "warden" || d.UUID == "" || d.ID <= 0 || !strings.HasSuffix(*d.Duration, "s") || d.Until == "" || r.Deleted != nil {
		t.Fatalf("decision shape: %+v %+v", *d, r)
	}
	// Nothing changed: both sides null.
	var r2 map[string]json.RawMessage
	get(t, h, "/v1/decisions/stream", bouncer, &r2)
	if string(r2["new"]) != "null" || string(r2["deleted"]) != "null" {
		t.Fatalf("no change: %s %s", r2["new"], r2["deleted"])
	}
	// Unban: the ban comes back as deleted.
	if _, err := e.Unban(ctx, "198.51.100.10"); err != nil {
		t.Fatal(err)
	}
	var r3 streamResponse
	get(t, h, "/v1/decisions/stream", bouncer, &r3)
	if r3.New != nil || values(r3.Deleted) != "Ip:198.51.100.10" {
		t.Fatalf("after unban: new %s deleted %s", values(r3.New), values(r3.Deleted))
	}
	// Live mode and scope filters.
	var live []*bouncerDecision
	get(t, h, "/v1/decisions?ip=203.0.113.77", bouncer, &live)
	if values(live) != "Range:203.0.113.0/24" {
		t.Fatalf("live: %s", values(live))
	}
	var none json.RawMessage
	get(t, h, "/v1/decisions?ip=192.0.2.9", bouncer, &none)
	if string(none) != "null\n" && string(none) != "null" {
		t.Fatalf("no decision must be null, got %s", none)
	}
	var ipOnly streamResponse
	get(t, h, "/v1/decisions/stream?startup=true&scopes=ip", bouncer, &ipOnly)
	if ipOnly.New != nil {
		t.Fatalf("scopes=ip after unban: %s", values(ipOnly.New))
	}
}
