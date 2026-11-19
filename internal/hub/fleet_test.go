package hub

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/export"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
)

// The fleet view: each host's incidents and bans, and a ban host 1's
// operator approved shown as pending on host 2.
func TestFleet(t *testing.T) {
	f := newHub(t)
	ctx := context.Background()
	for _, h := range []string{"web1", "web2"} {
		x := exporter(t, f.srv.URL, "HUB_KEY_"+strings.ToUpper(h), f.key(t, h), h)
		recs := batch(h)
		if h == "web2" {
			at := t0.Add(2 * time.Minute)
			shared := model.Action{ID: "act-shared", Kind: model.ActBlockIP, Target: "203.0.113.9", TTL: time.Hour,
				Status: model.ActionPending, By: "hub:web1", Reason: "approved on web1 by web:alice"}
			recs = append(recs, export.Action(shared, "ask", h, "dev", at))
		}
		if err := x.Export(ctx, recs); err != nil {
			t.Fatal(err)
		}
	}
	fl, err := f.st.Fleet(ctx, t0.Add(5*time.Minute), map[string]string{"web1": "https://web1.example:9478"})
	if err != nil || len(fl.Hosts) != 2 {
		t.Fatalf("%v %+v", err, fl)
	}
	w1, w2 := fl.Hosts[0], fl.Hosts[1]
	if w1.Name != "web1" || w1.Dashboard != "https://web1.example:9478" || w1.OpenIncidents != 1 || len(w1.Incidents) != 1 || len(w1.Bans) != 1 || len(w1.Pending) != 0 {
		t.Fatalf("web1 %+v", w1)
	}
	if w2.Dashboard != "" || len(w2.Pending) != 1 || w2.Pending[0].Origin != "web1" || w2.Pending[0].Target != "203.0.113.9" {
		t.Fatalf("web2 %+v", w2)
	}
	// Over the API, with the operator token only.
	var got Fleet
	if code := get(t, f.srv.URL+"/hub/v1/fleet", "op-token", &got); code != 200 || got.Customer != "acme" || len(got.Hosts) != 2 {
		t.Fatalf("%d %+v", code, got)
	}
	if code := get(t, f.srv.URL+"/hub/v1/fleet", "nope", nil); code != 401 {
		t.Fatalf("no token: %d", code)
	}
}

func TestDashboardsConfig(t *testing.T) {
	for _, u := range []string{"javascript:alert(1)", "ftp://x", "web1"} {
		c := &Config{Dashboards: map[string]string{"web1": u}}
		if err := c.check(); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
}

// The dashboard in hub mode: /api/session says so, the login takes the
// operator token, and its API is the fleet view only.
func TestFleetDashboard(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cfg := &Config{Customer: "acme"}
	_ = cfg.check()
	token := "op-token-0123456789"
	hs := NewServer(cfg, st, slog.New(slog.NewTextHandler(io.Discard, nil)), clock.NewFake(t0), token)
	if err := hs.EnableDashboard(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(hs.Handler())
	defer srv.Close()
	var sess struct{ Mode string }
	if code := get(t, srv.URL+"/api/session", "", &sess); code != 200 || sess.Mode != "hub" {
		t.Fatalf("session %d %+v", code, sess)
	}
	if code := get(t, srv.URL+"/api/v1/fleet", "", nil); code != 401 {
		t.Fatalf("fleet without a session: %d", code)
	}
	resp, err := http.Post(srv.URL+"/api/login", "application/json", strings.NewReader(`{"token":"`+token+`"}`))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("login %v %v", err, resp)
	}
	resp.Body.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/api/v1/fleet", nil)
	for _, c := range resp.Cookies() {
		req.AddCookie(c)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("fleet %v %v", err, resp)
	}
	var f Fleet
	_ = json.NewDecoder(resp.Body).Decode(&f)
	resp.Body.Close()
	if f.Customer != "acme" || f.Hosts == nil {
		t.Fatalf("fleet %+v", f)
	}
	// The hub API itself is unchanged.
	if code := get(t, srv.URL+"/hub/v1/fleet", token, nil); code != 200 {
		t.Fatalf("/hub/v1/fleet %d", code)
	}
	// A short token: no dashboard, and the API still serves.
	short := NewServer(cfg, st, slog.New(slog.NewTextHandler(io.Discard, nil)), clock.NewFake(t0), "short")
	if err := short.EnableDashboard(); err == nil {
		t.Fatal("dashboard with a short token")
	}
}
