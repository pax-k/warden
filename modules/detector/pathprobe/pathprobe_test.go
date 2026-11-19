package pathprobe

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func TestProbe(t *testing.T) {
	d := &Detector{}
	if err := d.Provision(context.Background(), module.Deps{}, module.EmptyConfig{}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	req := func(ip, path string, s int) *model.Event {
		return &model.Event{Time: t0.Add(time.Duration(s) * time.Second), Kind: model.KindHTTPRequest,
			SrcIP: netip.MustParseAddr(ip), Fields: map[string]string{"path": path, "uri": path}}
	}
	if s := d.Observe(req("192.0.2.1", "/about", 0)); len(s) != 0 {
		t.Fatal("benign path fired")
	}
	if s := d.Observe(req("198.51.100.1", "/.env", 1)); len(s) != 0 {
		t.Fatal("single .env (weight 2) should not reach threshold 3")
	}
	s := d.Observe(req("198.51.100.1", "/.git/config", 2))
	if len(s) != 1 || s[0].Proposes[0].Target != "198.51.100.1" {
		t.Fatalf("expected one signal, got %+v", s)
	}
	if s := d.Observe(req("198.51.100.2", "/index.php?f=../../etc/passwd", 3)); len(s) != 1 {
		t.Fatal("traversal should fire on one hit")
	}

	// Weight-1 patterns count only when the server did not answer with the
	// resource; weight 2+ count whatever the status.
	status := func(e *model.Event, code string) *model.Event { e.Fields["status"] = code; return e }
	for i, p := range []string{"/wp-login.php", "/wp-admin/load-styles.php", "/xmlrpc.php", "/wp-admin/"} {
		if s := d.Observe(status(req("192.0.2.9", p, 10+i), []string{"200", "200", "200", "302"}[i])); len(s) != 0 {
			t.Fatalf("answered weight-1 request %s scored", p)
		}
	}
	for i, p := range []string{"/wp-login.php", "/xmlrpc.php"} {
		d.Observe(status(req("198.51.100.3", p, 20+i), "404"))
	}
	if s := d.Observe(status(req("198.51.100.3", "/wp-admin/", 22), "404")); len(s) != 1 {
		t.Fatal("three unanswered weight-1 probes should fire")
	}
	d.Observe(status(req("198.51.100.4", "/.env", 30), "200"))
	if s := d.Observe(status(req("198.51.100.4", "/.git/config", 31), "200")); len(s) != 1 {
		t.Fatal("weight-2 probes must count even when answered")
	}
}

// A configured kind, fields and key: probes in an application's own events,
// scored per user. Nothing is proposed for a key that is not an address.
func TestConfiguredKindAndKey(t *testing.T) {
	d, err := New("app-probe", []Pattern{{Contains: "/admin/export", Weight: 3}}, Options{
		Kind: "custom.api_call", Fields: Fields{Path: "route", URI: "target", Status: "code"}, Key: "user",
		Labels: &model.Labels{Confidence: 1, Spoofable: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ev := func(kind, user, route string) *model.Event {
		return &model.Event{Time: t0, Kind: kind, User: user, Fields: map[string]string{"route": route, "code": "403"}}
	}
	if s := d.Observe(ev(model.KindHTTPRequest, "bob", "/admin/export")); len(s) != 0 {
		t.Fatal("other kind scored")
	}
	if s := d.Observe(ev("custom.api_call", "", "/admin/export")); len(s) != 0 {
		t.Fatal("event without a key scored")
	}
	s := d.Observe(ev("custom.api_call", "bob", "/Admin/Export"))
	if len(s) != 1 || s[0].Key != "user:bob" || len(s[0].Proposes) != 0 || s[0].Labels.Spoofable != 2 {
		t.Fatalf("got %+v", s)
	}
	if _, err := New("x", []Pattern{{Contains: "/a"}}, Options{Kind: "nope"}); err == nil {
		t.Fatal("undeclared kind accepted")
	}
	if _, err := New("x", []Pattern{{Contains: "/a"}}, Options{Labels: &model.Labels{Confidence: 9}}); err == nil {
		t.Fatal("bad labels accepted")
	}
}
