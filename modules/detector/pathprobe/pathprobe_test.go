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
}
