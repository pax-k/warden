package iplist

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/intel"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func provision(t *testing.T, cfg string, now time.Time) *Enricher {
	t.Helper()
	var n yaml.Node
	if err := yaml.Unmarshal([]byte(cfg), &n); err != nil {
		t.Fatal(err)
	}
	e := &Enricher{}
	if err := e.Provision(context.Background(), module.Deps{Clock: clock.NewFake(now)}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestEnrich(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	for name, body := range map[string]string{"spamhaus-drop": "1.19.0.0/16\n", "mine": "1.19.5.0/24\n198.51.100.0/24\n", "tor-exits": "192.0.2.80\n"} {
		src := filepath.Join(dir, name+".src")
		os.WriteFile(src, []byte(body), 0o644)
		l := intel.List{Name: name, URL: "file://" + src, Format: "plain", Confidence: 2}
		if r := intel.Update(context.Background(), nil, dir, []intel.List{l}, now, true); r[0].Err != nil {
			t.Fatal(r[0].Err)
		}
	}
	e := provision(t, fmt.Sprintf(`
dir: %s
lists:
  - spamhaus-drop
  - { name: mine, url: "https://example.org/mine.txt", confidence: 1 }
  - tor-exits
  - feodo   # configured but never downloaded: ignored
`, dir), now)
	ev := func(ip string) *model.Event { return &model.Event{SrcIP: netip.MustParseAddr(ip)} }

	a := ev("1.19.5.9")
	e.Enrich(a)
	if a.Fields["intel.lists"] != "mine,spamhaus-drop" || a.Fields["intel.confidence"] != "3" || a.Fields["intel.count"] != "2" {
		t.Fatalf("fields: %v", a.Fields)
	}
	b := ev("198.51.100.4")
	e.Enrich(b)
	if b.Fields["intel.lists"] != "mine" || b.Fields["intel.confidence"] != "1" || b.Fields["intel.count"] != "1" || b.Fields["net.anon"] != "" {
		t.Fatalf("custom list confidence: %v", b.Fields)
	}
	tor := ev("192.0.2.80")
	e.Enrich(tor)
	if tor.Fields["net.anon"] != "tor" || tor.Fields["intel.lists"] != "" || tor.Fields["intel.count"] != "" {
		t.Fatalf("tor exit: %v", tor.Fields)
	}
	for _, ip := range []string{"8.8.8.8", "10.1.2.3"} {
		c := ev(ip)
		e.Enrich(c)
		if c.Fields != nil {
			t.Fatalf("%s should not be marked: %v", ip, c.Fields)
		}
	}
	if len(e.Status()) != 3 {
		t.Fatalf("status: %+v", e.Status())
	}
	states := map[string]string{}
	for _, st := range e.ListStatuses() {
		states[st.Name] = st.State
	}
	if len(states) != 4 || states["feodo"] != intel.StateMissing || states["tor-exits"] != intel.StateOK {
		t.Fatalf("list statuses for health: %v", states)
	}
}

func TestConfigErrors(t *testing.T) {
	for _, cfg := range []string{"lists: []", "lists: [nope]", "lists: [feodo, feodo]"} {
		var n yaml.Node
		yaml.Unmarshal([]byte(cfg), &n)
		if err := (&Enricher{}).Provision(context.Background(), module.Deps{}, n.Content[0]); err == nil {
			t.Errorf("%q accepted", cfg)
		}
	}
}
