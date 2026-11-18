package warninglist

import (
	"context"
	"net/netip"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func provision(t *testing.T, cfg string) (*Enricher, error) {
	t.Helper()
	var c module.Config = module.EmptyConfig{}
	if cfg != "" {
		var n yaml.Node
		if err := yaml.Unmarshal([]byte(cfg), &n); err != nil {
			t.Fatal(err)
		}
		c = n.Content[0]
	}
	e := &Enricher{}
	return e, e.Provision(context.Background(), module.Deps{}, c)
}

func TestBundledLists(t *testing.T) {
	b, err := Bundled()
	if err != nil || b.Licence != "CC0 1.0" || len(b.Lists) < 10 {
		t.Fatalf("bundle: %v %+v", err, b.Licence)
	}
	for _, l := range b.Lists {
		if len(l.CIDRs) == 0 {
			t.Errorf("list %s is empty", l.Name)
		}
	}
	e, err := provision(t, "")
	if err != nil {
		t.Fatal(err)
	}
	ev := &model.Event{SrcIP: netip.MustParseAddr("104.16.1.1")}
	e.Enrich(ev)
	if ev.Fields["intel.benign"] != "cloudflare" {
		t.Fatalf("cloudflare address: %v", ev.Fields)
	}
	if got := e.Benign(netip.MustParseAddr("66.249.66.1")); len(got) != 1 || got[0] != "googlebot" {
		t.Fatalf("googlebot: %v", got)
	}
	other := &model.Event{SrcIP: netip.MustParseAddr("198.51.100.1")}
	e.Enrich(other)
	if other.Fields != nil {
		t.Fatal("unlisted address marked")
	}
}

func TestCategoriesAndExclude(t *testing.T) {
	e, err := provision(t, "categories: [crawler]\nexclude: [openai-gptbot]")
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Benign(netip.MustParseAddr("104.16.1.1"))) != 0 || len(e.Benign(netip.MustParseAddr("66.249.66.1"))) != 1 {
		t.Fatal("category filter not applied")
	}
	for _, bad := range []string{"categories: [vpn]", "exclude: [nope]"} {
		if _, err := provision(t, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
