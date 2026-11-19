package core

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/intel"

	_ "github.com/pax-k/warden/modules/enricher/iplist"
	_ "github.com/pax-k/warden/modules/enricher/warninglist"
)

// TestIntelListsAndCheck: the dashboard's intel view names each list's
// source and licence, says how fresh it is, and reports which lists contain
// an address now, as of each copy's download.
func TestIntelListsAndCheck(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	src := filepath.Join(dir, "bad.txt")
	if err := os.WriteFile(src, []byte("198.51.100.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	intelDir := filepath.Join(dir, "intel")
	downloaded := time.Now().Add(-time.Hour).Truncate(time.Second)
	lists := []intel.List{{Name: "bad", URL: "file://" + src}}
	if r := intel.Update(ctx, nil, intelDir, lists, downloaded, true); r[0].Err != nil {
		t.Fatal(r[0].Err)
	}
	e, _, _ := newTestEngine(t, strings.Replace(cfgYAML, "policy:\n  mode: enforce", `enrichers:
  - module: enricher.warninglist
  - module: enricher.iplist
    config:
      dir: `+intelDir+`
      lists:
        - {name: bad, url: "file://`+src+`", confidence: 2, licence_note: "test terms"}
        - {name: never-fetched, url: "file:///nonexistent"}
policy:
  mode: enforce`, 1))

	got := e.IntelLists()
	if len(got) != 2 {
		t.Fatalf("lists: %+v", got)
	}
	bad, missing := got[0], got[1]
	if bad.Name != "bad" || bad.State != intel.StateOK || bad.Prefixes != 1 || bad.Confidence != 2 ||
		bad.Licence != "test terms" || !strings.HasPrefix(bad.URL, "file://") || !bad.Updated.Equal(downloaded) || bad.Late {
		t.Errorf("bad: %+v", bad)
	}
	if missing.Name != "never-fetched" || missing.State != intel.StateMissing || missing.Problem == "" || !missing.Updated.IsZero() {
		t.Errorf("never-fetched: %+v", missing)
	}

	c := e.IntelCheck(netip.MustParseAddr("198.51.100.9"))
	if len(c.Lists) != 1 || c.Lists[0].List != "bad" || c.Lists[0].Confidence != 2 || !c.Lists[0].Updated.Equal(downloaded) {
		t.Errorf("listed address: %+v", c)
	}
	if c := e.IntelCheck(netip.MustParseAddr("192.0.2.1")); len(c.Lists) != 0 || c.Lists == nil {
		t.Errorf("unlisted address should give an empty, non-nil list: %+v", c)
	}
	// Cloudflare is on a bundled warninglist.
	if c := e.IntelCheck(netip.MustParseAddr("104.16.0.1")); len(c.Benign) == 0 {
		t.Errorf("warninglist hit missing: %+v", c)
	}
}

// TestIntelListsWithoutEnricher: no IP lists configured gives an empty view.
func TestIntelListsWithoutEnricher(t *testing.T) {
	e, _, _ := newTestEngine(t, cfgYAML)
	if l := e.IntelLists(); l == nil || len(l) != 0 {
		t.Errorf("IntelLists = %#v, want empty", l)
	}
	if c := e.IntelCheck(netip.MustParseAddr("198.51.100.9")); len(c.Lists) != 0 {
		t.Errorf("IntelCheck = %+v", c)
	}
}
