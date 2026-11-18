//go:build linux && itest

package nftables

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func nftSet(t *testing.T, name string) string {
	t.Helper()
	out, err := exec.Command("nft", "list", "set", "inet", "warden_itest", name).CombinedOutput()
	if err != nil {
		t.Fatalf("nft list set %s: %v\n%s", name, err, out)
	}
	return string(out)
}

func setAction(id, name string, prefixes ...string) model.Action {
	return model.Action{ID: id, Kind: model.ActBlockSet, Target: name, TTL: time.Hour,
		Set: &model.SetSpec{Hash: id, Count: len(prefixes), Prefixes: prefixes}}
}

// TestFeedSets: block_set fills the interval sets with the union of every
// feed, a new version replaces the old contents in one batch, revert removes
// only that feed, and reconcile rebuilds feeds and bans together.
func TestFeedSets(t *testing.T) {
	ctx := context.Background()
	a := &Actuator{}
	if err := a.Provision(ctx, module.Deps{}, yamlCfg(t, "table: warden_itest")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exec.Command("nft", "delete", "table", "inet", "warden_itest").Run() })
	ban := model.Receipt{Kind: model.ActBlockIP, Target: "198.51.100.5", Expires: time.Now().Add(time.Hour)}
	if err := a.Reconcile(ctx, []model.Receipt{ban}); err != nil {
		t.Fatal(err)
	}

	if _, err := a.Apply(ctx, setAction("v1", "drop", "203.0.113.0/24", "192.0.2.0/25", "2001:db8:1::/48")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(ctx, setAction("f1", "feodo", "198.18.0.10/32")); err != nil {
		t.Fatal(err)
	}
	s4, s6 := nftSet(t, "feeds4"), nftSet(t, "feeds6")
	for _, want := range []string{"203.0.113.0/24", "192.0.2.0/25", "198.18.0.10"} {
		if !strings.Contains(s4, want) {
			t.Fatalf("feeds4 lacks %s:\n%s", want, s4)
		}
	}
	if !strings.Contains(s6, "2001:db8:1::/48") {
		t.Fatalf("feeds6:\n%s", s6)
	}

	// A new version of "drop" replaces its old prefixes; feodo stays.
	if _, err := a.Apply(ctx, setAction("v2", "drop", "203.0.113.0/25")); err != nil {
		t.Fatal(err)
	}
	s4 = nftSet(t, "feeds4")
	if !strings.Contains(s4, "203.0.113.0/25") || strings.Contains(s4, "192.0.2.0/25") || !strings.Contains(s4, "198.18.0.10") {
		t.Fatalf("after swap:\n%s", s4)
	}
	if strings.Contains(nftSet(t, "feeds6"), "2001:db8") {
		t.Fatal("old v6 prefixes of the replaced version remain")
	}

	// Revert drops only that feed; the ban is untouched.
	if err := a.Revert(ctx, model.Receipt{Kind: model.ActBlockSet, Target: "drop"}); err != nil {
		t.Fatal(err)
	}
	s4 = nftSet(t, "feeds4")
	if strings.Contains(s4, "203.0.113") || !strings.Contains(s4, "198.18.0.10") {
		t.Fatalf("after revert:\n%s", s4)
	}
	if !strings.Contains(nftSet(t, "blocked4"), "198.51.100.5") {
		t.Fatal("revert of a feed touched a ban")
	}

	// Reboot: the table is gone; reconcile restores feeds and bans.
	_ = exec.Command("nft", "delete", "table", "inet", "warden_itest").Run()
	a.ready = false
	feed := model.Receipt{Kind: model.ActBlockSet, Target: "feodo", Expires: time.Now().Add(time.Hour), Set: &model.SetSpec{Hash: "f1", Count: 1, Prefixes: []string{"198.18.0.10/32"}}}
	if err := a.Reconcile(ctx, []model.Receipt{ban, feed}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(nftSet(t, "feeds4"), "198.18.0.10") || !strings.Contains(nftSet(t, "blocked4"), "198.51.100.5") {
		t.Fatal("reconcile did not restore feeds and bans")
	}
}

// TestLargeFeedSet: a feed of 60k prefixes (larger than Spamhaus DROP and
// blocklist.de together) loads and swaps within a few seconds.
func TestLargeFeedSet(t *testing.T) {
	ctx := context.Background()
	a := &Actuator{}
	if err := a.Provision(ctx, module.Deps{}, yamlCfg(t, "table: warden_itest")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exec.Command("nft", "delete", "table", "inet", "warden_itest").Run() })
	if err := a.Reconcile(ctx, nil); err != nil {
		t.Fatal(err)
	}
	var ps []string
	for i := 0; i < 60000; i++ { // every other /32 in 10.0.0.0/8: nothing merges
		ps = append(ps, fmt.Sprintf("10.%d.%d.%d/32", i>>15, (i>>7)&0xff, (i&0x7f)*2))
	}
	start := time.Now()
	if _, err := a.Apply(ctx, setAction("big1", "big", ps...)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(ctx, setAction("big2", "big", ps[:30000]...)); err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	if n := elemCount(t, "feeds4"); n != 30000 {
		t.Fatalf("feeds4 holds %d elements, want 30000", n)
	}
	t.Logf("60k load + 30k swap took %s", took)
	if took > 20*time.Second {
		t.Fatalf("too slow: %s", took)
	}
}

func elemCount(t *testing.T, set string) int {
	t.Helper()
	out, err := exec.Command("nft", "-j", "list", "set", "inet", "warden_itest", set).Output()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	for _, x := range doc.Nftables {
		if x.Set != nil {
			return len(x.Set.Elem)
		}
	}
	return 0
}
