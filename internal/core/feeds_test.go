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
	"github.com/pax-k/warden/pkg/model"

	_ "github.com/pax-k/warden/modules/enricher/iplist"
	_ "github.com/pax-k/warden/modules/enricher/warninglist"
)

// TestFeedLifecycle: a block_set list starts in monitor and reports what it
// would drop; promoted, it becomes a block_set without the never_touch and
// warninglisted ranges; a new version replaces the old one in one step; and
// demoting removes it.
func TestFeedLifecycle(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	src := filepath.Join(dir, "feed.txt")
	write := func(s string) {
		if err := os.WriteFile(src, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// 203.0.113.0/24 overlaps never_touch; 104.16.0.0/16 is Cloudflare (warninglist).
	write("203.0.113.0/24\n198.51.100.0/24\n104.16.0.0/16\n")
	lists := []intel.List{{Name: "test-feed", URL: "file://" + src, BlockSet: true}}
	intelDir := filepath.Join(dir, "intel")
	if r := intel.Update(ctx, nil, intelDir, lists, time.Now(), true); r[0].Err != nil {
		t.Fatal(r[0].Err)
	}
	e, st, act := newTestEngine(t, strings.Replace(cfgYAML, "policy:\n  mode: enforce", `enrichers:
  - module: enricher.warninglist
  - module: enricher.iplist
    config:
      dir: `+intelDir+`
      lists: [{name: test-feed, url: "file://`+src+`", block_set: true}]
policy:
  never_touch: [203.0.113.128/25]
  mode: enforce`, 1))
	now := time.Now()
	for _, ip := range []string{"198.51.100.9", "198.51.100.9", "203.0.113.200", "192.0.2.1"} {
		st.AppendEvent(model.Event{ID: model.NewID(now), Time: now, Source: "t", Kind: model.KindAuthFail, SrcIP: mustAddr(ip), Raw: "x"})
	}
	st.Flush()

	e.syncFeeds(ctx)
	f := e.Feeds()
	if len(f) != 1 || f[0].Mode != FeedMonitor || f[0].Listed != 3 || f[0].Cut != 2 || f[0].WouldDrop != 2 || f[0].WouldDropSources != 1 || f[0].ActionID != "" {
		t.Fatalf("monitor: %+v", f)
	}
	if len(act.Active()) != 0 {
		t.Fatal("a feed in monitor mode must not block")
	}

	got, err := e.SetFeedMode(ctx, "test-feed", FeedEnforce)
	if err != nil || got.Status != string(model.ActionApplied) || got.Problem != "" {
		t.Fatalf("promote: %+v %v", got, err)
	}
	if _, ok := act.Active()["test-feed"]; !ok {
		t.Fatal("promoted feed not applied")
	}
	rows, _ := st.ActionsFor(ctx, model.ActBlockSet, "test-feed", model.ActionApplied)
	if len(rows) != 1 || rows[0].Receipt.Set == nil || rows[0].Receipt.Set.Count == 0 {
		t.Fatalf("applied rows: %+v", rows)
	}
	first := rows[0]
	prefixes, err := st.FeedSet(ctx, "test-feed", first.Receipt.Set.Hash)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(prefixes, ",")
	if joined != "198.51.100.0/24,203.0.113.0/25" {
		t.Fatalf("set content: %s (never_touch and Cloudflare must be cut out)", joined)
	}

	// No change: no new action, and the list is not parsed and split again.
	hits := e.Metrics.Get("warden_feed_split_cache_hits_total")
	e.syncFeeds(ctx)
	if e.Metrics.Get("warden_feed_split_cache_hits_total") <= hits {
		t.Fatal("unchanged list was parsed again")
	}
	if rows, _ := st.ActionsFor(ctx, model.ActBlockSet, "test-feed", model.ActionApplied); len(rows) != 1 || rows[0].Action.ID != first.Action.ID {
		t.Fatalf("unchanged feed re-applied: %+v", rows)
	}

	// New content: a new version replaces the old one.
	write("198.51.100.0/24\n192.0.2.0/24\n")
	intel.Update(ctx, nil, intelDir, lists, time.Now(), true)
	e.syncFeeds(ctx)
	applied, _ := st.ActionsFor(ctx, model.ActBlockSet, "test-feed", model.ActionApplied)
	old, _, _ := st.GetAction(ctx, first.Action.ID)
	if len(applied) != 1 || applied[0].Action.ID == first.Action.ID || old.Status != model.ActionReverted {
		t.Fatalf("replace: applied %d, old %s", len(applied), old.Status)
	}

	// A list file that goes away is reported, not served from the cache.
	lp, _ := intel.Paths(intelDir, "test-feed")
	saved, err := os.ReadFile(lp)
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(lp)
	e.syncFeeds(ctx)
	if f := e.Feeds(); len(f) != 1 || f[0].Problem == "" {
		t.Fatalf("missing list file: %+v", f)
	}
	if err := os.WriteFile(lp, saved, 0o644); err != nil {
		t.Fatal(err)
	}
	e.syncFeeds(ctx)

	// Reconcile sends the prefixes of the active set again.
	rs, _ := st.ActiveReceipts(ctx, time.Now())
	rs = e.fillFeedReceipts(ctx, rs)
	if len(rs) != 1 || rs[0].Set == nil || strings.Join(rs[0].Set.Prefixes, ",") != "192.0.2.0/24,198.51.100.0/24" {
		t.Fatalf("reconcile receipts: %+v", rs)
	}
	if bans, _ := e.ActiveBans(ctx); len(bans) != 0 {
		t.Fatalf("feed sets must not be listed as bans: %+v", bans)
	}

	// Demote: the set goes, the feed keeps reporting.
	got, err = e.SetFeedMode(ctx, "test-feed", FeedMonitor)
	if err != nil || got.Mode != FeedMonitor || got.ActionID != "" {
		t.Fatalf("demote: %+v %v", got, err)
	}
	if _, ok := act.Active()["test-feed"]; ok {
		t.Fatal("demoted feed still applied")
	}
	if _, err := e.SetFeedMode(ctx, "nope", FeedEnforce); err != ErrNoFeed {
		t.Fatalf("unknown feed: %v", err)
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }
