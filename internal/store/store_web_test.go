package store

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func seeded(t *testing.T) (*Store, time.Time) {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "w.db"), Options{Lossless: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	base := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	// 30 events over 30 minutes: 20 auth.fail from .1, 10 http.req from .2.
	for i := range 30 {
		ts := base.Add(time.Duration(i) * time.Minute)
		ev := model.Event{ID: model.NewID(ts), Time: ts, Source: "auth", Kind: model.KindAuthFail,
			SrcIP: netip.MustParseAddr("198.51.100.1"), User: "root", Raw: fmt.Sprintf("Failed password #%d 100%% sure", i)}
		if i%3 == 2 {
			ev.Source, ev.Kind, ev.SrcIP, ev.User, ev.Raw = "nginx", model.KindHTTPRequest, netip.MustParseAddr("198.51.100.2"), "", "GET /wp_login.php"
		}
		st.AppendEvent(ev)
	}
	st.Flush()
	return st, base
}

func TestQueryEventsFiltersAndPaging(t *testing.T) {
	ctx := context.Background()
	st, base := seeded(t)

	all, err := st.QueryEvents(ctx, module.EventQuery{})
	if err != nil || len(all) != 30 {
		t.Fatalf("all: %d %v", len(all), err)
	}
	if !all[0].Time.After(all[29].Time) {
		t.Fatal("want newest first")
	}

	// Paging with a cursor visits every row exactly once.
	seen := map[string]bool{}
	q := module.EventQuery{Limit: 7}
	for pages := 0; ; pages++ {
		page, err := st.QueryEvents(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range page {
			if seen[e.ID] {
				t.Fatalf("event %s returned twice", e.ID)
			}
			seen[e.ID] = true
		}
		if len(page) < q.Limit {
			break
		}
		q.Cursor = EventCursor(page[len(page)-1])
		if pages > 10 {
			t.Fatal("paging did not terminate")
		}
	}
	if len(seen) != 30 {
		t.Fatalf("paging saw %d events, want 30", len(seen))
	}

	if got, _ := st.QueryEvents(ctx, module.EventQuery{Source: "nginx"}); len(got) != 10 {
		t.Fatalf("source filter: %d", len(got))
	}
	if got, _ := st.QueryEvents(ctx, module.EventQuery{Since: base.Add(10 * time.Minute), Until: base.Add(20 * time.Minute)}); len(got) != 10 {
		t.Fatalf("time window: %d", len(got))
	}
	// LIKE wildcards in the search text are literals: "_" must not match "-" or ".".
	if got, _ := st.QueryEvents(ctx, module.EventQuery{Text: "wp_login"}); len(got) != 10 {
		t.Fatalf("text filter: %d", len(got))
	}
	if got, _ := st.QueryEvents(ctx, module.EventQuery{Text: "wp_logi_"}); len(got) != 0 {
		t.Fatalf("underscore should be literal, got %d", len(got))
	}
	if got, _ := st.QueryEvents(ctx, module.EventQuery{Text: "100% sure"}); len(got) != 20 {
		t.Fatalf("percent should be literal, got %d", len(got))
	}
	if _, err := st.QueryEvents(ctx, module.EventQuery{Cursor: "nonsense"}); err == nil {
		t.Fatal("bad cursor should error")
	}
}

func TestAggregates(t *testing.T) {
	ctx := context.Background()
	st, base := seeded(t)

	bs, err := st.EventHistogram(ctx, module.EventQuery{}, 10*time.Minute)
	if err != nil || len(bs) != 3 {
		t.Fatalf("histogram: %d buckets, %v", len(bs), err)
	}
	total := 0
	for i, b := range bs {
		if !b.Time.Equal(base.Add(time.Duration(i) * 10 * time.Minute)) {
			t.Fatalf("bucket %d starts at %s", i, b.Time)
		}
		total += b.Total
	}
	if total != 30 || bs[0].Counts[model.KindAuthFail] != 7 || bs[0].Counts[model.KindHTTPRequest] != 3 {
		t.Fatalf("histogram counts: total=%d first=%v", total, bs[0].Counts)
	}

	top, err := st.TopSources(ctx, module.EventQuery{}, 10)
	if err != nil || len(top) != 2 || top[0].SrcIP != "198.51.100.1" || top[0].Count != 20 {
		t.Fatalf("top sources: %+v %v", top, err)
	}
	if !top[0].First.Equal(base) || !top[0].Last.Equal(base.Add(28*time.Minute)) {
		t.Fatalf("first/last: %s %s", top[0].First, top[0].Last)
	}

	var asc []time.Time
	if err := st.ScanEvents(ctx, module.EventQuery{Kind: model.KindHTTPRequest}, func(e model.Event) bool {
		asc = append(asc, e.Time)
		return len(asc) < 4
	}); err != nil {
		t.Fatal(err)
	}
	if len(asc) != 4 || !asc[0].Before(asc[3]) {
		t.Fatalf("scan should be ascending and stoppable: %v", asc)
	}
}

func TestRuleHitsAndFilters(t *testing.T) {
	ctx := context.Background()
	st, base := seeded(t)
	for i, rule := range []string{"ssh-bruteforce", "ssh-bruteforce", "http-404-flood"} {
		ts := base.Add(time.Duration(i) * time.Minute)
		inc := &model.Incident{ID: model.NewID(ts), Key: fmt.Sprintf("src_ip:198.51.100.%d", i+1), Opened: ts, Updated: ts,
			Severity: model.Severity(i + 1), State: model.IncidentOpen,
			Signals: []model.Signal{{ID: model.NewID(ts), Time: ts, RuleID: rule, Key: "k"}}}
		if i == 2 {
			inc.State = model.IncidentClosed
		}
		if err := st.SaveIncident(ctx, inc); err != nil {
			t.Fatal(err)
		}
		a := model.Action{ID: model.NewID(ts), IncidentID: inc.ID, Kind: model.ActBlockIP, Target: fmt.Sprintf("198.51.100.%d", i+1),
			TTL: time.Hour, Status: model.ActionPending, Created: ts}
		if err := st.SaveAction(ctx, a, "ask", nil); err != nil {
			t.Fatal(err)
		}
	}
	hits, err := st.RuleHits(ctx, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if hits["ssh-bruteforce"].Hits != 2 || hits["http-404-flood"].Hits != 1 {
		t.Fatalf("rule hits: %+v", hits)
	}
	if !hits["ssh-bruteforce"].Last.Equal(base.Add(time.Minute)) {
		t.Fatalf("last fired: %s", hits["ssh-bruteforce"].Last)
	}

	if got, _ := st.FindIncidents(ctx, IncidentFilter{State: model.IncidentOpen}); len(got) != 2 {
		t.Fatalf("state filter: %d", len(got))
	}
	if got, _ := st.FindIncidents(ctx, IncidentFilter{MinSeverity: model.SevHigh}); len(got) != 1 {
		t.Fatalf("severity filter: %d", len(got))
	}
	if got, _ := st.FindActions(ctx, ActionFilter{Target: "198.51.100.2"}); len(got) != 1 {
		t.Fatalf("target filter: %d", len(got))
	}
	if _, err := st.GetActionRow(ctx, "missing"); err != ErrNotFound {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

// Events and incidents filter on the container they came from (R7).
func TestContainerFilters(t *testing.T) {
	ctx := context.Background()
	st, base := seeded(t)
	for i, c := range []string{"shop-web", "blog", "shop-web"} {
		ts := base.Add(time.Hour + time.Duration(i)*time.Second)
		st.AppendEvent(model.Event{ID: model.NewID(ts), Time: ts, Source: "containers", Kind: model.KindHTTPRequest,
			SrcIP: netip.MustParseAddr("198.51.100.3"), Fields: map[string]string{model.FieldContainer: c}, Raw: "GET /"})
	}
	st.Flush()
	if got, err := st.QueryEvents(ctx, module.EventQuery{Container: "shop-web"}); err != nil || len(got) != 2 {
		t.Fatalf("events: %d %v", len(got), err)
	}
	if n, err := st.CountEvents(ctx, module.EventQuery{Container: "nope"}); err != nil || n != 0 {
		t.Fatalf("count: %d %v", n, err)
	}
	for i, cs := range [][]string{{"shop-web", "blog"}, nil, {"blog"}} {
		inc := model.Incident{ID: fmt.Sprintf("inc-%d", i), Key: fmt.Sprintf("src_ip:198.51.100.%d", i+10), Opened: base, Updated: base, State: model.IncidentOpen, Containers: cs}
		if err := st.SaveIncident(ctx, &inc); err != nil {
			t.Fatal(err)
		}
	}
	for c, want := range map[string]int{"shop-web": 1, "blog": 2, "": 3, "x": 0} {
		got, err := st.FindIncidents(ctx, IncidentFilter{Container: c})
		if err != nil || len(got) != want {
			t.Errorf("incidents in %q: %d %v, want %d", c, len(got), err, want)
		}
	}
}
