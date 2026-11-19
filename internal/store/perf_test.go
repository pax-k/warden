package store

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "w.db"), Options{Lossless: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// plan returns SQLite's query plan for q.
func plan(t *testing.T, s *Store, q string, args ...any) string {
	t.Helper()
	rows, err := s.db.Query("EXPLAIN QUERY PLAN "+q, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		b.WriteString(detail + "\n")
	}
	return b.String()
}

// Filters that are set must reach the indexes: the old "(?=” OR src_ip=?)"
// form made every lookup scan the whole time range.
func TestQueriesUseIndexes(t *testing.T) {
	s := openTest(t)
	where, args := eventWhere(module.EventQuery{SrcIP: "198.51.100.1", Since: time.Unix(0, 0)})
	if p := plan(t, s, "SELECT id FROM events WHERE "+where, args...); !strings.Contains(p, "events_src_ip") {
		t.Errorf("src_ip lookup plan:\n%s", p)
	}
	where, args = eventWhere(module.EventQuery{Kind: "auth.fail", Since: time.Unix(0, 0)})
	if p := plan(t, s, "SELECT id FROM events WHERE "+where, args...); !strings.Contains(p, "events_kind") {
		t.Errorf("kind lookup plan:\n%s", p)
	}
	if p := plan(t, s, `SELECT data FROM incidents WHERE updated>=? AND key=? ORDER BY updated DESC LIMIT 5`, 0, "src_ip:198.51.100.1"); !strings.Contains(p, "incidents_key") {
		t.Errorf("incident key plan:\n%s", p)
	}
	if p := plan(t, s, `SELECT COUNT(*) FROM incidents WHERE state='open'`); !strings.Contains(p, "incidents_state") {
		t.Errorf("open incidents plan:\n%s", p)
	}
	if p := plan(t, s, `SELECT COALESCE(SUM(tokens_in+tokens_out),0) FROM chat_messages WHERE created>=?`, 0); !strings.Contains(p, "chat_messages_created") {
		t.Errorf("chat tokens plan:\n%s", p)
	}
	if p := plan(t, s, `SELECT COUNT(*) FROM (SELECT 1 FROM incidents WHERE key=? AND id<>? LIMIT ?)`, "k", "x", 10); !strings.Contains(p, "incidents_key") {
		t.Errorf("past incidents count plan:\n%s", p)
	}
}

func TestCountPastIncidents(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	t0 := time.Unix(1_700_000_000, 0)
	for i := range 5 {
		inc := &model.Incident{ID: fmt.Sprintf("i%d", i), Key: "src_ip:198.51.100.1", Opened: t0, Updated: t0.Add(time.Duration(i) * time.Minute)}
		if err := s.SaveIncident(ctx, inc); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SaveIncident(ctx, &model.Incident{ID: "other", Key: "src_ip:198.51.100.2", Opened: t0, Updated: t0}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		exclude string
		limit   int
		want    int
	}{{"i0", 1000, 4}, {"none", 1000, 5}, {"i0", 2, 2}} {
		if n, err := s.CountPastIncidents(ctx, "src_ip:198.51.100.1", tc.exclude, tc.limit); err != nil || n != tc.want {
			t.Errorf("exclude %s limit %d: %d, %v; want %d", tc.exclude, tc.limit, n, err, tc.want)
		}
	}
}

func TestSize(t *testing.T) {
	s := openTest(t)
	if s.Size() <= 0 {
		t.Fatalf("size %d", s.Size())
	}
	if s.Dir() == "" || s.Dir() == "." {
		t.Fatalf("dir %q", s.Dir())
	}
}

func TestPruneBatches(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	t0 := time.Unix(1_700_000_000, 0)
	for i := range pruneBatch*2 + 17 {
		s.AppendEvent(model.Event{ID: fmt.Sprintf("e%06d", i), Time: t0.Add(time.Duration(i) * time.Millisecond), Source: "s", Kind: "k",
			SrcIP: netip.MustParseAddr("198.51.100.1"), Raw: "x"})
	}
	s.AppendEvent(model.Event{ID: "keep", Time: t0.Add(time.Hour), Source: "s", Kind: "k", Raw: "x"})
	s.Flush()
	n, err := s.Prune(ctx, t0.Add(30*time.Minute))
	if err != nil || n != int64(pruneBatch*2+17) {
		t.Fatalf("pruned %d, %v", n, err)
	}
	if c, _ := s.Counts(ctx, t0); c["events"] != 1 {
		t.Fatalf("left %d events, want 1", c["events"])
	}
}

// An incident keeps only its latest unsent copy in the outbox.
func TestOutboxReplacesIncidentCopies(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	now := time.Now()
	for i := range 5 {
		if err := s.AppendOutbox(ctx, "incident", "inc1", now, []byte(fmt.Sprintf(`{"v":%d}`, i))); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.AppendOutbox(ctx, "action", "", now, []byte(`{}`))
	_ = s.AppendOutbox(ctx, "action", "", now, []byte(`{}`))
	rows, err := s.OutboxAfter(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var incidents, actions int
	for _, r := range rows {
		switch r.Kind {
		case "incident":
			incidents++
			if string(r.Data) != `{"v":4}` {
				t.Errorf("kept %s, want the latest", r.Data)
			}
		case "action":
			actions++
		}
	}
	if incidents != 1 || actions != 2 {
		t.Fatalf("incidents %d actions %d", incidents, actions)
	}
}

// Retention of incidents and actions is opt-in; applied and pending actions
// are never pruned.
func TestPruneHistory(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	old := time.Now().Add(-48 * time.Hour)
	for i, st := range []model.ActionStatus{model.ActionApplied, model.ActionPending, model.ActionExpired, model.ActionDenied} {
		a := model.Action{ID: fmt.Sprintf("a%d", i), Kind: model.ActBlockIP, Target: "198.51.100.1", Status: st, Created: old}
		if err := s.SaveAction(ctx, a, "", nil); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.PruneHistory(ctx, Retention{}); err != nil || len(n) != 0 {
		t.Fatalf("zero times must keep everything: %v %v", n, err)
	}
	if n, err := s.PruneHistory(ctx, Retention{Actions: time.Now().Add(-time.Hour)}); err != nil || n["actions"] != 2 {
		t.Fatalf("pruned %v, want the expired and denied ones: %v", n, err)
	}
	if rows, _ := s.ListActions(ctx, "", 10); len(rows) != 2 {
		t.Fatalf("left %d actions", len(rows))
	}
}
