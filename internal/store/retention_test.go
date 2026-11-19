package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

// The T3 proof: a store with 90 days of incidents prunes to a 30-day window
// and gets smaller on disk; with retention off nothing goes; incidents
// behind an active ban or a label survive.
func TestRetentionNinetyDays(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	now := time.Unix(1_800_000_000, 0)
	pad := strings.Repeat("x", 800)
	n := 0
	for day := range 90 {
		for i := range 40 {
			at := now.Add(-time.Duration(day)*24*time.Hour - time.Duration(i)*time.Minute)
			inc := &model.Incident{ID: fmt.Sprintf("i%02d-%02d", day, i), Key: fmt.Sprintf("src_ip:198.51.100.%d", i), Opened: at, Updated: at,
				State: model.IncidentClosed, Signals: []model.Signal{{ID: "s", Time: at, RuleID: "r", Summary: pad}}}
			if err := s.SaveIncident(ctx, inc); err != nil {
				t.Fatal(err)
			}
			n++
		}
	}
	// Old but protected: an active ban, a pending approval, a label, still open.
	if err := s.SaveAction(ctx, model.Action{ID: "ban", IncidentID: "i80-00", Kind: model.ActBlockIP, Target: "198.51.100.0", Status: model.ActionApplied, Created: now}, "", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveAction(ctx, model.Action{ID: "ask", IncidentID: "i81-00", Kind: model.ActBlockIP, Target: "198.51.100.0", Status: model.ActionPending, Created: now}, "", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveLabel(ctx, DecisionLabel{IncidentID: "i82-00", Label: "malicious", Actor: "op", Time: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveIncident(ctx, &model.Incident{ID: "open-old", Key: "k", Opened: now.Add(-80 * 24 * time.Hour), Updated: now.Add(-80 * 24 * time.Hour), State: model.IncidentOpen}); err != nil {
		t.Fatal(err)
	}
	if err := s.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}

	// Off: nothing is deleted.
	if got, err := s.PruneHistory(ctx, Retention{}); err != nil || len(got) != 0 {
		t.Fatalf("retention off deleted %v, %v", got, err)
	}
	if c := count(t, s, "incidents"); c != n+1 {
		t.Fatalf("retention off left %d of %d incidents", c, n+1)
	}

	before := s.Size()
	got, err := s.PruneHistory(ctx, Retention{Incidents: now.Add(-30 * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	// Days 0..29 are inside the window, as is i30-00 (exactly on the
	// cutoff); the 3 protected closed incidents stay too.
	if want := n - 30*40 - 1 - 3; got["incidents"] != int64(want) {
		t.Fatalf("pruned %d incidents, want %d", got["incidents"], want)
	}
	for _, id := range []string{"i80-00", "i81-00", "i82-00", "open-old", "i29-00"} {
		if _, err := s.GetIncident(ctx, id); err != nil {
			t.Errorf("%s was deleted: %v", id, err)
		}
	}
	if _, err := s.GetIncident(ctx, "i30-05"); err == nil {
		t.Error("i30-05 is past the window and was kept")
	}
	vacuumStep = 64 // many steps, each holding the write connection briefly
	t.Cleanup(func() { vacuumStep = 2048 })
	if err := s.IncrementalVacuum(ctx); err != nil {
		t.Fatal(err)
	}
	if free := pragmaInt(t, s, "freelist_count"); free != 0 {
		t.Fatalf("%d free pages left after the incremental vacuum", free)
	}
	if err := s.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	after := s.Size()
	t.Logf("store %d KiB → %d KiB after prune and incremental vacuum", before>>10, after>>10)
	if after >= before*6/10 {
		t.Fatalf("store did not shrink: %d → %d bytes", before, after)
	}
}

func pragmaInt(t *testing.T, s *Store, name string) int {
	t.Helper()
	var n int
	if err := s.w.QueryRow(`PRAGMA ` + name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func count(t *testing.T, s *Store, table string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRetentionPerTable(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	now := time.Unix(1_800_000_000, 0)
	old, recent := now.Add(-60*24*time.Hour), now.Add(-time.Hour)
	for _, run := range []struct {
		id string
		at time.Time
	}{{"r-old", old}, {"r-older", old.Add(-time.Hour)}, {"r-oldest", old.Add(-2 * time.Hour)}, {"r-new", recent}} {
		if err := s.SaveFindings(ctx, run.id, run.at, []model.Finding{{Auditor: "a", CheckID: "c", Title: "t"}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		id string
		at time.Time
	}{{"c-old", old}, {"c-new", recent}} {
		if err := s.CreateConversation(ctx, Conversation{ID: c.id, Created: c.at, Updated: c.at}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.AppendChat(ctx, c.id, ChatRow{Role: "user", View: []byte(`{}`), Created: c.at}, ""); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []struct{ id, status string }{{"d-rej", DraftRejected}, {"d-ret", DraftRetired}, {"d-app", DraftApproved}, {"d-pend", DraftPending}} {
		if err := s.SaveDraft(ctx, RuleDraft{ID: d.id, RuleID: d.id, YAML: "x", By: "chat", Status: DraftPending, Created: old}); err != nil {
			t.Fatal(err)
		}
		switch d.status {
		case DraftRejected, DraftApproved:
			if err := s.SetDraftStatus(ctx, d.id, DraftPending, d.status, old); err != nil {
				t.Fatal(err)
			}
		case DraftRetired:
			_ = s.SetDraftStatus(ctx, d.id, DraftPending, DraftApproved, old)
			if err := s.SetDraftStatus(ctx, d.id, DraftApproved, DraftRetired, old); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, id := range []string{"dl-old", "dl-labelled"} {
		if err := s.SaveDecision(ctx, DecisionRecord{ID: id, IncidentID: "i", Time: old, By: "analyst:x", Verdict: "malicious"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.SaveLabel(ctx, DecisionLabel{DecisionID: "dl-labelled", Label: "confirm", Actor: "op", Time: old}); err != nil {
		t.Fatal(err)
	}

	cut := now.Add(-30 * 24 * time.Hour)
	got, err := s.PruneHistory(ctx, Retention{Findings: cut, Chat: cut, Drafts: cut, Decisions: cut})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int64{"findings": 2, "chat": 1, "drafts": 2, "decisions": 1}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: pruned %d, want %d (all: %v)", k, got[k], v, got)
		}
	}
	// The two latest runs are kept even when they are old: a new run is
	// compared to the one before it.
	if got, _ := s.PruneHistory(ctx, Retention{Findings: now.Add(time.Hour)}); got["findings"] != 0 {
		t.Errorf("the latest audit runs were pruned")
	}
	if c := count(t, s, "findings"); c != 2 {
		t.Errorf("findings left %d, want the two latest runs'", c)
	}
	if c := count(t, s, "chat_messages"); c != 1 {
		t.Errorf("chat messages left %d, want 1 (cascade)", c)
	}
	if c := count(t, s, "decision_labels"); c != 1 {
		t.Errorf("labels must never be pruned, left %d", c)
	}
	var left []string
	rows, _ := s.db.Query(`SELECT id FROM rule_drafts ORDER BY id`)
	for rows.Next() {
		var id string
		_ = rows.Scan(&id)
		left = append(left, id)
	}
	rows.Close()
	if strings.Join(left, ",") != "d-app,d-pend" {
		t.Errorf("drafts left %v", left)
	}
}

func TestAutoVacuum(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	if m, err := s.AutoVacuum(ctx); err != nil || m != "incremental" {
		t.Fatalf("new store auto_vacuum %q, %v", m, err)
	}
	// A store made before T3 has none until it is vacuumed.
	path := filepath.Join(t.TempDir(), "old.db")
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE legacy (x INTEGER)`); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	old, err := Open(path, Options{Lossless: true})
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if m, _ := old.AutoVacuum(ctx); m != "none" {
		t.Fatalf("legacy store auto_vacuum %q, want none", m)
	}
	if err := old.Vacuum(ctx); err != nil {
		t.Fatal(err)
	}
	if m, _ := old.AutoVacuum(ctx); m != "incremental" {
		t.Fatalf("after vacuum %q, want incremental", m)
	}
}
