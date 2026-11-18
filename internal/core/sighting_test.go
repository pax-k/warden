package core

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"

	_ "github.com/pax-k/warden/modules/notifier/sighting"
)

func TestRejectSendsNegativeSighting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.jsonl")
	e, st, _ := newTestEngine(t, cfgYAML+"notifiers:\n  - module: notifier.capture\n  - module: notifier.sighting\n    config: {target: stix-file, path: "+path+"}\n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.rep.Run(ctx)
	bruteforce(ctx, e, "198.51.100.130", 3) // pending ban (default ask)
	rows, _ := st.ActionsFor(ctx, model.ActBlockIP, "198.51.100.130", model.ActionPending)
	if len(rows) != 1 {
		t.Fatalf("pending: %+v", rows)
	}
	if _, err := e.Reject(ctx, rows[0].Action.ID); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		b, _ := os.ReadFile(path)
		if strings.Contains(string(b), `"x_opencti_negative":true`) && strings.Contains(string(b), "198.51.100.130") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no negative sighting written: %s", b)
		}
		time.Sleep(20 * time.Millisecond)
	}
	capturedMu.Lock()
	defer capturedMu.Unlock()
	for _, r := range captured {
		if model.FeedbackReport(r.Kind) {
			t.Fatal("a notifier without a filter must not get operator feedback")
		}
	}
	_ = store.ErrNotFound
}
