package core

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

type captureExporter struct {
	mu    sync.Mutex
	fail  int // fail this many batches first
	got   []module.ExportRecord
	calls int
}

func (c *captureExporter) Provision(context.Context, module.Deps, module.Config) error { return nil }
func (c *captureExporter) Export(_ context.Context, b []module.ExportRecord) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	if c.fail > 0 {
		c.fail--
		return errors.New("SIEM down")
	}
	c.got = append(c.got, b...)
	return nil
}

var testExporter = &captureExporter{fail: 1}

func init() { module.Register("exporter.capture", func() module.Module { return testExporter }) }

// TestExport: incidents, actions and audit changes reach the exporter as
// OCSF, at least once: a failed batch is sent again and the cursor only
// moves after success.
func TestExport(t *testing.T) {
	ctx := context.Background()
	e, st, _ := newTestEngine(t, cfgYAML+"exporters: [{module: exporter.capture}]\n")
	bruteforce(ctx, e, "198.51.100.120", 3) // incident + pending ban (default ask)
	e.outboxFinding(ctx, model.Finding{Auditor: "auditor.sshd", CheckID: "sshd-root-login", Severity: model.SevHigh, Title: "Root login allowed"}, false, time.Now())

	x := e.exporters[0]
	if more, err := e.exportOnce(ctx, x); !more || err == nil {
		t.Fatalf("first batch must fail: %v %v", more, err)
	}
	if c := e.cursor(ctx, x.name); c != 0 {
		t.Fatalf("cursor moved on failure: %d", c)
	}
	if _, err := e.exportOnce(ctx, x); err != nil {
		t.Fatal(err)
	}
	classes := map[any]int{}
	for _, r := range testExporter.got {
		classes[r.OCSF["class_uid"]]++
		if r.ID == "" || r.OCSF["metadata"] == nil {
			t.Fatalf("record without id or metadata: %+v", r)
		}
	}
	if classes[2004] == 0 || classes[7003] == 0 || classes[2003] != 1 {
		t.Fatalf("classes: %v", classes)
	}
	if more, _ := e.exportOnce(ctx, x); more {
		t.Fatal("nothing should be left")
	}
	// Everything sent: pruning empties the outbox.
	e.pruneOutbox(ctx, time.Now())
	if rows, _ := st.OutboxAfter(ctx, 0, 10); len(rows) != 0 {
		t.Fatalf("outbox not pruned: %d", len(rows))
	}
	var inc map[string]any
	for _, r := range testExporter.got {
		if r.OCSF["class_uid"] == 2004 {
			inc = r.OCSF
		}
	}
	if ev, _ := inc["evidences"].([]any); len(ev) != 1 || !strings.Contains(inc["message"].(string), "198.51.100.120") {
		t.Fatalf("incident record: %+v", inc)
	}
}
