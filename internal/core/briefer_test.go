package core

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

// A briefer's report replaces the digest; when it fails, the digest goes
// out and the fallback is counted.
func TestBrieferReplacesDigest(t *testing.T) {
	e, _, _ := newTestEngine(t, cfgYAML+"notifiers: [{module: notifier.capture}]\n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.rep.Run(ctx)
	since := time.Now().Add(-time.Hour)
	bruteforce(ctx, e, "198.51.100.95", 4)
	e.store.Flush()
	last := func() model.Report {
		for range 50 {
			capturedMu.Lock()
			n := len(captured)
			var r model.Report
			if n > 0 {
				r = captured[n-1]
			}
			capturedMu.Unlock()
			if n > 0 && r.Kind == model.ReportDigest {
				return r
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("no digest-kind report sent")
		return model.Report{}
	}
	capturedMu.Lock()
	captured = nil
	capturedMu.Unlock()
	var sawDigest bool
	e.SetBriefer(func(_ context.Context, d *model.Report, _, _ time.Time) (*model.Report, error) {
		sawDigest = d != nil
		return &model.Report{Kind: model.ReportDigest, Title: "briefing", Body: "all quiet"}, nil
	})
	e.sendDigest(ctx, since, time.Now().Add(time.Minute))
	if r := last(); r.Title != "briefing" || !sawDigest {
		t.Fatalf("briefing not sent in the digest's place: %+v (saw digest %v)", r, sawDigest)
	}
	capturedMu.Lock()
	captured = nil
	capturedMu.Unlock()
	e.SetBriefer(func(context.Context, *model.Report, time.Time, time.Time) (*model.Report, error) {
		return nil, errors.New("provider down")
	})
	e.sendDigest(ctx, since, time.Now().Add(time.Minute))
	if r := last(); r.Title == "briefing" || e.Metrics.Get("warden_briefing_fallback_total") != 1 {
		t.Fatalf("fallback: %+v, counted %d", r, e.Metrics.Get("warden_briefing_fallback_total"))
	}
}
