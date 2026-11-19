package core

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

type captureNotifier struct{}

var (
	captured   []model.Report
	capturedMu sync.Mutex
)

func (captureNotifier) Provision(context.Context, module.Deps, module.Config) error { return nil }
func (captureNotifier) Notify(_ context.Context, r model.Report) error {
	capturedMu.Lock()
	captured = append(captured, r)
	capturedMu.Unlock()
	return nil
}

func init() { module.Register("notifier.capture", func() module.Module { return captureNotifier{} }) }

// criticalOnPath fires a critical, notify-only signal for any request to /x.
type criticalOnPath struct{ id string }

func (criticalOnPath) Provision(context.Context, module.Deps, module.Config) error { return nil }

func (d criticalOnPath) Observe(e *model.Event) []model.Signal {
	if e.Fields["path"] != "/x" {
		return nil
	}
	return []model.Signal{{ID: model.NewID(e.Time), Time: e.Time, RuleID: d.id, Severity: model.SevCritical, Key: "src_ip:" + e.SrcIP.String(), EventIDs: []string{e.ID}}}
}

// TestMonitorRulesDoNotAlert: a critical signal from a pack rule in monitor
// mode is recorded as an incident but sends no alert until the pack is
// promoted.
func TestMonitorRulesDoNotAlert(t *testing.T) {
	e, st, _ := newTestEngine(t, cfgYAML+"notifiers: [{module: notifier.capture}]\n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.rep.Run(ctx)
	det := criticalOnPath{id: "cvepack-cve-probe-answered"}
	signal := func(ip string) {
		ev := model.Event{ID: model.NewID(time.Now()), Time: time.Now(), Kind: model.KindHTTPRequest, SrcIP: mustAddr(ip), Fields: map[string]string{"path": "/x"}}
		for _, s := range det.Observe(&ev) {
			e.onSignal(ctx, s, nil)
		}
	}
	alerts := func() int {
		time.Sleep(200 * time.Millisecond)
		capturedMu.Lock()
		defer capturedMu.Unlock()
		n := 0
		for _, r := range captured {
			if r.Kind == model.ReportIncident {
				n++
			}
		}
		return n
	}
	e.SetPacks([]PackDetector{{Name: "pack:cvepack", Detector: det}}, map[string]string{det.id: "monitor"}, nil)
	signal("198.51.100.80")
	if n := alerts(); n != 0 {
		t.Fatalf("monitor rule alerted %d times", n)
	}
	incs, _ := st.ListIncidents(ctx, "", time.Time{}, 10)
	if len(incs) != 1 || !strings.Contains(incs[0].Key, "198.51.100.80") {
		t.Fatalf("the incident must still be recorded: %+v", incs)
	}
	e.SetPacks([]PackDetector{{Name: "pack:cvepack", Detector: det}}, map[string]string{det.id: "enforce"}, nil)
	signal("198.51.100.81")
	if n := alerts(); n != 1 {
		t.Fatalf("promoted rule must alert once, got %d", n)
	}
}
