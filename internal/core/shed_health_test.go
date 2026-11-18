package core

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

// Repeat signals within incidentSaveGap are written once more by the
// flusher, with the latest state; a new incident is written at once.
func TestIncidentWritesCoalesce(t *testing.T) {
	ctx := context.Background()
	e, st, _ := newTestEngine(t, cfgYAML)
	bruteforce(ctx, e, "198.51.100.7", 3) // fires: a new incident, saved now
	incs, _ := st.ListIncidents(ctx, "", time.Time{}, 10)
	if len(incs) != 1 {
		t.Fatalf("new incident not saved at once: %d", len(incs))
	}
	first := len(incs[0].Signals)
	// Past the rule window so the detector fires again on the same incident.
	for i := range 3 {
		e.process(ctx, rawSSH("Nov 18 10:20:0"+string(rune('0'+i)), "198.51.100.7"))
	}
	e.flushDirty(ctx)
	incs, _ = st.ListIncidents(ctx, "", time.Time{}, 10)
	if len(incs) != 1 || len(incs[0].Signals) <= first {
		t.Fatalf("latest state not flushed: %d incidents, %d signals (was %d)", len(incs), len(incs[0].Signals), first)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.dirty) != 0 {
		t.Fatalf("dirty after flush: %d", len(e.dirty))
	}
}

func rawSSH(ts, ip string) model.RawRecord {
	return model.RawRecord{Tag: "sshd", Line: ts + " h sshd[1]: Failed password for root from " + ip + " port 1 ssh2"}
}

// Keys shed at a rule's cap show as a detectors warning: new sources are
// going undetected.
func TestShedKeysWarn(t *testing.T) {
	e, _, _ := newTestEngine(t, cfgYAML)
	if h := healthOf(e, "detectors"); h.Status != HealthOK {
		t.Fatalf("before: %+v", h)
	}
	e.Metrics.Add(`warden_detector_keys_shed_total{rule="ssh-bruteforce"}`, 3)
	h := healthOf(e, "detectors")
	if h.Status != HealthWarn || !strings.Contains(h.Reason, "ssh-bruteforce") {
		t.Fatalf("after shedding: %+v", h)
	}
}
