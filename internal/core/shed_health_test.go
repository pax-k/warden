package core

import (
	"strings"
	"testing"
)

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
