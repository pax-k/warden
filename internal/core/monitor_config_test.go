package core

import (
	"strings"
	"testing"

	_ "github.com/pax-k/warden/modules/detector/baseline"
)

// A configured detector whose rules say monitor (detector.baseline's
// default) is treated like a monitor-mode pack rule: quiet, and its
// proposals would dry-run.
func TestConfiguredMonitorRules(t *testing.T) {
	with := func(spec string) string { return strings.Replace(cfgYAML, "policy:", spec+"policy:", 1) }
	e, _, _ := newTestEngine(t, with("  - module: detector.baseline\n"))
	if mode, ok := e.RuleMode("baseline-host-auth-fail"); !ok || mode != "monitor" {
		t.Fatalf("RuleMode = %q %v, want monitor", mode, ok)
	}
	if !e.ruleInMonitor("rule:baseline-host-auth-fail") || e.ruleInMonitor("rule:ssh-bruteforce") {
		t.Fatal("monitor applies to the baseline rules only")
	}
	e2, _, _ := newTestEngine(t, with("  - module: detector.baseline\n    config: { mode: enforce }\n"))
	if e2.ruleInMonitor("rule:baseline-host-auth-fail") {
		t.Fatal("mode: enforce is still in monitor")
	}
}

// A detector that cannot save its state shows as detectors: warn.
func TestDetectorStateErrorsHealth(t *testing.T) {
	e, _, _ := newTestEngine(t, cfgYAML)
	if it := e.detectorsHealth(); it.Status != HealthOK {
		t.Fatalf("before: %+v", it)
	}
	e.Metrics.Add(`warden_detector_state_errors_total{rule="baseline"}`, 1)
	if it := e.detectorsHealth(); it.Status != HealthWarn || !strings.Contains(it.Reason, "state") {
		t.Fatalf("after a state error: %+v", it)
	}
}
