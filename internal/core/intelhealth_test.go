package core

import (
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/intel"
)

func TestIntelHealth(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	ok := func(name string, age, refresh time.Duration) intel.ListStatus {
		return intel.ListStatus{Name: name, State: intel.StateOK, Updated: now.Add(-age), Refresh: refresh, MaxAge: 7 * 24 * time.Hour, Prefixes: 10}
	}
	cases := []struct {
		name   string
		lists  []intel.ListStatus
		status string
		reason string // substring
	}{
		{"none", nil, HealthOff, "no IP lists"},
		{"fresh", []intel.ListStatus{ok("feodo", 2*time.Hour, 6*time.Hour), ok("tor-exits", 2*time.Hour, time.Hour)}, HealthOK, "2 lists in use"},
		// Hourly timer plus jitter: 2h50m for a 1h list is within 2×refresh+1h.
		{"timer jitter", []intel.ListStatus{ok("tor-exits", 2*time.Hour+50*time.Minute, time.Hour)}, HealthOK, ""},
		{"late", []intel.ListStatus{ok("feodo", 14*time.Hour, 6*time.Hour)}, HealthWarn, "feodo: last updated 2026-11-17 22:00 UTC"},
		{"missing", []intel.ListStatus{{Name: "cins-army", State: intel.StateMissing}}, HealthWarn, "not downloaded yet"},
		{"kept", []intel.ListStatus{{Name: "greensnow", State: intel.StateKept, Problem: "reload failed, keeping the last good copy: x"}}, HealthWarn, "keeping the last good copy"},
		{"expired", []intel.ListStatus{ok("feodo", time.Hour, 6*time.Hour), {Name: "blocklist-de", State: intel.StateExpired, Problem: "older than max_age"}, {Name: "cins-army", State: intel.StateMissing}}, HealthFail, "blocklist-de: older than max_age; cins-army: not downloaded"},
		{"broken", []intel.ListStatus{{Name: "mine", State: intel.StateBroken, Problem: "does not load: x"}}, HealthFail, "mine: does not load"},
	}
	for _, c := range cases {
		it := intelHealth(c.lists, now)
		if it.Status != c.status || !strings.Contains(it.Reason, c.reason) {
			t.Errorf("%s: %s %q; want %s containing %q", c.name, it.Status, it.Reason, c.status, c.reason)
		}
		if again := intelHealth(c.lists, now.Add(7*time.Minute)); again.Reason != it.Reason && c.name == "late" {
			t.Errorf("%s: reason changes with the clock (%q → %q), so health would publish every tick", c.name, it.Reason, again.Reason)
		}
	}
	var many []intel.ListStatus
	for _, n := range []string{"a1", "a2", "a3", "a4", "a5"} {
		many = append(many, intel.ListStatus{Name: n, State: intel.StateMissing})
	}
	if r := intelHealth(many, now).Reason; !strings.Contains(r, "and 2 more") {
		t.Errorf("long reasons are capped: %q", r)
	}
}
