package core

import (
	"fmt"
	"strings"
	"time"

	"github.com/pax-k/warden/internal/intel"
)

// IntelLists is implemented by enrichers whose data `warden intel update`
// keeps current (enricher.iplist): every configured list's state at the
// last reload.
type IntelLists interface {
	ListStatuses() []intel.ListStatus
}

// intelLate is the slack on top of two refresh intervals before a list
// counts as late: warden-intel.timer runs hourly with up to 20 minutes of
// random delay.
const intelLate = time.Hour

// intelHealth turns list states into a health item:
//   - fail: a configured list is not used (older than max_age, or it does
//     not load and there is no last good copy), so rules that rely on it
//     have quietly stopped firing for it;
//   - warn: a list was never downloaded, its reload failed (the last good
//     copy is still in use), or it is late (older than two refresh
//     intervals plus an hour: downloads fail or the timer does not run).
func intelHealth(lists []intel.ListStatus, now time.Time) HealthItem {
	it := HealthItem{Component: "intel", Status: HealthOK}
	if len(lists) == 0 {
		it.Status, it.Reason = HealthOff, "no IP lists configured"
		return it
	}
	var fail, warn []string
	inUse := 0
	for _, l := range lists {
		switch l.State {
		case intel.StateExpired, intel.StateBroken:
			fail = append(fail, l.Name+": "+l.Problem)
		case intel.StateMissing:
			warn = append(warn, l.Name+": not downloaded yet (run `warden intel update`, or enable warden-intel.timer)")
		case intel.StateKept:
			inUse++
			warn = append(warn, l.Name+": "+l.Problem)
		default:
			inUse++
			if age := now.Sub(l.Updated); l.Refresh > 0 && !l.Updated.IsZero() && age > 2*l.Refresh+intelLate {
				// A fixed time, not "N minutes ago": the reason is part of the
				// health signature, and a changing one would publish every tick.
				warn = append(warn, fmt.Sprintf("%s: last updated %s (refresh %s; unused after %s): downloads fail or warden-intel.timer is not running; see `journalctl -u warden-intel`",
					l.Name, l.Updated.UTC().Format("2006-01-02 15:04 UTC"), l.Refresh, l.MaxAge))
			}
		}
	}
	switch {
	case len(fail) > 0:
		it.Status = HealthFail
		it.Reason = joinCapped(append(fail, warn...))
	case len(warn) > 0:
		it.Status = HealthWarn
		it.Reason = joinCapped(warn)
	default:
		it.Reason = fmt.Sprintf("%d lists in use", inUse)
	}
	return it
}

func joinCapped(s []string) string {
	const limit = 3
	if len(s) <= limit {
		return strings.Join(s, "; ")
	}
	return strings.Join(s[:limit], "; ") + fmt.Sprintf("; and %d more (`warden intel lists`)", len(s)-limit)
}
