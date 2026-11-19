package core

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// Fault health (E2): service.fault events are worth knowing about even when
// nobody is attacking. The "faults" item lists the last day's crashes per
// program, and warns while a program crash-loops.
const (
	faultWindow    = 24 * time.Hour
	faultLoopCount = 5 // unplanned faults of one program within faultLoopSpan
	faultLoopSpan  = 10 * time.Minute
	faultWarnFor   = time.Hour
	maxFaults      = 2000 // kept for the window; older or extra ones are dropped
)

type faultRec struct {
	at   time.Time
	comm string
}

type faultLog struct {
	mu       sync.Mutex
	recent   []faultRec // unplanned faults, oldest first
	loopAt   time.Time  // last time a program crossed faultLoopCount
	loopComm string
}

// parsersEmit reports whether a configured parser declares kind.
func (p *Pipeline) parsersEmit(kind string) bool {
	for _, np := range p.parsers {
		if ke, ok := np.p.(module.KindEmitter); ok && slices.Contains(ke.Emits(), kind) {
			return true
		}
	}
	return false
}

func (f *faultLog) note(ev *model.Event) {
	if ev.Fields[model.FieldPlanned] == "true" {
		return
	}
	comm := ev.Fields[model.FieldComm]
	f.mu.Lock()
	defer f.mu.Unlock()
	cut := ev.Time.Add(-faultWindow)
	i := 0
	for i < len(f.recent) && f.recent[i].at.Before(cut) {
		i++
	}
	f.recent = append(f.recent[i:], faultRec{at: ev.Time, comm: comm})
	if len(f.recent) > maxFaults {
		f.recent = f.recent[len(f.recent)-maxFaults:]
	}
	n := 0
	for _, r := range f.recent {
		if r.comm == comm && !r.at.Before(ev.Time.Add(-faultLoopSpan)) {
			n++
		}
	}
	if n >= faultLoopCount {
		f.loopAt, f.loopComm = ev.Time, comm
	}
}

func (f *faultLog) health(now time.Time) HealthItem {
	it := HealthItem{Status: HealthOK}
	f.mu.Lock()
	defer f.mu.Unlock()
	per := map[string]int{}
	total := 0
	for _, r := range f.recent {
		if !r.at.Before(now.Add(-faultWindow)) {
			per[r.comm]++
			total++
		}
	}
	if total == 0 {
		it.Reason = "no service faults in the last 24h"
	} else {
		names := make([]string, 0, len(per))
		for c := range per {
			names = append(names, c)
		}
		sort.Slice(names, func(i, j int) bool {
			if per[names[i]] != per[names[j]] {
				return per[names[i]] > per[names[j]]
			}
			return names[i] < names[j]
		})
		var parts []string
		for i, c := range names {
			if i == 5 {
				parts = append(parts, fmt.Sprintf("%d more programs", len(names)-5))
				break
			}
			parts = append(parts, fmt.Sprintf("%s %d", c, per[c]))
		}
		it.Reason = fmt.Sprintf("%d service faults in the last 24h: %s", total, strings.Join(parts, ", "))
	}
	if !f.loopAt.IsZero() && now.Sub(f.loopAt) < faultWarnFor {
		at := f.loopAt
		it.Status, it.Since = HealthWarn, &at
		it.Reason = fmt.Sprintf("%s crashed %d+ times in %s; ", f.loopComm, faultLoopCount, faultLoopSpan) + it.Reason
	}
	return it
}
