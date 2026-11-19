package core

import (
	"strconv"
	"sync"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

// Entities the core derives for the correlator's links (see
// internal/correlate): process ids the kernel recorded for an exec, its
// working directory and program, and the processes a fault signal counted
// as crashed. All come from parser.auditd's and parser.fault's own fields,
// never from a key.

// maxCrashIDs bounds the fault events whose crashed pid is remembered for
// the signals that count them.
const maxCrashIDs = 4096

// crashPIDs maps recent service.fault event ids to the process that
// crashed, so a crash-loop signal can name every process it counted, not
// only the last.
type crashPIDs struct {
	mu    sync.Mutex
	pid   map[string]model.Entity
	order []string // oldest first
}

// crashed is the entity for the process a fault event says crashed: its pid,
// when it started (the fault's uptime before the crash) and when it crashed.
// Without an uptime the start stays zero and the crash links nothing: a pid
// alone may belong to a reused process.
func crashed(ev *model.Event) model.Entity {
	e := model.Entity{Kind: model.EntityCrashed, Value: ev.Fields[model.FieldPID], Until: ev.Time}
	if up, err := strconv.ParseFloat(ev.Fields[model.FieldUptime], 64); err == nil && up >= 0 && up < 1e9 {
		e.At = ev.Time.Add(-time.Duration(up * float64(time.Second)))
	}
	return e
}

func (c *crashPIDs) note(ev *model.Event) {
	pid := ev.Fields[model.FieldPID]
	if pid == "" || ev.Fields[model.FieldPlanned] == "true" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pid == nil {
		c.pid = map[string]model.Entity{}
	}
	if len(c.order) >= maxCrashIDs {
		delete(c.pid, c.order[0])
		c.order = c.order[1:]
	}
	c.pid[ev.ID] = crashed(ev)
	c.order = append(c.order, ev.ID)
}

func (c *crashPIDs) of(ids []string) []model.Entity {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []model.Entity
	for _, id := range ids {
		if p, ok := c.pid[id]; ok {
			out = append(out, p)
		}
	}
	return out
}

// addEntities puts on s the entities of the event that raised it.
func (e *Engine) addEntities(s *model.Signal, ev *model.Event) {
	if ev == nil {
		return
	}
	put := func(n model.Entity) {
		if n.Value == "" {
			return
		}
		for _, x := range s.Entities {
			if x.Kind == n.Kind && x.Value == n.Value && x.At.Equal(n.At) {
				return
			}
		}
		s.Entities = append(s.Entities, n)
	}
	add := func(kind, v string) { put(model.Entity{Kind: kind, Value: v}) }
	switch ev.Kind {
	case model.KindProcExec:
		add(model.EntityPID, ev.Fields[model.FieldPID])
		add(model.EntityPPID, ev.Fields[model.FieldPPID])
		add(model.EntityCwd, ev.Fields[model.FieldCwd])
		add(model.EntityExe, ev.Fields[model.FieldExe])
	case model.KindServiceFault:
		if ev.Fields[model.FieldPlanned] == "true" {
			return
		}
		for _, p := range e.crashes.of(s.EventIDs) {
			put(p)
		}
		if ev.Fields[model.FieldPID] != "" {
			put(crashed(ev))
		}
	}
}
