package core

import (
	"sync"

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

// crashPIDs maps recent service.fault event ids to the pid that crashed, so
// a crash-loop signal can name every process it counted, not only the last.
type crashPIDs struct {
	mu    sync.Mutex
	pid   map[string]string
	order []string // oldest first
}

func (c *crashPIDs) note(ev *model.Event) {
	pid := ev.Fields[model.FieldPID]
	if pid == "" || ev.Fields[model.FieldPlanned] == "true" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pid == nil {
		c.pid = map[string]string{}
	}
	if len(c.order) >= maxCrashIDs {
		delete(c.pid, c.order[0])
		c.order = c.order[1:]
	}
	c.pid[ev.ID] = pid
	c.order = append(c.order, ev.ID)
}

func (c *crashPIDs) of(ids []string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, id := range ids {
		if p := c.pid[id]; p != "" {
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
	add := func(kind, v string) {
		if v == "" {
			return
		}
		for _, x := range s.Entities {
			if x.Kind == kind && x.Value == v {
				return
			}
		}
		s.Entities = append(s.Entities, model.Entity{Kind: kind, Value: v})
	}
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
			add(model.EntityCrashed, p)
		}
		add(model.EntityCrashed, ev.Fields[model.FieldPID])
	}
}
