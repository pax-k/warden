package core

import (
	"sync"
	"sync/atomic"
	"time"
)

// Update types published on the bus.
const (
	UpdateEvent       = "event"        // Data: model.Event
	UpdateIncident    = "incident"     // Data: model.Incident
	UpdateAction      = "action"       // Data: model.Action
	UpdateBansChanged = "bans_changed" // Data: nil (re-fetch bans/actions)
	UpdateAudit       = "audit"        // Data: AuditSummary
	UpdateRate        = "rate"         // Data: Rate
	UpdateWatch       = "watch"        // Data: store.Watch firing
	UpdateRules       = "rules"        // Data: nil (rule set or drafts changed)
	UpdateHealth      = "health"       // Data: Health (a component's state changed)
	UpdateLagged      = "lagged"       // Data: nil (subscriber missed updates; re-fetch)
)

// Update is one live notification for UI subscribers.
type Update struct {
	Type string    `json:"type"`
	Time time.Time `json:"time"`
	Data any       `json:"data,omitempty"`
}

// AuditSummary is the payload of an audit update.
type AuditSummary struct {
	RunID    string `json:"run_id"`
	Findings int    `json:"findings"`
	Added    int    `json:"added"`
	Resolved int    `json:"resolved"`
}

// Rate is events observed per kind during the last tick.
type Rate struct {
	Seconds float64           `json:"seconds"`
	Events  map[string]uint64 `json:"events"`
	Total   uint64            `json:"total"`
}

// Bus is a tiny in-process fan-out. Publish never blocks: a subscriber that
// falls behind loses updates and is told so with a single UpdateLagged.
type Bus struct {
	mu   sync.Mutex
	subs map[*subscriber]struct{}
	lost atomic.Uint64 // updates not delivered to lagged subscribers
}

type subscriber struct {
	ch     chan Update
	lagged bool
}

func newBus() *Bus { return &Bus{subs: map[*subscriber]struct{}{}} }

// Subscribe returns a channel of updates and a cancel func that closes it.
func (b *Bus) Subscribe(buf int) (<-chan Update, func()) {
	if buf < 2 {
		buf = 2
	}
	s := &subscriber{ch: make(chan Update, buf)}
	b.mu.Lock()
	b.subs[s] = struct{}{}
	b.mu.Unlock()
	var once sync.Once
	return s.ch, func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.subs, s)
			close(s.ch)
			b.mu.Unlock()
		})
	}
}

// Subscribers reports how many subscribers are attached.
func (b *Bus) Subscribers() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.subs)
}

// Lost is how many updates lagged subscribers missed.
func (b *Bus) Lost() uint64 { return b.lost.Load() }

// Publish delivers u to every subscriber without blocking.
func (b *Bus) Publish(u Update) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for s := range b.subs {
		if s.lagged {
			// Keep one slot free so the lagged marker always fits once the
			// reader catches up.
			if len(s.ch) > 0 {
				b.lost.Add(1)
				continue
			}
			s.ch <- Update{Type: UpdateLagged, Time: u.Time}
			s.lagged = false
		}
		if len(s.ch) >= cap(s.ch)-1 {
			s.lagged = true
			b.lost.Add(1)
			continue
		}
		s.ch <- u
	}
}

func (e *Engine) publish(typ string, data any) {
	e.toOutbox(typ, data)
	if e.bus == nil {
		return
	}
	e.bus.Publish(Update{Type: typ, Time: e.clock.Now(), Data: data})
}

// Bus exposes the live update stream.
func (e *Engine) Bus() *Bus { return e.bus }
