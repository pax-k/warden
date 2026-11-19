// Package ledger counts the tokens warden's model calls use per UTC day,
// for every consumer at once (analyst, chat, and later the agent and the
// scorer), so one daily cap can cover them all. It is in memory: the
// engine seeds it at start from what the store remembers (chat tokens).
package ledger

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/pax-k/warden/pkg/clock"
)

// Consumers charged today. Others may be added without changing the ledger.
const (
	Analyst = "analyst"
	Chat    = "chat"
	Scorer  = "scorer"
)

// ErrExhausted is returned by Allow once today's shared cap is used up.
var ErrExhausted = errors.New("the daily LLM token budget (llm.daily_tokens) is used up")

// Ledger is safe for concurrent use.
type Ledger struct {
	clock clock.Clock
	limit int // shared daily cap; 0 means none

	mu   sync.Mutex
	day  string
	used map[string]int
}

// New returns a ledger with a shared daily cap of limit tokens (0: no cap).
func New(c clock.Clock, limit int) *Ledger {
	if c == nil {
		c = clock.Real{}
	}
	return &Ledger{clock: c, limit: max(limit, 0), used: map[string]int{}}
}

// rollover starts a new day's counts. Caller holds mu.
func (l *Ledger) rollover() {
	if day := l.clock.Now().UTC().Format(time.DateOnly); day != l.day {
		l.day, l.used = day, map[string]int{}
	}
}

// Charge adds tokens to consumer's count for today. Negative or zero
// amounts are ignored.
func (l *Ledger) Charge(consumer string, tokens int) {
	if tokens <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollover()
	l.used[consumer] += tokens
}

// Allow reports whether a new model call may start: nil, or ErrExhausted
// when the shared cap is set and today's total has reached it. A call in
// flight when the cap is reached finishes; the cap stops the next one.
func (l *Ledger) Allow() error {
	if l.limit == 0 {
		return nil
	}
	total, _ := l.Used()
	if total >= l.limit {
		return fmt.Errorf("%w: %d of %d tokens today", ErrExhausted, total, l.limit)
	}
	return nil
}

// Used returns today's total and the count per consumer.
func (l *Ledger) Used() (total int, by map[string]int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollover()
	by = make(map[string]int, len(l.used))
	for k, v := range l.used {
		by[k] = v
		total += v
	}
	return total, by
}

// Limit is the shared daily cap (0: none).
func (l *Ledger) Limit() int { return l.limit }

// Consumers lists who was charged today, sorted.
func (l *Ledger) Consumers() []string {
	_, by := l.Used()
	out := make([]string, 0, len(by))
	for k := range by {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
