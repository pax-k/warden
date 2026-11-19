package ledger

import (
	"errors"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/clock"
)

// Analyst and chat calls are charged to one daily budget; the day rolls over
// at midnight UTC.
func TestLedgerSharedBudget(t *testing.T) {
	c := clock.NewFake(time.Date(2026, 11, 19, 23, 0, 0, 0, time.UTC))
	l := New(c, 1000)
	for _, tc := range []struct {
		consumer string
		tokens   int
		wantErr  bool
	}{
		{Analyst, 300, false},
		{Chat, 400, false},
		{Analyst, -5, false}, // ignored
		{Chat, 299, false},
		{Analyst, 1, true}, // reaches 1000
	} {
		if err := l.Allow(); err != nil {
			t.Fatalf("before charging %s %d: %v", tc.consumer, tc.tokens, err)
		}
		l.Charge(tc.consumer, tc.tokens)
		if err := l.Allow(); (err != nil) != tc.wantErr {
			t.Fatalf("after %s %d: err %v, want error %v", tc.consumer, tc.tokens, err, tc.wantErr)
		} else if err != nil && !errors.Is(err, ErrExhausted) {
			t.Fatalf("error %v is not ErrExhausted", err)
		}
	}
	total, by := l.Used()
	if total != 1000 || by[Analyst] != 301 || by[Chat] != 699 {
		t.Fatalf("used %d %v", total, by)
	}
	c.Advance(2 * time.Hour) // next UTC day
	if err := l.Allow(); err != nil {
		t.Fatalf("new day: %v", err)
	}
	if total, _ := l.Used(); total != 0 {
		t.Fatalf("new day starts at %d", total)
	}
}

func TestLedgerNoCap(t *testing.T) {
	l := New(clock.NewFake(time.Unix(0, 0)), 0)
	l.Charge(Chat, 1<<40)
	if err := l.Allow(); err != nil {
		t.Fatalf("no cap must always allow: %v", err)
	}
	if got := l.Consumers(); len(got) != 1 || got[0] != Chat {
		t.Fatalf("consumers %v", got)
	}
}
