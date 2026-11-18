package window

import (
	"testing"
	"time"
)

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// A threshold above DefaultMaxPerKey must still be reachable.
func TestHighThresholdReachable(t *testing.T) {
	w := New(time.Hour, 0, 2000)
	score := 0
	for i := range 2000 {
		score = w.Add("k", t0.Add(time.Duration(i)*time.Millisecond), "", 1, "", false)
	}
	if score != 2000 {
		t.Fatalf("score %d after 2000 events, want 2000", score)
	}
}

// Repeats of one value must not fill the key and hide new distinct values.
func TestDistinctNotBlockedByRepeats(t *testing.T) {
	w := New(time.Hour, 0, 4)
	for i := range DefaultMaxPerKey + 10 {
		w.Add("k", t0.Add(time.Duration(i)*time.Millisecond), "root", 1, "", true)
	}
	score := 0
	for i, u := range []string{"admin", "test", "oracle"} {
		score = w.Add("k", t0.Add(2*time.Second+time.Duration(i)*time.Millisecond), u, 1, "", true)
	}
	if score != 4 {
		t.Fatalf("distinct score %d, want 4", score)
	}
	// The repeated value keeps only its newest entry (at 1.033s), so it is
	// still counted at a cut of 1.0s and gone at 1.1s.
	if got := w.Score("k", t0.Add(time.Hour+time.Second), true); got != 4 {
		t.Fatalf("score with root's newest entry inside: %d, want 4", got)
	}
	if got := w.Score("k", t0.Add(time.Hour+1100*time.Millisecond), true); got != 3 {
		t.Fatalf("score after root expired: %d, want 3", got)
	}
}
