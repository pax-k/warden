package window

import (
	"strconv"
	"testing"
	"time"
)

// The running score must match a recount as entries expire.
func TestIncrementalScores(t *testing.T) {
	t0 := time.Unix(1000, 0)
	w := New(10*time.Second, 0, 0)
	if s := w.Add("k", t0, "", 2, "", false); s != 2 {
		t.Fatalf("sum after one: %d", s)
	}
	w.Add("k", t0.Add(5*time.Second), "", 3, "", false)
	if s := w.Add("k", t0.Add(12*time.Second), "", 1, "", false); s != 4 { // the first entry expired
		t.Fatalf("sum after expiry: %d, want 4", s)
	}

	d := New(10*time.Second, 0, 0)
	d.Add("k", t0, "a", 1, "", true)
	d.Add("k", t0.Add(2*time.Second), "b", 1, "", true)
	if s := d.Add("k", t0.Add(4*time.Second), "a", 1, "", true); s != 2 {
		t.Fatalf("distinct with a repeat: %d, want 2", s)
	}
	// a's first entry expires but a was seen again at +4s: still counted.
	if s := d.Add("k", t0.Add(11*time.Second), "c", 1, "", true); s != 3 {
		t.Fatalf("distinct after the stale entry expired: %d, want 3", s)
	}
	// b expires at +12s.
	if s := d.Score("k", t0.Add(13*time.Second), true); s != 2 {
		t.Fatalf("score after b expired: %d, want 2", s)
	}
}

// Repeats of a few values must not grow the entries without bound.
func TestDistinctCompacts(t *testing.T) {
	t0 := time.Unix(0, 0)
	w := New(time.Hour, 0, 0)
	for i := range 100_000 {
		w.Add("k", t0.Add(time.Duration(i)*time.Millisecond), "v"+strconv.Itoa(i%3), 1, "", true)
	}
	b := w.keys["k"]
	if len(b.vals) != 3 || len(b.entries) > 2*3+64+1 {
		t.Fatalf("vals %d entries %d", len(b.vals), len(b.entries))
	}
}

// At the key cap a full map is swept once per gap, not on every Add; new
// keys are shed and counted.
func TestShedAtCapCounted(t *testing.T) {
	t0 := time.Unix(0, 0)
	w := New(time.Minute, 10, 0)
	shed := 0
	w.OnShed = func() { shed++ }
	for i := range 10 {
		w.Add("k"+strconv.Itoa(i), t0, "", 1, "", false)
	}
	for i := range 5 {
		if s := w.Add("new"+strconv.Itoa(i), t0.Add(time.Second), "", 1, "", false); s != 0 {
			t.Fatalf("new key admitted while full: %d", s)
		}
	}
	if shed != 5 || w.Shed() != 5 {
		t.Fatalf("shed %d / %d, want 5", shed, w.Shed())
	}
	// After the window passes, the sweep frees room again.
	if s := w.Add("later", t0.Add(2*time.Minute), "", 1, "", false); s != 1 {
		t.Fatalf("key refused after the old ones expired: %d", s)
	}
}
