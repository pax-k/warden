// Package window implements bounded per-key sliding windows for detectors.
package window

import "time"

type entry struct {
	t      time.Time
	val    string
	weight int
}

type bucket struct {
	entries  []entry
	last     time.Time
	firedAt  time.Time
	eventIDs []string
}

// Windows tracks events per key over a sliding duration. Not concurrency-safe.
type Windows struct {
	dur       time.Duration
	maxKeys   int
	maxPerKey int
	keys      map[string]*bucket
	ops       int
}

func New(dur time.Duration, maxKeys int) *Windows {
	if maxKeys <= 0 {
		maxKeys = 100_000
	}
	return &Windows{dur: dur, maxKeys: maxKeys, maxPerKey: 1024, keys: map[string]*bucket{}}
}

// Add records a value with weight for key at time t and returns the current
// score: the sum of weights, or the number of distinct values if distinct is set.
func (w *Windows) Add(key string, t time.Time, val string, weight int, eventID string, distinct bool) int {
	w.ops++
	if w.ops%4096 == 0 || len(w.keys) >= w.maxKeys {
		w.sweep(t)
	}
	b := w.keys[key]
	if b == nil {
		if len(w.keys) >= w.maxKeys {
			return 0 // shed load rather than grow unbounded
		}
		b = &bucket{}
		w.keys[key] = b
	}
	cut := t.Add(-w.dur)
	i := 0
	for i < len(b.entries) && b.entries[i].t.Before(cut) {
		i++
	}
	b.entries = b.entries[i:]
	if len(b.entries) < w.maxPerKey {
		b.entries = append(b.entries, entry{t: t, val: val, weight: weight})
		if eventID != "" && len(b.eventIDs) < 50 {
			b.eventIDs = append(b.eventIDs, eventID)
		}
	}
	b.last = t
	if distinct {
		seen := map[string]bool{}
		for _, e := range b.entries {
			seen[e.val] = true
		}
		return len(seen)
	}
	sum := 0
	for _, e := range b.entries {
		sum += e.weight
	}
	return sum
}

// Fire marks key as fired at t. It returns false if the key already fired
// within the window (cooldown) so callers emit at most one signal per window.
// On a successful fire it returns the collected event IDs and resets the window.
func (w *Windows) Fire(key string, t time.Time) ([]string, bool) {
	b := w.keys[key]
	if b == nil {
		return nil, false
	}
	if !b.firedAt.IsZero() && t.Sub(b.firedAt) < w.dur {
		return nil, false
	}
	b.firedAt = t
	ids := b.eventIDs
	b.eventIDs = nil
	b.entries = b.entries[:0]
	return ids, true
}

func (w *Windows) sweep(now time.Time) {
	for k, b := range w.keys {
		if now.Sub(b.last) > w.dur && now.Sub(b.firedAt) > w.dur {
			delete(w.keys, k)
		}
	}
}

// Len returns the number of tracked keys.
func (w *Windows) Len() int { return len(w.keys) }
