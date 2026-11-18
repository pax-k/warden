// Package window implements bounded per-key sliding windows for detectors.
package window

import "time"

type entry struct {
	t      time.Time
	val    string
	weight int
}

type bucket struct {
	entries []entry
	// sum is the running total of entries' weights (sum mode).
	sum int
	// vals maps each live value to the time of its newest entry (distinct
	// mode). An entry whose time differs from vals[val] is stale: a newer
	// entry for the same value replaced it.
	vals     map[string]time.Time
	last     time.Time
	firedAt  time.Time
	eventIDs []string
}

// Windows tracks events per key over a sliding duration. Not concurrency-safe.
//
// Every operation is O(1) amortized: the score is kept as it changes, and a
// full map at the key cap is swept at most once per sweepGap instead of on
// every Add.
type Windows struct {
	dur       time.Duration
	maxKeys   int
	maxPerKey int
	keys      map[string]*bucket
	ops       int
	lastSweep time.Time
	shed      uint64
	// OnShed, when set, is called each time a new key is refused because
	// the map is full (detectors count it on /metrics).
	OnShed func()
}

// DefaultMaxKeys is the key cap when the caller gives none.
const DefaultMaxKeys = 100_000

// DefaultMaxPerKey is the least number of entries kept per key.
const DefaultMaxPerKey = 1024

// New returns windows of duration dur. maxKeys caps the tracked keys
// (DefaultMaxKeys when <= 0). need is the highest score a caller compares
// against: each key keeps at least that many entries, so a threshold above
// DefaultMaxPerKey can still be reached.
func New(dur time.Duration, maxKeys, need int) *Windows {
	if maxKeys <= 0 {
		maxKeys = DefaultMaxKeys
	}
	return &Windows{dur: dur, maxKeys: maxKeys, maxPerKey: max(need, DefaultMaxPerKey), keys: map[string]*bucket{}}
}

// sweepGap is how long a full map waits between sweeps. Sweeping finds
// nothing to delete while every key is live, so sweeping on every Add only
// burns CPU on the hot path; new keys are shed in between.
func (w *Windows) sweepGap() time.Duration { return max(w.dur/16, time.Second) }

// trim drops b's entries older than cut and keeps the score in step.
func (b *bucket) trim(cut time.Time) {
	i := 0
	for i < len(b.entries) && b.entries[i].t.Before(cut) {
		e := b.entries[i]
		if b.vals != nil {
			if vt, ok := b.vals[e.val]; ok && vt.Equal(e.t) {
				delete(b.vals, e.val)
			}
		} else {
			b.sum -= e.weight
		}
		i++
	}
	b.entries = b.entries[i:]
}

// compact drops stale distinct entries once they outnumber the live ones.
func (b *bucket) compact() {
	if len(b.entries) <= 2*len(b.vals)+64 {
		return
	}
	keep := make([]entry, 0, len(b.vals))
	seen := make(map[string]bool, len(b.vals))
	for i := len(b.entries) - 1; i >= 0; i-- { // newest first
		e := b.entries[i]
		if vt, ok := b.vals[e.val]; ok && vt.Equal(e.t) && !seen[e.val] {
			seen[e.val] = true
			keep = append(keep, e)
		}
	}
	for i, j := 0, len(keep)-1; i < j; i, j = i+1, j-1 {
		keep[i], keep[j] = keep[j], keep[i]
	}
	b.entries = keep
}

// Add records a value with weight for key at time t and returns the current
// score: the sum of weights, or the number of distinct values if distinct is set.
func (w *Windows) Add(key string, t time.Time, val string, weight int, eventID string, distinct bool) int {
	w.ops++
	full := len(w.keys) >= w.maxKeys
	if w.ops%4096 == 0 || (full && (w.lastSweep.IsZero() || t.Sub(w.lastSweep) >= w.sweepGap())) {
		w.sweep(t)
	}
	b := w.keys[key]
	if b == nil {
		if len(w.keys) >= w.maxKeys {
			w.shed++
			if w.OnShed != nil {
				w.OnShed()
			}
			return 0 // shed load rather than grow unbounded
		}
		b = &bucket{}
		if distinct {
			b.vals = map[string]time.Time{}
		}
		w.keys[key] = b
	}
	b.trim(t.Add(-w.dur))
	recorded := false
	if distinct {
		if b.vals == nil {
			b.vals = map[string]time.Time{}
		}
		// One live entry per value, the newest; otherwise repeats of one
		// value could fill the key and keep new values from being counted.
		if _, ok := b.vals[val]; ok || len(b.vals) < w.maxPerKey {
			b.vals[val] = t
			b.entries = append(b.entries, entry{t: t, val: val, weight: weight})
			b.compact()
			recorded = true
		}
	} else if len(b.entries) < w.maxPerKey {
		b.entries = append(b.entries, entry{t: t, val: val, weight: weight})
		b.sum += weight
		recorded = true
	}
	if recorded && eventID != "" && len(b.eventIDs) < 50 {
		b.eventIDs = append(b.eventIDs, eventID)
	}
	b.last = t
	if distinct {
		return len(b.vals)
	}
	return b.sum
}

// Score returns key's current score at time t (as Add would, but without
// recording anything). Used by sequence rules to look at the first stage when
// the second stage arrives.
func (w *Windows) Score(key string, t time.Time, distinct bool) int {
	b := w.keys[key]
	if b == nil {
		return 0
	}
	cut := t.Add(-w.dur)
	if b.vals != nil {
		n := 0
		for _, vt := range b.vals {
			if !vt.Before(cut) {
				n++
			}
		}
		return n
	}
	seen := map[string]bool{}
	sum := 0
	for _, e := range b.entries {
		if e.t.Before(cut) {
			continue
		}
		seen[e.val] = true
		sum += e.weight
	}
	if distinct {
		return len(seen)
	}
	return sum
}

// AddEventID appends an extra event ID to key's evidence list (e.g. the
// second-stage event of a sequence rule) so the next Fire returns it.
func (w *Windows) AddEventID(key, id string) {
	if b := w.keys[key]; b != nil && id != "" && len(b.eventIDs) < 51 {
		b.eventIDs = append(b.eventIDs, id)
	}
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
	b.sum = 0
	if b.vals != nil {
		clear(b.vals)
	}
	return ids, true
}

func (w *Windows) sweep(now time.Time) {
	w.lastSweep = now
	for k, b := range w.keys {
		if now.Sub(b.last) > w.dur && now.Sub(b.firedAt) > w.dur {
			delete(w.keys, k)
		}
	}
}

// Len returns the number of tracked keys.
func (w *Windows) Len() int { return len(w.keys) }

// Shed returns how many new keys were refused because the map was full.
func (w *Windows) Shed() uint64 { return w.shed }
