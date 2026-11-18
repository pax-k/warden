package window

import (
	"strconv"
	"testing"
	"time"
)

// BenchmarkAddBelowCap is the normal case: keys come and go.
func BenchmarkAddBelowCap(b *testing.B) {
	w := New(10*time.Minute, 100_000, 0)
	t0 := time.Unix(0, 0)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w.Add("k"+strconv.Itoa(i%50_000), t0.Add(time.Duration(i)*time.Millisecond), "", 1, "", false)
	}
}

// BenchmarkAddAtCap: every key is live and the map is full, as under a flood
// of distinct IPv6 sources. Each Add used to sweep the whole map.
func BenchmarkAddAtCap(b *testing.B) {
	w := New(10*time.Minute, 100_000, 0)
	t0 := time.Unix(0, 0)
	for i := 0; i < 100_000; i++ {
		w.Add("k"+strconv.Itoa(i), t0, "", 1, "", false)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w.Add("new"+strconv.Itoa(i), t0.Add(time.Duration(i)*time.Microsecond), "", 1, "", false)
	}
}

// BenchmarkDistinctFullKey: one key holding many distinct values (a source
// cycling user names). Each Add used to rebuild a map of all of them.
func BenchmarkDistinctFullKey(b *testing.B) {
	w := New(10*time.Minute, 0, 0)
	t0 := time.Unix(0, 0)
	for i := 0; i < DefaultMaxPerKey; i++ {
		w.Add("k", t0, "u"+strconv.Itoa(i), 1, "", true)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w.Add("k", t0.Add(time.Duration(i)*time.Microsecond), "u"+strconv.Itoa(i%DefaultMaxPerKey), 1, "", true)
	}
}
