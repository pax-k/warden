// Package metrics is a minimal Prometheus-text counter registry (no deps).
package metrics

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
)

type Registry struct {
	mu       sync.Mutex
	counters map[string]*atomic.Uint64
	gauges   map[string]func() float64
}

func New() *Registry {
	return &Registry{counters: map[string]*atomic.Uint64{}, gauges: map[string]func() float64{}}
}

// Inc increments a counter. name may include labels: `warden_events_total{kind="auth.fail"}`.
func (r *Registry) Inc(name string) { r.Add(name, 1) }

func (r *Registry) Add(name string, n uint64) {
	r.mu.Lock()
	c, ok := r.counters[name]
	if !ok {
		c = &atomic.Uint64{}
		r.counters[name] = c
	}
	r.mu.Unlock()
	c.Add(n)
}

// Gauge registers a function evaluated at scrape time.
func (r *Registry) Gauge(name string, f func() float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gauges[name] = f
}

// Get returns a counter value (for tests and status).
func (r *Registry) Get(name string) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.counters[name]; ok {
		return c.Load()
	}
	return 0
}

// Snapshot returns all counters.
func (r *Registry) Snapshot() map[string]uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]uint64, len(r.counters))
	for k, c := range r.counters {
		out[k] = c.Load()
	}
	return out
}

func (r *Registry) Write(w io.Writer) {
	r.mu.Lock()
	names := make([]string, 0, len(r.counters)+len(r.gauges))
	vals := map[string]string{}
	for k, c := range r.counters {
		names = append(names, k)
		vals[k] = fmt.Sprint(c.Load())
	}
	gs := map[string]func() float64{}
	for k, g := range r.gauges {
		names = append(names, k)
		gs[k] = g
	}
	r.mu.Unlock()
	for k, g := range gs {
		vals[k] = fmt.Sprint(g())
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(w, "%s %s\n", n, vals[n])
	}
}

func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		r.Write(w)
	})
}
