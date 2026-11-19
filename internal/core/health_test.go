package core

import (
	"strings"
	"testing"
)

type fakeEdges struct {
	share float64
	prov  string
	total int
}

func (f fakeEdges) EdgeShare() (float64, string, int) { return f.share, f.prov, f.total }

func TestEdgeHealth(t *testing.T) {
	for _, tt := range []struct {
		name    string
		st      fakeEdges
		trusted bool
		want    string
	}{
		{"mostly direct", fakeEdges{0.1, "cloudflare", 1000}, false, HealthOK},
		{"too few requests to judge", fakeEdges{0.9, "cloudflare", 50}, false, HealthOK},
		{"behind a CDN, no trusted_proxies", fakeEdges{0.9, "cloudflare", 1000}, false, HealthWarn},
		{"behind a CDN, trusted_proxies set", fakeEdges{0.9, "cloudflare", 1000}, true, HealthOK},
	} {
		it := edgeHealth(tt.st, tt.trusted)
		if it.Status != tt.want {
			t.Errorf("%s: %s (%s)", tt.name, it.Status, it.Reason)
		}
		if it.Status == HealthWarn && (!strings.Contains(it.Reason, "trusted_proxies") || !strings.Contains(it.Reason, "cloudflare")) {
			t.Errorf("%s: reason %q", tt.name, it.Reason)
		}
	}
}

func TestStoreHealth(t *testing.T) {
	for _, tc := range []struct {
		free   uint64
		ok     bool
		warn   int64
		status string
		reason string
	}{
		{50 << 30, true, 0, HealthOK, "2.0 MiB on disk, 50.0 GiB free"},
		{512 << 20, true, 0, HealthWarn, "less than 1 GiB"},
		{10 << 20, true, 0, HealthFail, "nearly full"},
		{0, false, 0, HealthOK, "free space unknown"},
		{50 << 30, true, 1 << 20, HealthWarn, "past store.warn_bytes (1.0 MiB)"},
		{50 << 30, true, 4 << 20, HealthOK, "50.0 GiB free"},
		{0, false, 1 << 20, HealthWarn, "past store.warn_bytes"},
	} {
		it := storeItem(2<<20, tc.warn, func() (uint64, bool) { return tc.free, tc.ok })
		if it.Status != tc.status || !strings.Contains(it.Reason, tc.reason) {
			t.Errorf("free %d: %+v", tc.free, it)
		}
	}
	a := Health{Items: []HealthItem{storeItem(1<<20, 0, func() (uint64, bool) { return 50 << 30, true })}}
	b := Health{Items: []HealthItem{storeItem(2<<20, 0, func() (uint64, bool) { return 49 << 30, true })}}
	if a.signature() != b.signature() {
		t.Error("a growing store must not republish health")
	}
	c := Health{Items: []HealthItem{storeItem(2<<20, 0, func() (uint64, bool) { return 10 << 20, true })}}
	if a.signature() == c.signature() {
		t.Error("a status change must republish health")
	}
}
