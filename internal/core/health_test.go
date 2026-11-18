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
