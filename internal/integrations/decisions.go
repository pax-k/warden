package integrations

import (
	"net/http"
	"net/netip"
	"strings"
	"sync"

	"github.com/pax-k/warden/internal/core"
)

// The decisions stream speaks the subset of CrowdSec's Local API v1 that
// bouncers use (ADR 0008 §2), so existing nginx, Traefik, Caddy, HAProxy and
// Cloudflare bouncers block in the proxy with no warden-specific plugin. It
// is wire compatibility only. Pinned to the LAPI v1 decisions schema:
//
//	GET /v1/decisions/stream?startup=true  -> {"new": [...], "deleted": null}
//	GET /v1/decisions/stream               -> what changed since this key's last call
//	GET /v1/decisions?ip=1.2.3.4           -> the decisions covering that address, or null
//
// Optional filters: scopes=ip,range (case-insensitive).

// streamState remembers, per key, which decisions it was last sent.
type streamState struct {
	mu   sync.Mutex
	sent map[string]map[int64]core.Decision
}

func (s *Server) registerDecisions() {
	st := &streamState{sent: map[string]map[int64]core.Decision{}}
	s.Handle("GET /v1/decisions/stream", core.ScopeDecisionsRead, func(w http.ResponseWriter, r *http.Request) {
		cur, err := s.e.Decisions(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		cur = filterScopes(cur, r.URL.Query().Get("scopes"))
		key := KeyFrom(r).Name
		st.mu.Lock()
		prev := st.sent[key]
		if r.URL.Query().Get("startup") == "true" || prev == nil {
			prev = map[int64]core.Decision{}
		}
		next := make(map[int64]core.Decision, len(cur))
		var added, deleted []core.Decision
		for _, d := range cur {
			next[d.ID] = d
			if _, ok := prev[d.ID]; !ok {
				added = append(added, d)
			}
		}
		for id, d := range prev {
			if _, ok := next[id]; !ok {
				deleted = append(deleted, d)
			}
		}
		st.sent[key] = next
		st.mu.Unlock()
		// LAPI sends null, not [], for an empty side.
		writeJSON(w, http.StatusOK, map[string]any{"new": nilIfEmpty(added), "deleted": nilIfEmpty(deleted)})
	})
	s.Handle("GET /v1/decisions", core.ScopeDecisionsRead, func(w http.ResponseWriter, r *http.Request) {
		cur, err := s.e.Decisions(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		q := r.URL.Query()
		var out []core.Decision
		if ip := q.Get("ip"); ip != "" {
			addr, err := netip.ParseAddr(ip)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "ip must be an address")
				return
			}
			addr = addr.Unmap()
			for _, d := range cur {
				if covers(d, addr) {
					out = append(out, d)
				}
			}
		} else {
			out = filterScopes(cur, q.Get("scopes"))
		}
		writeJSON(w, http.StatusOK, nilIfEmpty(out))
	})
}

func covers(d core.Decision, a netip.Addr) bool {
	switch d.Scope {
	case "Ip":
		b, err := netip.ParseAddr(d.Value)
		return err == nil && b == a
	case "Range":
		p, err := netip.ParsePrefix(d.Value)
		return err == nil && p.Contains(a)
	}
	return false
}

func filterScopes(ds []core.Decision, scopes string) []core.Decision {
	if scopes == "" {
		return ds
	}
	want := map[string]bool{}
	for _, s := range strings.Split(scopes, ",") {
		want[strings.ToLower(strings.TrimSpace(s))] = true
	}
	var out []core.Decision
	for _, d := range ds {
		if want[strings.ToLower(d.Scope)] {
			out = append(out, d)
		}
	}
	return out
}

func nilIfEmpty(ds []core.Decision) any {
	if len(ds) == 0 {
		return nil
	}
	return ds
}
