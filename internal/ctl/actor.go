package ctl

import (
	"context"
	"net"
	"net/http"
	"os/user"
	"strconv"

	"github.com/pax-k/warden/internal/core"
)

// ConnContext tags requests on a control-socket connection with the
// connecting user ("ctl:<name>", or "ctl:uid:<n>" when the name is unknown),
// read from the kernel (SO_PEERCRED), never from the request. Use it as the
// http.Server's ConnContext. Off Linux, or when the peer is unknown, the
// actor is "ctl".
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	actor := "ctl"
	if uid, ok := peerUID(c); ok {
		id := strconv.FormatUint(uint64(uid), 10)
		if u, err := user.LookupId(id); err == nil && u.Username != "" {
			actor += ":" + u.Username
		} else {
			actor += ":uid:" + id
		}
	}
	return core.WithActor(ctx, actor)
}

// WithActor tags every request through h with actor, replacing any actor
// set earlier. The dashboard uses "web": its one shared token names no user.
func WithActor(h http.Handler, actor string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(core.WithActor(r.Context(), actor)))
	})
}

// Restrict lets actor call only the listed routes ("METHOD /path", matched
// exactly); any other request from it is refused with 403. Requests from
// other actors pass. The daemon uses it for its jobs' users: a scan job
// that parses hostile files can send results, and cannot ban, unban,
// reload or read anything.
func Restrict(h http.Handler, actor string, routes ...string) http.Handler {
	allowed := map[string]bool{}
	for _, r := range routes {
		allowed[r] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if core.Actor(r.Context()) == actor && !allowed[r.Method+" "+r.URL.Path] {
			http.Error(w, actor+" may only send its results", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}
