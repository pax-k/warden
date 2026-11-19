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
