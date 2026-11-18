// Package ctl is the daemon's local control API (HTTP over a unix socket) and
// its client, used by `warden ctl …`.
package ctl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

// Handler builds the control API.
func Handler(e *core.Engine) http.Handler {
	mux := http.NewServeMux()
	st := e.Store()
	write := func(w http.ResponseWriter, v any, err error) {
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			code := http.StatusInternalServerError
			switch {
			case errors.Is(err, store.ErrNotFound):
				code = http.StatusNotFound
			case errors.Is(err, core.ErrNotPending):
				code = http.StatusConflict
			}
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(v)
	}
	limit := func(r *http.Request) int {
		n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		return n
	}
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		s, err := e.Status(r.Context())
		write(w, s, err)
	})
	mux.HandleFunc("GET /v1/incidents", func(w http.ResponseWriter, r *http.Request) {
		v, err := st.ListIncidents(r.Context(), r.URL.Query().Get("key"), time.Time{}, limit(r))
		write(w, v, err)
	})
	mux.HandleFunc("GET /v1/incidents/{id}", func(w http.ResponseWriter, r *http.Request) {
		v, err := st.GetIncident(r.Context(), r.PathValue("id"))
		write(w, v, err)
	})
	mux.HandleFunc("GET /v1/actions", func(w http.ResponseWriter, r *http.Request) {
		v, err := st.ListActions(r.Context(), model.ActionStatus(r.URL.Query().Get("status")), limit(r))
		write(w, v, err)
	})
	mux.HandleFunc("POST /v1/actions/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		v, err := e.Approve(r.Context(), r.PathValue("id"))
		write(w, v, err)
	})
	mux.HandleFunc("POST /v1/actions/{id}/reject", func(w http.ResponseWriter, r *http.Request) {
		v, err := e.Reject(r.Context(), r.PathValue("id"))
		write(w, v, err)
	})
	mux.HandleFunc("GET /v1/bans", func(w http.ResponseWriter, r *http.Request) {
		v, err := e.ActiveBans(r.Context())
		write(w, v, err)
	})
	mux.HandleFunc("DELETE /v1/bans/{target}", func(w http.ResponseWriter, r *http.Request) {
		n, err := e.Unban(r.Context(), r.PathValue("target"))
		write(w, map[string]int{"reverted": n}, err)
	})
	mux.HandleFunc("POST /v1/audit", func(w http.ResponseWriter, r *http.Request) {
		v, err := e.RunAudit(r.Context())
		write(w, v, err)
	})
	mux.HandleFunc("GET /v1/findings", func(w http.ResponseWriter, r *http.Request) {
		run, fs, err := st.LatestFindings(r.Context(), "")
		write(w, map[string]any{"run_id": run, "findings": fs}, err)
	})
	return mux
}

// Client calls the control API over a unix socket.
type Client struct {
	hc *http.Client
}

func NewClient(socket string) *Client {
	return &Client{hc: &http.Client{
		Timeout: 10 * time.Minute, // audits can take a while
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		}},
	}}
}

// Do performs a request and decodes JSON into out (if non-nil).
func (c *Client) Do(ctx context.Context, method, path string, q url.Values, out any) error {
	u := "http://warden" + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("daemon unreachable (is wardend running and do you have access to its socket?): %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(b, &e)
		return fmt.Errorf("%s: %s", resp.Status, e.Error)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}
