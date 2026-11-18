// Package integrations serves the API that other systems use with scoped
// integration keys (ADR 0008): SOAR proposals, EDR / SIEM findings, and the
// decisions stream for proxy bouncers. It has its own listener, separate from
// the operator dashboard, and no route here can approve, unban, allowlist,
// edit config or touch rules.
package integrations

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/store"
)

// Server is the integration API.
type Server struct {
	e   *core.Engine
	log *slog.Logger
	mux *http.ServeMux

	mu      sync.Mutex
	buckets map[string]*bucket
	now     func() time.Time
}

// Rate limit per key: a burst, then a steady rate.
const (
	burst    = 30
	perSec   = 5
	maxBody  = 64 << 10
	keyField = "X-Api-Key"
)

type bucket struct {
	tokens float64
	last   time.Time
}

// New builds the server with the proposal and finding routes.
func New(e *core.Engine, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	s := &Server{e: e, log: log, mux: http.NewServeMux(), buckets: map[string]*bucket{}, now: time.Now}
	s.Handle("POST /v1/proposals", core.ScopeProposalsWrite, s.propose)
	s.Handle("POST /v1/findings", core.ScopeFindingsWrite, s.finding)
	s.registerDecisions()
	return s
}

type ctxKey struct{}

// KeyFrom returns the authenticated key of a request.
func KeyFrom(r *http.Request) store.APIKey {
	k, _ := r.Context().Value(ctxKey{}).(store.APIKey)
	return k
}

// Handle registers a route that needs a key with scope.
func (s *Server) Handle(pattern, scope string, h http.HandlerFunc) {
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		secret := r.Header.Get(keyField)
		if secret == "" {
			secret, _ = strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		}
		k, err := s.e.Authenticate(r.Context(), strings.TrimSpace(secret))
		if err != nil {
			s.log.Warn("integration request with an unknown or revoked key", "remote", r.RemoteAddr, "path", r.URL.Path)
			writeErr(w, http.StatusUnauthorized, "unknown or revoked integration key")
			return
		}
		if !contains(k.Scopes, scope) {
			s.log.Warn("integration key lacks scope", "key", k.Name, "scope", scope, "path", r.URL.Path)
			writeErr(w, http.StatusForbidden, "this key does not have scope "+scope)
			return
		}
		if !s.allow(k.Name) {
			writeErr(w, http.StatusTooManyRequests, "rate limit")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		s.log.Info("integration request", "key", k.Name, "method", r.Method, "path", r.URL.Path)
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, k)))
	})
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func (s *Server) allow(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	b := s.buckets[key]
	if b == nil {
		b = &bucket{tokens: burst, last: now}
		s.buckets[key] = b
	}
	b.tokens = min(burst, b.tokens+now.Sub(b.last).Seconds()*perSec)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler { return s.mux }

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("one JSON object expected")
	}
	return nil
}

func status(err error) int {
	switch {
	case errors.Is(err, core.ErrInvalid):
		return http.StatusBadRequest
	case errors.Is(err, core.ErrDuplicate), errors.Is(err, core.ErrConflict):
		return http.StatusConflict
	case errors.Is(err, core.ErrUnavailable):
		return http.StatusServiceUnavailable
	}
	return http.StatusInternalServerError
}

// propose: a SOAR or script proposal, decided by policy like any other.
func (s *Server) propose(w http.ResponseWriter, r *http.Request) {
	var in core.IntegrationProposal
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON: "+err.Error())
		return
	}
	row, err := s.e.ProposeFromKey(r.Context(), KeyFrom(r).Name, in)
	if err != nil {
		writeErr(w, status(err), err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"id": row.Action.ID, "status": row.Action.Status, "decision": row.Decision})
}

// finding: an EDR / SIEM alert, queued as an event for correlation.
func (s *Server) finding(w http.ResponseWriter, r *http.Request) {
	var in core.IntegrationFinding
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON: "+err.Error())
		return
	}
	if err := s.e.SubmitFinding(KeyFrom(r).Name, in); err != nil {
		writeErr(w, status(err), err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "queued"})
}

// Options configure the listener.
type Options struct {
	Listen          string
	TLSCert, TLSKey string
}

// Serve listens until ctx is cancelled, with TLS when a certificate is set.
func (s *Server) Serve(ctx context.Context, o Options) error {
	ln, err := net.Listen("tcp", o.Listen)
	if err != nil {
		return fmt.Errorf("integrations: %w", err)
	}
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		BaseContext: func(net.Listener) context.Context { return ctx }}
	if o.TLSCert != "" {
		cert, err := tls.LoadX509KeyPair(o.TLSCert, o.TLSKey)
		if err != nil {
			ln.Close()
			return fmt.Errorf("integrations: TLS: %w", err)
		}
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
		ln = tls.NewListener(ln, srv.TLSConfig)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	s.log.Info("integrations listening", "addr", o.Listen, "tls", o.TLSCert != "")
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		_ = srv.Close()
	}
	return nil
}
