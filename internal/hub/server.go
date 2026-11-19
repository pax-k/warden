package hub

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/web"
	"github.com/pax-k/warden/pkg/clock"
)

// Config is hub.yaml.
type Config struct {
	Listen   string `yaml:"listen"` // default 127.0.0.1:9480
	TLSCert  string `yaml:"tls_cert"`
	TLSKey   string `yaml:"tls_key"`
	DataDir  string `yaml:"data_dir"` // default /var/lib/warden-hub
	Customer string `yaml:"customer"` // shown in the fleet view
	// TokenEnv names the variable with the operator token for the fleet
	// API (default WARDEN_HUB_TOKEN).
	TokenEnv string `yaml:"token_env"`
	// Dashboards maps a host name to its own dashboard URL, linked from the
	// fleet view (W3). Empty: no links.
	Dashboards map[string]string `yaml:"dashboards"`
}

// RatePerMinute bounds each key's ingest requests. exporter.http sends a
// batch every few seconds at most; kept here, not in config.
const RatePerMinute = 120

// FailuresPerMinute bounds failed authentications per client address, so
// requests with bad keys can't keep the store busy.
const FailuresPerMinute = 30

// LoadConfig reads hub.yaml and checks it: TLS is required on any address
// but loopback.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{}
	if err := yaml.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, c.check()
}

func (c *Config) check() error {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:9480"
	}
	if c.DataDir == "" {
		c.DataDir = "/var/lib/warden-hub"
	}
	if c.TokenEnv == "" {
		c.TokenEnv = "WARDEN_HUB_TOKEN"
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("listen %q: %w", c.Listen, err)
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("tls_cert and tls_key go together")
	}
	if !loopback(host) && c.TLSCert == "" {
		return fmt.Errorf("listen %s is not loopback: set tls_cert and tls_key (host keys travel in headers)", c.Listen)
	}
	for h, u := range c.Dashboards {
		if p, err := url.Parse(u); err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" {
			return fmt.Errorf("dashboards.%s: %q is not an http(s) URL", h, u)
		}
	}
	return nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// DBPath is hub.db in the data dir.
func (c *Config) DBPath() string { return filepath.Join(c.DataDir, "hub.db") }

// Server is the hub's HTTP side.
type Server struct {
	cfg   *Config
	st    *Store
	log   *slog.Logger
	clock clock.Clock
	token string // the operator token for the fleet API

	dash http.Handler // the fleet dashboard, when EnableDashboard ran

	mu      sync.Mutex
	buckets map[string]*bucket // per host
	counts  map[string]uint64  // warden_hub_ingest_total{result}, and stream_* for warden_hub_stream_total
}

type bucket struct {
	tokens float64
	last   time.Time
}

// NewServer wires a server; token is the fleet API's operator token.
func NewServer(cfg *Config, st *Store, log *slog.Logger, c clock.Clock, token string) *Server {
	if c == nil {
		c = clock.Real{}
	}
	return &Server{cfg: cfg, st: st, log: log, clock: c, token: token, buckets: map[string]*bucket{}, counts: map[string]uint64{}}
}

// Handler serves the hub API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /hub/v1/ingest", s.ingest)
	mux.HandleFunc("GET /hub/v1/hosts", s.operator(s.hosts))
	mux.HandleFunc("GET /hub/v1/incidents", s.operator(s.incidents))
	mux.HandleFunc("GET /hub/v1/bans", s.bans)
	mux.HandleFunc("GET /hub/v1/bans/stream", s.stream)
	mux.HandleFunc("GET /hub/v1/fleet", s.operator(s.fleet))
	mux.HandleFunc("GET /metrics", s.operator(s.metrics))
	if s.dash != nil {
		mux.Handle("/", s.dash)
	}
	return mux
}

// EnableDashboard serves the dashboard bundle in hub mode beside the API
// (W3): the fleet view, read only, behind a login with the operator token.
// Its only API is GET /api/v1/fleet.
func (s *Server) EnableDashboard() error {
	api := http.NewServeMux()
	api.HandleFunc("GET /v1/fleet", s.fleet)
	host, _, _ := net.SplitHostPort(s.cfg.Listen)
	// Off loopback the hub already requires TLS (check), so any Host header
	// is the hub's own name.
	ws, err := web.New(web.Options{Listen: s.cfg.Listen, Token: s.token, TokenEnv: s.cfg.TokenEnv, AllowRemote: !loopback(host),
		API: api, Log: s.log, Mode: "hub"})
	if err != nil {
		return err
	}
	s.dash = ws.Handler()
	return nil
}

func (s *Server) count(result string) {
	s.mu.Lock()
	s.counts[result]++
	s.mu.Unlock()
}

// allow takes one request from the host's bucket.
func (s *Server) allow(host string) bool { return s.take("host:"+host, RatePerMinute, true) }

// take refills name's bucket at rate a minute and, when spend is set,
// takes a token from it. It reports whether a token was there.
func (s *Server) take(name string, rate float64, spend bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock.Now()
	b := s.buckets[name]
	if b == nil {
		if len(s.buckets) > 10000 { // bad-key buckets of many addresses: start over
			s.buckets = map[string]*bucket{}
		}
		b = &bucket{tokens: rate, last: now}
		s.buckets[name] = b
	}
	b.tokens = min(rate, b.tokens+now.Sub(b.last).Minutes()*rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	if spend {
		b.tokens--
	}
	return true
}

func clientAddr(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func bearer(r *http.Request) string {
	v, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return ""
	}
	return strings.TrimSpace(v)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (s *Server) ingest(w http.ResponseWriter, r *http.Request) {
	failures := "fail:" + clientAddr(r)
	if !s.take(failures, FailuresPerMinute, false) {
		s.count("rate_limited")
		w.Header().Set("Retry-After", "60")
		fail(w, http.StatusTooManyRequests, "too many failed authentications from this address")
		return
	}
	host, err := s.st.Authenticate(r.Context(), bearer(r), ScopeIngest)
	if err != nil {
		s.take(failures, FailuresPerMinute, true)
		s.count("unauthorized")
		fail(w, http.StatusUnauthorized, err.Error())
		return
	}
	if !s.allow(host) {
		s.count("rate_limited")
		w.Header().Set("Retry-After", "1")
		fail(w, http.StatusTooManyRequests, fmt.Sprintf("over %d requests a minute", RatePerMinute))
		return
	}
	body := http.MaxBytesReader(w, r.Body, MaxBody)
	res, err := s.st.Ingest(r.Context(), host, body, s.clock.Now())
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		s.count("too_large")
		fail(w, http.StatusBadRequest, fmt.Sprintf("body over %d bytes", MaxBody))
		return
	case errors.Is(err, ErrMalformed):
		s.count("malformed")
		fail(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		s.count("store_error")
		s.log.Error("hub: ingest", "host", host, "err", err)
		fail(w, http.StatusInternalServerError, "store error")
		return
	}
	s.mu.Lock()
	s.counts["stored"] += uint64(res.Stored)
	s.counts["duplicate"] += uint64(res.Duplicates)
	s.counts["dropped"] += uint64(res.Dropped)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, res)
}

// operator guards the fleet API with the operator token.
func (s *Server) operator(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := bearer(r)
		if s.token == "" || subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
			fail(w, http.StatusUnauthorized, "the fleet API needs the operator token")
			return
		}
		h(w, r)
	}
}

func (s *Server) fleet(w http.ResponseWriter, r *http.Request) {
	f, err := s.st.Fleet(r.Context(), s.clock.Now(), s.cfg.Dashboards)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	f.Customer = s.cfg.Customer
	writeJSON(w, http.StatusOK, f)
}

func (s *Server) hosts(w http.ResponseWriter, r *http.Request) {
	hs, err := s.st.Hosts(r.Context())
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	if hs == nil {
		hs = []Host{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"customer": s.cfg.Customer, "hosts": hs})
}

func (s *Server) incidents(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > MaxIncidents {
		limit = DefaultIncidents
	}
	// One more than asked says whether the list was cut.
	is, err := s.st.Incidents(r.Context(), r.URL.Query().Get("host"), limit+1)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	more := len(is) > limit
	if more {
		is = is[:limit]
	}
	writeJSON(w, http.StatusOK, map[string]any{"incidents": is, "more": more})
}

// bans is readable by the operator, and by host keys with bans:read (W2's
// hosts pull the fleet's bans with it).
func (s *Server) bans(w http.ResponseWriter, r *http.Request) {
	tok := bearer(r)
	isOperator := s.token != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(s.token)) == 1
	if !isOperator {
		if _, err := s.st.Authenticate(r.Context(), tok, ScopeBansRead); err != nil {
			fail(w, http.StatusUnauthorized, err.Error())
			return
		}
	}
	bs, err := s.st.Bans(r.Context(), s.clock.Now())
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bans": bs})
}

// stream is a host's pull of the bans other hosts' operators approved (W2),
// with a bans:read key. The key decides the host, as for ingest.
func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	failures := "fail:" + clientAddr(r)
	if !s.take(failures, FailuresPerMinute, false) {
		s.count("stream_rate_limited")
		w.Header().Set("Retry-After", "60")
		fail(w, http.StatusTooManyRequests, "too many failed authentications from this address")
		return
	}
	host, err := s.st.Authenticate(r.Context(), bearer(r), ScopeBansRead)
	if err != nil {
		s.take(failures, FailuresPerMinute, true)
		s.count("stream_unauthorized")
		fail(w, http.StatusUnauthorized, err.Error())
		return
	}
	if !s.allow(host) {
		s.count("stream_rate_limited")
		w.Header().Set("Retry-After", "1")
		fail(w, http.StatusTooManyRequests, fmt.Sprintf("over %d requests a minute", RatePerMinute))
		return
	}
	ans, err := s.st.Stream(r.Context(), host, r.URL.Query().Get("startup") == "true", s.clock.Now())
	if err != nil {
		s.count("stream_error")
		s.log.Error("hub: bans stream", "host", host, "err", err)
		fail(w, http.StatusInternalServerError, "store error")
		return
	}
	s.mu.Lock()
	s.counts["stream_new"] += uint64(len(ans.New))
	s.counts["stream_deleted"] += uint64(len(ans.Deleted))
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, ans)
}

// metrics is the Prometheus text, with the operator token (a local proxy
// would make every caller look like loopback).
func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	keys := make([]string, 0, len(s.counts))
	for k := range s.counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintln(w, "# TYPE warden_hub_ingest_total counter")
	for _, k := range keys {
		if !strings.HasPrefix(k, "stream_") {
			fmt.Fprintf(w, "warden_hub_ingest_total{result=%q} %d\n", k, s.counts[k])
		}
	}
	fmt.Fprintln(w, "# TYPE warden_hub_stream_total counter")
	for _, k := range keys {
		if r, ok := strings.CutPrefix(k, "stream_"); ok {
			fmt.Fprintf(w, "warden_hub_stream_total{result=%q} %d\n", r, s.counts[k])
		}
	}
	s.mu.Unlock()
}

// Serve runs the hub until ctx is cancelled. c is its clock (nil: the real
// one; a fixed one serves replayed demo data, whose bans are in the past).
func Serve(ctx context.Context, cfg *Config, log *slog.Logger, c clock.Clock) error {
	if c == nil {
		c = clock.Real{}
	}
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return err
	}
	st, err := OpenStore(cfg.DBPath())
	if err != nil {
		return err
	}
	defer st.Close()
	token := os.Getenv(cfg.TokenEnv)
	if token == "" {
		log.Warn("hub: no operator token: the fleet API answers 401 until " + cfg.TokenEnv + " is set")
	}
	hs := NewServer(cfg, st, log, c, token)
	if err := hs.EnableDashboard(); err != nil {
		log.Warn("hub: no fleet dashboard", "err", err)
	}
	srv := &http.Server{Addr: cfg.Listen, Handler: hs.Handler(),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, WriteTimeout: time.Minute}
	errc := make(chan error, 1)
	go func() {
		log.Info("hub listening", "addr", cfg.Listen, "tls", cfg.TLSCert != "")
		if cfg.TLSCert != "" {
			errc <- srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(sctx)
	case err := <-errc:
		return err
	}
}
