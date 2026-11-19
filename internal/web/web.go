// Package web serves the dashboard: the embedded single-page app plus the
// control API behind token login, on a loopback TCP listener.
//
// The control API on the unix socket is protected by file permissions. A TCP
// port has no such protection (any local process, and any web page via the
// browser, can reach it), so everything here requires a session, and requests
// are checked against DNS-rebinding and cross-site request forgery.
package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
)

const (
	cookieName   = "warden_session"
	sessionTTL   = 12 * time.Hour
	minTokenLen  = 16
	maxBodyBytes = 1 << 20
	// Failed token checks (logins and Bearer requests) per loginFailWindow:
	// per client address, and across all clients so many addresses cannot
	// guess in parallel. One noisy client no longer locks everyone out.
	loginFailLimit       = 10
	loginFailLimitGlobal = 100
	loginFailWindow      = time.Minute
)

// Options configure the server.
type Options struct {
	Listen string
	// Token is the shared secret users log in with.
	Token string
	// TokenEnv names the variable the token comes from; the login page shows
	// it so the operator knows where to look. It is not secret.
	TokenEnv string
	// AllowRemote permits a non-loopback listen address and any Host header.
	// Only sensible behind a TLS-terminating reverse proxy.
	AllowRemote bool
	// Hosts are extra Host header values to accept (e.g. a reverse-proxy name).
	Hosts []string
	// API handles /api/v1/… (it sees paths starting at /v1/).
	API http.Handler
	Log *slog.Logger
	// Assets overrides the embedded UI (tests).
	Assets fs.FS
	// Mode is what the dashboard shows: "host" (default) or "hub", the
	// warden-hub fleet view (W3). /api/session tells the app.
	Mode string
}

// Server is the dashboard HTTP server.
type Server struct {
	opt    Options
	token  [32]byte
	assets fs.FS
	now    func() time.Time

	mu       sync.Mutex
	sessions map[string]time.Time   // id -> expiry
	fails    map[string][]time.Time // client address -> recent failures
	allFails []time.Time
}

// ValidateListen checks that addr is host:port and, unless allowRemote, loopback.
func ValidateListen(addr string, allowRemote bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("web.listen: %w", err)
	}
	if allowRemote {
		return nil
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("web.listen %q is not a loopback address; reach the dashboard through an SSH tunnel, or set web.allow_remote behind a TLS reverse proxy", addr)
	}
	return nil
}

// New validates options and builds a server.
func New(opt Options) (*Server, error) {
	if err := ValidateListen(opt.Listen, opt.AllowRemote); err != nil {
		return nil, err
	}
	if len(opt.Token) < minTokenLen {
		return nil, fmt.Errorf("web: login token must be at least %d characters", minTokenLen)
	}
	if opt.API == nil {
		return nil, errors.New("web: API handler is required")
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.Mode == "" {
		opt.Mode = "host"
	}
	s := &Server{opt: opt, token: sha256.Sum256([]byte(opt.Token)), sessions: map[string]time.Time{}, now: time.Now}
	s.assets = opt.Assets
	if s.assets == nil {
		s.assets = embeddedAssets()
	}
	return s, nil
}

// HasUI reports whether the binary was built with the dashboard embedded.
func HasUI() bool { return embeddedAssets() != nil }

// Run serves until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.opt.Listen)
	if err != nil {
		return fmt.Errorf("web: %w", err)
	}
	return s.Serve(ctx, ln)
}

// Serve serves on ln until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	// No WriteTimeout: the live stream and chat responses are long-lived.
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		BaseContext: func(net.Listener) context.Context { return ctx }}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		_ = srv.Close() // streams never go idle on their own
	}
	return nil
}

// Handler is the full request pipeline.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("POST /api/logout", s.logout)
	mux.HandleFunc("GET /api/session", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"authenticated": s.authenticated(r), "ui": s.assets != nil, "token_env": s.opt.TokenEnv, "mode": s.opt.Mode})
	})
	api := http.StripPrefix("/api", s.opt.API)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		if !s.authenticated(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "not logged in"})
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		api.ServeHTTP(w, r)
	})
	mux.HandleFunc("/", s.static)
	return s.guard(mux)
}

// guard rejects requests that could only come from a rebinding or cross-site
// attack, and sets security headers.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "+
			"connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if !s.hostAllowed(r.Host) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "host not allowed"})
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-site request refused"})
			return
		}
		// Cross-site GETs carry no session (SameSite=Strict), but refuse the
		// API to them outright as well.
		if site := r.Header.Get("Sec-Fetch-Site"); strings.HasPrefix(r.URL.Path, "/api/") && (site == "cross-site" || site == "same-site") {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-site request refused"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) hostAllowed(hostport string) bool {
	if s.opt.AllowRemote {
		return true
	}
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	for _, h := range s.opt.Hosts {
		if strings.EqualFold(h, host) || strings.EqualFold(h, hostport) {
			return true
		}
	}
	return false
}

// sameOrigin checks the Origin header of a state-changing request. Browsers
// always send it on such requests; non-browser clients may omit it.
func sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	return err == nil && strings.EqualFold(u.Host, r.Host)
}

func (s *Server) tokenOK(got string) bool {
	sum := sha256.Sum256([]byte(got))
	return subtle.ConstantTimeCompare(sum[:], s.token[:]) == 1
}

func (s *Server) authenticated(r *http.Request) bool {
	if v, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		// Bearer guesses count against the same throttle as logins.
		now, client := s.now(), clientAddr(r)
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.throttled(now, client) {
			return false
		}
		if !s.tokenOK(v) {
			s.fail(now, client)
			return false
		}
		return true
	}
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" {
		return false
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.sessions[c.Value]
	if !ok || !exp.After(now) {
		delete(s.sessions, c.Value)
		return false
	}
	s.sessions[c.Value] = now.Add(sessionTTL) // sliding expiry
	return true
}

// clientAddr is the client's address without the port. Behind a reverse
// proxy every client shares the proxy's address, which is no worse than the
// old global limit.
func clientAddr(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func recent(ts []time.Time, now time.Time) []time.Time {
	keep := ts[:0]
	for _, t := range ts {
		if now.Sub(t) < loginFailWindow {
			keep = append(keep, t)
		}
	}
	return keep
}

// throttled reports whether token checks from client are locked out, and
// prunes old failures. The caller holds s.mu.
func (s *Server) throttled(now time.Time, client string) bool {
	s.allFails = recent(s.allFails, now)
	for c, ts := range s.fails {
		if ts = recent(ts, now); len(ts) == 0 {
			delete(s.fails, c)
		} else {
			s.fails[c] = ts
		}
	}
	return len(s.fails[client]) >= loginFailLimit || len(s.allFails) >= loginFailLimitGlobal
}

// fail records a failed token check. The caller holds s.mu.
func (s *Server) fail(now time.Time, client string) {
	if s.fails == nil {
		s.fails = map[string][]time.Time{}
	}
	s.fails[client] = append(s.fails[client], now)
	s.allFails = append(s.allFails, now)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	now, client := s.now(), clientAddr(r)
	s.mu.Lock()
	if s.throttled(now, client) {
		s.mu.Unlock()
		w.Header().Set("Retry-After", "60")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed logins; try again in a minute"})
		return
	}
	if !s.tokenOK(body.Token) {
		s.fail(now, client)
		s.mu.Unlock()
		s.opt.Log.Warn("web: failed login", "remote", r.RemoteAddr)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "wrong token"})
		return
	}
	for id, exp := range s.sessions {
		if !exp.After(now) {
			delete(s.sessions, id)
		}
	}
	var raw [32]byte
	_, _ = rand.Read(raw[:])
	id := hex.EncodeToString(raw[:])
	s.sessions[id] = now.Add(sessionTTL)
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https", MaxAge: int(sessionTTL.Seconds())})
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": false})
}

// static serves the single-page app: real files as they are, and index.html
// for every other path so client-side routes survive a reload.
func (s *Server) static(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.assets == nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, noUIPage)
		return
	}
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name == "" {
		name = "index.html"
	}
	if st, err := fs.Stat(s.assets, name); err != nil || st.IsDir() {
		// A missing file is a 404; anything else is a client-side route.
		// (Routes may contain dots, e.g. /ips/10.0.0.5, so only known file
		// extensions count as files.)
		if strings.HasPrefix(name, "assets/") || staticExt[strings.ToLower(path.Ext(name))] {
			http.NotFound(w, r)
			return
		}
		name = "index.html"
	}
	if strings.HasPrefix(name, "assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	http.ServeFileFS(w, r, s.assets, name)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

var staticExt = map[string]bool{".js": true, ".mjs": true, ".css": true, ".map": true, ".ico": true, ".png": true, ".svg": true,
	".jpg": true, ".webp": true, ".woff": true, ".woff2": true, ".json": true, ".txt": true, ".webmanifest": true}

const noUIPage = `<!doctype html><meta charset="utf-8"><title>warden</title>
<body style="font:16px/1.5 system-ui;max-width:40rem;margin:4rem auto;padding:0 1rem">
<h1>warden</h1>
<p>This binary was built without the dashboard. The API is available under <code>/api/v1/</code>.</p>
<p>Build with <code>make build-ui</code> to embed the dashboard.</p>
</body>`
