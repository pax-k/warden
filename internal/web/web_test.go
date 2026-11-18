package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

const testToken = "correct-horse-battery-staple"

func newTestServer(t *testing.T, opt Options) (*Server, *httptest.Server) {
	t.Helper()
	if opt.Listen == "" {
		opt.Listen = "127.0.0.1:0"
	}
	opt.Token = testToken
	opt.API = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"path": r.URL.Path, "method": r.Method})
	})
	if opt.Assets == nil {
		opt.Assets = fstest.MapFS{
			"index.html":    {Data: []byte("<html>app</html>")},
			"assets/app.js": {Data: []byte("console.log(1)")},
		}
	}
	s, err := New(opt)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return s, srv
}

func do(t *testing.T, c *http.Client, method, url, body string, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func TestLoginGatesAPI(t *testing.T) {
	_, srv := newTestServer(t, Options{})
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}

	if resp, _ := do(t, c, "GET", srv.URL+"/api/v1/status", "", nil); resp.StatusCode != 401 {
		t.Fatalf("API without session = %d, want 401", resp.StatusCode)
	}
	if resp, _ := do(t, c, "POST", srv.URL+"/api/login", `{"token":"wrong"}`, nil); resp.StatusCode != 401 {
		t.Fatalf("wrong token = %d, want 401", resp.StatusCode)
	}
	resp, _ := do(t, c, "POST", srv.URL+"/api/login", `{"token":"`+testToken+`"}`, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("login = %d", resp.StatusCode)
	}
	var ck *http.Cookie
	for _, x := range resp.Cookies() {
		if x.Name == cookieName {
			ck = x
		}
	}
	if ck == nil || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie must be HttpOnly and SameSite=Strict: %+v", ck)
	}
	resp, body := do(t, c, "GET", srv.URL+"/api/v1/status", "", nil)
	if resp.StatusCode != 200 || !strings.Contains(body, `"/v1/status"`) {
		t.Fatalf("API with session = %d %s (prefix /api should be stripped)", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("API responses must not be cached")
	}
	if resp, _ := do(t, c, "POST", srv.URL+"/api/logout", "", nil); resp.StatusCode != 200 {
		t.Fatalf("logout = %d", resp.StatusCode)
	}
	if resp, _ := do(t, c, "GET", srv.URL+"/api/v1/status", "", nil); resp.StatusCode != 401 {
		t.Fatalf("API after logout = %d, want 401", resp.StatusCode)
	}

	// Bearer token works for scripts; a wrong one does not.
	if resp, _ := do(t, http.DefaultClient, "GET", srv.URL+"/api/v1/status", "", map[string]string{"Authorization": "Bearer " + testToken}); resp.StatusCode != 200 {
		t.Fatalf("bearer = %d", resp.StatusCode)
	}
	if resp, _ := do(t, http.DefaultClient, "GET", srv.URL+"/api/v1/status", "", map[string]string{"Authorization": "Bearer nope"}); resp.StatusCode != 401 {
		t.Fatalf("bad bearer = %d", resp.StatusCode)
	}
}

func TestSessionExpires(t *testing.T) {
	s, srv := newTestServer(t, Options{})
	now := time.Now()
	s.now = func() time.Time { return now }
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	do(t, c, "POST", srv.URL+"/api/login", `{"token":"`+testToken+`"}`, nil)
	now = now.Add(sessionTTL - time.Minute)
	if resp, _ := do(t, c, "GET", srv.URL+"/api/v1/x", "", nil); resp.StatusCode != 200 {
		t.Fatalf("within TTL = %d", resp.StatusCode)
	}
	now = now.Add(sessionTTL - time.Minute) // use slid the expiry forward
	if resp, _ := do(t, c, "GET", srv.URL+"/api/v1/x", "", nil); resp.StatusCode != 200 {
		t.Fatalf("sliding expiry = %d", resp.StatusCode)
	}
	now = now.Add(sessionTTL + time.Minute)
	if resp, _ := do(t, c, "GET", srv.URL+"/api/v1/x", "", nil); resp.StatusCode != 401 {
		t.Fatalf("after TTL = %d, want 401", resp.StatusCode)
	}
}

func TestLoginThrottle(t *testing.T) {
	s, srv := newTestServer(t, Options{})
	now := time.Now()
	s.now = func() time.Time { return now }
	for range loginFailLimit {
		if resp, _ := do(t, http.DefaultClient, "POST", srv.URL+"/api/login", `{"token":"x"}`, nil); resp.StatusCode != 401 {
			t.Fatalf("failed login = %d", resp.StatusCode)
		}
	}
	// Locked out: even the right token is refused until the window passes.
	if resp, _ := do(t, http.DefaultClient, "POST", srv.URL+"/api/login", `{"token":"`+testToken+`"}`, nil); resp.StatusCode != 429 {
		t.Fatalf("throttled login = %d, want 429", resp.StatusCode)
	}
	now = now.Add(loginFailWindow + time.Second)
	if resp, _ := do(t, http.DefaultClient, "POST", srv.URL+"/api/login", `{"token":"`+testToken+`"}`, nil); resp.StatusCode != 200 {
		t.Fatalf("login after window = %d", resp.StatusCode)
	}
}

// Bearer guesses count against the throttle, and once locked out even the
// right token is refused.
func TestBearerThrottled(t *testing.T) {
	s, srv := newTestServer(t, Options{})
	now := time.Now()
	s.now = func() time.Time { return now }
	for range loginFailLimit {
		if resp, _ := do(t, http.DefaultClient, "GET", srv.URL+"/api/v1/x", "", map[string]string{"Authorization": "Bearer wrong-guess"}); resp.StatusCode != 401 {
			t.Fatalf("bad bearer = %d", resp.StatusCode)
		}
	}
	if resp, _ := do(t, http.DefaultClient, "GET", srv.URL+"/api/v1/x", "", map[string]string{"Authorization": "Bearer " + testToken}); resp.StatusCode != 401 {
		t.Fatalf("bearer while throttled = %d, want 401", resp.StatusCode)
	}
	now = now.Add(loginFailWindow + time.Second)
	if resp, _ := do(t, http.DefaultClient, "GET", srv.URL+"/api/v1/x", "", map[string]string{"Authorization": "Bearer " + testToken}); resp.StatusCode != 200 {
		t.Fatalf("bearer after window = %d", resp.StatusCode)
	}
}

// One noisy client does not lock out the others; many clients together hit
// the global cap.
func TestThrottlePerClient(t *testing.T) {
	s, _ := newTestServer(t, Options{})
	now := time.Now()
	for range loginFailLimit {
		s.fail(now, "203.0.113.1")
	}
	if !s.throttled(now, "203.0.113.1") || s.throttled(now, "198.51.100.2") {
		t.Fatal("per-client limit wrong")
	}
	for i := range loginFailLimitGlobal {
		s.fail(now, "198.51.100."+string(rune('a'+i%26)))
	}
	if !s.throttled(now, "192.0.2.77") {
		t.Fatal("global limit not applied")
	}
	if s.throttled(now.Add(loginFailWindow+time.Second), "192.0.2.77") {
		t.Fatal("failures did not expire")
	}
}

func TestGuards(t *testing.T) {
	_, srv := newTestServer(t, Options{Hosts: []string{"warden.internal"}})
	auth := func(extra map[string]string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + testToken}
		for k, v := range extra {
			h[k] = v
		}
		return h
	}
	cases := []struct {
		name, method string
		hdr          map[string]string
		want         int
	}{
		{"plain", "GET", nil, 200},
		{"rebinding host", "GET", map[string]string{"Host": "evil.example"}, 403},
		{"configured host", "GET", map[string]string{"Host": "warden.internal"}, 200},
		{"localhost host", "GET", map[string]string{"Host": "localhost:9478"}, 200},
		{"cross-origin post", "POST", map[string]string{"Origin": "https://evil.example"}, 403},
		{"cross-site fetch metadata", "POST", map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
		{"cross-site get", "GET", map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
		{"same-origin post", "POST", map[string]string{"Origin": srv.URL, "Sec-Fetch-Site": "same-origin"}, 200},
		{"script post without origin", "POST", nil, 200},
	}
	for _, tc := range cases {
		resp, body := do(t, http.DefaultClient, tc.method, srv.URL+"/api/v1/actions/1/approve", "", auth(tc.hdr))
		if resp.StatusCode != tc.want {
			t.Errorf("%s: %d, want %d (%s)", tc.name, resp.StatusCode, tc.want, strings.TrimSpace(body))
		}
		if resp.Header.Get("Content-Security-Policy") == "" || resp.Header.Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: security headers missing", tc.name)
		}
	}
}

func TestStaticAndSPAFallback(t *testing.T) {
	_, srv := newTestServer(t, Options{})
	for path, want := range map[string]string{"/": "<html>app</html>", "/incidents/abc": "<html>app</html>", "/ips/10.0.0.5": "<html>app</html>", "/ips/2001:db8::1": "<html>app</html>", "/assets/app.js": "console.log(1)"} {
		resp, body := do(t, http.DefaultClient, "GET", srv.URL+path, "", nil)
		if resp.StatusCode != 200 || body != want {
			t.Errorf("GET %s = %d %q", path, resp.StatusCode, body)
		}
	}
	if resp, _ := do(t, http.DefaultClient, "GET", srv.URL+"/assets/app.js", "", nil); !strings.Contains(resp.Header.Get("Cache-Control"), "immutable") {
		t.Error("hashed assets should be cached immutably")
	}
	// A missing asset is a 404, not the app shell (which would be parsed as JS).
	for _, path := range []string{"/assets/missing.js", "/favicon.ico"} {
		if resp, _ := do(t, http.DefaultClient, "GET", srv.URL+path, "", nil); resp.StatusCode != 404 {
			t.Errorf("GET %s = %d, want 404", path, resp.StatusCode)
		}
	}
}

func TestNewValidates(t *testing.T) {
	api := http.NotFoundHandler()
	for name, opt := range map[string]Options{
		"short token":  {Listen: "127.0.0.1:1", Token: "short", API: api},
		"public bind":  {Listen: "0.0.0.0:9478", Token: testToken, API: api},
		"lan bind":     {Listen: "192.168.1.5:9478", Token: testToken, API: api},
		"missing port": {Listen: "127.0.0.1", Token: testToken, API: api},
		"no api":       {Listen: "127.0.0.1:1", Token: testToken},
	} {
		if _, err := New(opt); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	for name, opt := range map[string]Options{
		"loopback":       {Listen: "127.0.0.1:9478", Token: testToken, API: api},
		"ipv6 loopback":  {Listen: "[::1]:9478", Token: testToken, API: api},
		"remote allowed": {Listen: "0.0.0.0:9478", Token: testToken, API: api, AllowRemote: true},
	} {
		if _, err := New(opt); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
