package intel

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A redirect to another host must not carry the feed's key header, and
// https may not be downgraded.
func TestRedirectDropsKeyHeader(t *testing.T) {
	var gotKey, gotUA string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey, gotUA = r.Header.Get("Auth-Key"), r.Header.Get("User-Agent")
		_, _ = w.Write([]byte("198.51.100.1\n"))
	}))
	defer other.Close()
	// Same address, different host name: "localhost" vs "127.0.0.1".
	target := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target, http.StatusFound)
	}))
	defer first.Close()

	req, _ := http.NewRequest("GET", first.URL, nil)
	req.Header.Set("Auth-Key", "secret")
	req.Header.Set("User-Agent", "warden")
	resp, err := HTTPClient(5 * time.Second).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if gotKey != "" || gotUA != "warden" {
		t.Fatalf("after a cross-host redirect: Auth-Key=%q User-Agent=%q", gotKey, gotUA)
	}

	https := &http.Request{URL: mustURL(t, "http://example.test/x"), Header: http.Header{}}
	if err := checkRedirect(https, []*http.Request{{URL: mustURL(t, "https://example.test/")}}); err == nil {
		t.Fatal("https to http redirect allowed")
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestPlainHTTP(t *testing.T) {
	for u, want := range map[string]bool{
		"http://feeds.example/x": true, "https://feeds.example/x": false, "file:///x": false,
		"http://127.0.0.1:8080/x": false, "http://localhost/x": false, "http://[::1]/x": false,
	} {
		if PlainHTTP(u) != want {
			t.Errorf("%s: %v", u, !want)
		}
	}
}
