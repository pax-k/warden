package metrics

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandler(t *testing.T) {
	r := New()
	r.Inc(`warden_events_total{kind="auth.fail"}`)
	r.Add(`warden_events_total{kind="auth.fail"}`, 2)
	r.Gauge("warden_incidents_open", func() float64 { return 4 })
	srv := httptest.NewServer(r.Handler())
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	body := string(b)
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("content type %q", resp.Header.Get("Content-Type"))
	}
	for _, want := range []string{"warden_events_total{kind=\"auth.fail\"} 3\n", "warden_incidents_open 4\n"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in:\n%s", want, body)
		}
	}
	if r.Get(`warden_events_total{kind="auth.fail"}`) != 3 {
		t.Fatal("Get")
	}
}
