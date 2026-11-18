package intel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	plain := `# comment
; another
198.51.100.7
203.0.113.0/24 ; SBL123
2001:db8::/32
::ffff:192.0.2.9
203.0.113.8
198.51.100.7	# dup with a tab comment
`
	ps, err := Parse(strings.NewReader(plain), "auto")
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, p := range ps {
		got = append(got, p.String())
	}
	if want := "192.0.2.9/32,198.51.100.7/32,203.0.113.0/24,2001:db8::/32"; strings.Join(got, ",") != want {
		t.Fatalf("got %v, want %s (merged, mapped addresses unmapped)", got, want)
	}
	spamhaus := `{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}
{"cidr":"1.19.0.0/16","sblid":"SBL434604","rir":"apnic"}
{"type":"metadata","timestamp":1731900000,"size":2,"records":2}
`
	ps, err = Parse(strings.NewReader(spamhaus), "auto")
	if err != nil || len(ps) != 2 || ps[1].String() != "1.19.0.0/16" {
		t.Fatalf("spamhaus json: %v %v", ps, err)
	}
	if _, err := Parse(strings.NewReader("<html>\n<body>not a list</body>\n</html>\n"), "plain"); err == nil {
		t.Fatal("an HTML page must not parse as a list")
	}
}

func TestUpdateAndLoad(t *testing.T) {
	body := atomic.Value{}
	body.Store("198.51.100.0/24\n203.0.113.5\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(body.Load().(string))) }))
	defer srv.Close()
	dir := t.TempDir()
	lists := []List{{Name: "test-list", URL: srv.URL, Confidence: 2, Refresh: time.Hour}}
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

	res := Update(context.Background(), nil, dir, lists, now, false)
	if res[0].Err != nil || res[0].Prefixes != 2 {
		t.Fatalf("first update: %+v", res[0])
	}
	if res := Update(context.Background(), nil, dir, lists, now.Add(time.Minute), false); res[0].Skipped == "" {
		t.Fatal("a fresh list should be skipped")
	}
	// An empty download after a non-empty one is refused; the old copy stays.
	body.Store("# nothing today\n")
	if res := Update(context.Background(), nil, dir, lists, now.Add(2*time.Hour), false); res[0].Err == nil {
		t.Fatal("a suddenly empty list must be refused")
	}
	// Too large is refused too.
	body.Store(strings.Repeat("198.51.100.1\n", 100))
	big := []List{{Name: "test-list", URL: srv.URL, MaxBytes: 100}}
	if res := Update(context.Background(), nil, dir, big, now, true); res[0].Err == nil || !strings.Contains(res[0].Err.Error(), "max_bytes") {
		t.Fatalf("oversized list: %+v", res[0])
	}

	set, status, err := Load(dir, lists, now.Add(3*time.Hour), nil)
	if err != nil || len(status) != 1 || status[0].Problem != "" || status[0].Prefixes != 2 {
		t.Fatalf("load: %v %+v", err, status)
	}
	if h, ok := set.Lookup(netip.MustParseAddr("198.51.100.77")); !ok || h.Confidence != 2 || h.Lists[0] != "test-list" {
		t.Fatalf("lookup: %+v %v", h, ok)
	}
	if _, ok := set.Lookup(netip.MustParseAddr("192.0.2.1")); ok {
		t.Fatal("unlisted address hit")
	}
	// Corrupt the local copy: the reload keeps the last good set.
	lp, _ := Paths(dir, "test-list")
	os.WriteFile(lp, []byte("<html>\n<p>oops</p>\n</html>\n"), 0o644)
	future := time.Now().Add(time.Second)
	os.Chtimes(lp, future, future)
	set2, status, err := Load(dir, lists, now.Add(3*time.Hour), set)
	if err == nil || !strings.Contains(status[0].Problem, "keeping the last good copy") {
		t.Fatalf("want last-good fallback, got %v %+v", err, status)
	}
	if _, ok := set2.Lookup(netip.MustParseAddr("203.0.113.5")); !ok {
		t.Fatal("last good copy not kept")
	}
	// Past max_age the list is not used at all.
	set3, status, _ := Load(dir, lists, now.Add(8*24*time.Hour), nil)
	if _, ok := set3.Lookup(netip.MustParseAddr("203.0.113.5")); ok || !strings.Contains(status[0].Problem, "max_age") {
		t.Fatalf("stale list used: %+v", status)
	}
}

func TestListConfig(t *testing.T) {
	l := List{Name: "spamhaus-drop"}.Defaults()
	if l.URL == "" || l.Confidence != 3 || l.Licence == "" || l.Validate() != nil {
		t.Fatalf("built-in defaults: %+v", l)
	}
	for _, bad := range []List{
		{Name: "Bad Name", URL: "https://x"},
		{Name: "custom"}, // no url
		{Name: "custom", URL: "ftp://x"},
		{Name: "custom", URL: "https://x", Confidence: 4},
		{Name: "custom", URL: "https://x", Format: "csv"},
	} {
		if bad.Defaults().Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
