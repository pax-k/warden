package intel

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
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
	if res[0].Err != nil || res[0].Count != 2 || res[0].Unit != "prefixes" {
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

func TestKeyedListAndHash(t *testing.T) {
	var gotKey atomic.Value
	gotKey.Store("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey.Store(r.Header.Get("Auth-Key"))
		w.Write([]byte("203.0.113.5\n198.51.100.0/24\n"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	l := List{Name: "keyed", URL: srv.URL, KeyEnv: "WARDEN_TEST_INTEL_KEY", KeyHeader: "Auth-Key"}
	if err := l.Defaults().Validate(); err != nil {
		t.Fatal(err)
	}

	// No key in the environment: nothing is requested.
	t.Setenv("WARDEN_TEST_INTEL_KEY", "")
	if res := Update(context.Background(), nil, dir, []List{l}, now, true); res[0].Err == nil || !strings.Contains(res[0].Err.Error(), "not set") {
		t.Fatalf("want missing-key error, got %+v", res[0])
	}
	if gotKey.Load() != "" {
		t.Fatal("a request was sent without a key")
	}

	t.Setenv("WARDEN_TEST_INTEL_KEY", "s3cret")
	if res := Update(context.Background(), nil, dir, []List{l}, now, true); res[0].Err != nil {
		t.Fatal(res[0].Err)
	}
	if gotKey.Load() != "s3cret" {
		t.Fatalf("key header: %q", gotKey.Load())
	}
	m1, _ := ReadMeta(dir, "keyed")
	if len(m1.SHA256) != 64 {
		t.Fatalf("hash: %+v", m1)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "keyed.meta.json"))
	if strings.Contains(string(raw), "s3cret") {
		t.Fatal("key written to metadata")
	}
	// Same content later: same hash, although the header line differs.
	Update(context.Background(), nil, dir, []List{l}, now.Add(time.Hour), true)
	if m2, _ := ReadMeta(dir, "keyed"); m2.SHA256 != m1.SHA256 || !m2.Updated.After(m1.Updated) {
		t.Fatalf("hash changed for the same content: %s vs %s", m1.SHA256, m2.SHA256)
	}

	for _, bad := range []List{
		{Name: "k", URL: "https://x", KeyEnv: "K"},                    // header missing
		{Name: "k", URL: "https://x", KeyHeader: "Key"},               // env missing
		{Name: "k", URL: "https://x", KeyEnv: "1BAD", KeyHeader: "K"}, // bad env name
		{Name: "k", URL: "https://x", KeyEnv: "K", KeyHeader: "a b"},  // bad header
	} {
		if bad.Defaults().Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

type fakeSource struct {
	name    string
	last    time.Time
	updates int
}

func (f *fakeSource) Name() string                  { return f.name }
func (f *fakeSource) Licence() string               { return "test" }
func (f *fakeSource) Refresh() time.Duration        { return time.Hour }
func (f *fakeSource) LastUpdate() (time.Time, bool) { return f.last, !f.last.IsZero() }
func (f *fakeSource) Update(context.Context, *http.Client, time.Time) (Result, error) {
	f.updates++
	return Result{Count: 7, Unit: "rows"}, nil
}

func TestUpdateSources(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	fresh := &fakeSource{name: "fresh", last: now.Add(-time.Minute)}
	due := &fakeSource{name: "due", last: now.Add(-2 * time.Hour)}
	never := &fakeSource{name: "never"}
	dup := &fakeSource{name: "due"}
	res := UpdateSources(context.Background(), nil, []Source{fresh, due, never, dup}, now, false)
	if res[0].Skipped == "" || fresh.updates != 0 {
		t.Fatalf("fresh source updated: %+v", res[0])
	}
	if res[1].Err != nil || res[1].Count != 7 || res[1].Unit != "rows" || due.updates != 1 || never.updates != 1 {
		t.Fatalf("due sources: %+v %+v", res[1], res[2])
	}
	if res[3].Err == nil || dup.updates != 0 {
		t.Fatal("a duplicate source name must be refused")
	}
	UpdateSources(context.Background(), nil, []Source{fresh}, now, true)
	if fresh.updates != 1 {
		t.Fatal("force must update fresh sources")
	}
}

func TestKeyedBuiltins(t *testing.T) {
	var gotMethod, gotKey, gotBody, gotCT string
	tf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotKey, gotCT = r.Method, r.Header.Get("Auth-Key"), r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Write([]byte(`{"query_status":"ok","data":[
			{"ioc":"198.51.100.7:443","ioc_type":"ip:port","threat_type":"botnet_cc"},
			{"ioc":"[2001:db8::7]:8080","ioc_type":"ip:port"},
			{"ioc":"203.0.113.9","ioc_type":"ip"},
			{"ioc":"evil.example","ioc_type":"domain"},
			{"ioc":"http://x/y","ioc_type":"url"}]}`))
	}))
	defer tf.Close()
	ab := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotKey = r.Method, r.Header.Get("Key")
		if _, ok := r.URL.Query()["plaintext"]; !ok {
			w.Write([]byte(`{"data":[]}`))
			return
		}
		w.Write([]byte("192.0.2.44\n198.51.100.45\n"))
	}))
	defer ab.Close()
	t.Setenv("THREATFOX_AUTH_KEY", "tf-key")
	t.Setenv("ABUSEIPDB_KEY", "ab-key")
	dir := t.TempDir()
	now := time.Now()

	tfl := List{Name: "threatfox", URL: tf.URL}.Defaults()
	if err := tfl.Validate(); err != nil || tfl.KeyEnv != "THREATFOX_AUTH_KEY" || tfl.Format != "threatfox-json" {
		t.Fatalf("threatfox defaults: %+v %v", tfl, err)
	}
	if r := Update(context.Background(), nil, dir, []List{tfl}, now, true); r[0].Err != nil || r[0].Count != 3 {
		t.Fatalf("threatfox: %+v", r[0])
	}
	if gotMethod != "POST" || gotKey != "tf-key" || gotCT != "application/json" || gotBody != `{"query":"get_iocs","days":1}` {
		t.Fatalf("threatfox request: %s %q %q %s", gotMethod, gotKey, gotCT, gotBody)
	}
	set, _, _ := Load(dir, []List{tfl}, now, nil)
	for _, ip := range []string{"198.51.100.7", "2001:db8::7", "203.0.113.9"} {
		if _, ok := set.Lookup(netip.MustParseAddr(ip)); !ok {
			t.Errorf("%s not loaded", ip)
		}
	}

	abl := List{Name: "abuseipdb"}.Defaults()
	abl.URL = ab.URL + "/api/v2/blacklist?confidenceMinimum=90&plaintext"
	if r := Update(context.Background(), nil, dir, []List{abl}, now, true); r[0].Err != nil || r[0].Count != 2 {
		t.Fatalf("abuseipdb: %+v", r[0])
	}
	if gotMethod != "GET" || gotKey != "ab-key" {
		t.Fatalf("abuseipdb request: %s %q", gotMethod, gotKey)
	}
	if _, err := Parse(strings.NewReader(`{"query_status":"illegal_auth_key"}`), "threatfox-json"); err == nil {
		t.Fatal("an error answer must not parse as an empty list")
	}
	if (List{Name: "x", URL: "https://x", PostBody: "{nope"}).Defaults().Validate() == nil {
		t.Fatal("bad post_body accepted")
	}
}
