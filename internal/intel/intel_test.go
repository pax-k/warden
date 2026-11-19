package intel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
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

// A poisoned list must not become a ban on huge or special ranges: wide
// prefixes are skipped, special ranges are cut out, and neither counts as a
// format error.
func TestParseFiltersPoison(t *testing.T) {
	poison := `0.0.0.0/0
128.0.0.0/1
::/0
2000::/3
10.0.0.0/8
192.168.1.5
169.254.169.254
fe80::/64
198.51.100.7
203.0.113.0/24
::ffff:0:0/80
`
	ps, err := Parse(strings.NewReader(poison), "plain")
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, p := range ps {
		got = append(got, p.String())
	}
	if want := "198.51.100.7/32,203.0.113.0/24"; strings.Join(got, ",") != want {
		t.Fatalf("got %v, want %s", got, want)
	}
	// A wide prefix that only partly covers a special range keeps the rest.
	ps, err = Parse(strings.NewReader("172.0.0.0/8\n"), "plain")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ps {
		if p.Overlaps(netip.MustParsePrefix("172.16.0.0/12")) {
			t.Fatalf("%s overlaps 172.16.0.0/12", p)
		}
	}
	if len(ps) == 0 {
		t.Fatal("172.0.0.0/8 minus 172.16.0.0/12 should keep the rest")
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
	// Updated a little under an hour ago (the timer runs about hourly): due.
	nearly := &fakeSource{name: "nearly", last: now.Add(-59*time.Minute - 30*time.Second)}
	if r := UpdateSources(context.Background(), nil, []Source{nearly}, now, false); r[0].Skipped != "" || nearly.updates != 1 {
		t.Fatalf("a 1h source updated 59.5m ago was skipped: %+v", r[0])
	}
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

func TestBuiltinsValid(t *testing.T) {
	seen := map[string]bool{}
	for _, b := range Builtin {
		l := List{Name: b.Name}.Defaults()
		if err := l.Validate(); err != nil {
			t.Errorf("%s: %v", b.Name, err)
		}
		if seen[b.Name] {
			t.Errorf("%s twice", b.Name)
		}
		seen[b.Name] = true
		if l.Provider == "" || l.Licence == "" {
			t.Errorf("%s: built-ins need a provider and a licence note", b.Name)
		}
		if l.Anon != "" && l.Confidence != 0 {
			t.Errorf("%s: an anonymiser label has no confidence", b.Name)
		}
	}
	for _, n := range []string{"cins-army", "et-compromised", "greensnow", "tor-exits"} {
		if !seen[n] {
			t.Errorf("built-in %s missing", n)
		}
	}
	if l := (List{Name: "tor-exits"}).Defaults(); l.Anon != "tor" {
		t.Fatalf("tor-exits defaults: %+v", l)
	}
	if l := (List{Name: "mine", URL: "https://example.org/x", Provider: "Bad Name"}).Defaults(); l.Validate() == nil {
		t.Fatal("invalid provider accepted")
	}
	if l := (List{Name: "mine", URL: "https://example.org/x", Anon: "x y"}).Defaults(); l.Validate() == nil {
		t.Fatal("invalid anon accepted")
	}
}

func TestLookupCountAndAnon(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	bodies := map[string]string{
		"feodo":      "198.51.100.7\n",
		"threatfox":  "198.51.100.7\n",
		"cins-army":  "198.51.100.7\n203.0.113.5\n",
		"greensnow":  "203.0.113.5\n",
		"mine":       "203.0.113.5\n",
		"tor-exits":  "203.0.113.5\n192.0.2.80\n",
		"other-tor2": "192.0.2.80\n",
	}
	var lists []List
	for name, body := range bodies {
		src := filepath.Join(dir, name+".src")
		if err := os.WriteFile(src, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		l := List{Name: name, URL: "file://" + src, Format: "plain"}
		if name == "other-tor2" {
			l.Anon = "tor" // a second Tor list: one label, not two
		}
		lists = append(lists, l.Defaults())
	}
	for _, r := range Update(context.Background(), nil, dir, lists, now, true) {
		if r.Err != nil {
			t.Fatal(r.Err)
		}
	}
	set, _, err := Load(dir, lists, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		ip         string
		lists      string
		count, cfd int
		anon       string
		ok         bool
	}{
		// feodo and threatfox are both abuse.ch: with CINS that is 2 providers.
		{"198.51.100.7", "cins-army,feodo,threatfox", 2, 3, "", true},
		// CINS, GreenSnow and an operator list without a provider: 3, plus the Tor label.
		{"203.0.113.5", "cins-army,greensnow,mine", 3, 2, "tor", true},
		// Only anonymiser lists: a hit, but no reputation fields.
		{"192.0.2.80", "", 0, 0, "tor", true},
		{"192.0.2.1", "", 0, 0, "", false},
	}
	for _, c := range cases {
		h, ok := set.Lookup(netip.MustParseAddr(c.ip))
		if ok != c.ok || strings.Join(h.Lists, ",") != c.lists || h.Count != c.count || h.Confidence != c.cfd || strings.Join(h.Anon, ",") != c.anon {
			t.Errorf("%s: ok=%v %+v; want lists %q count %d confidence %d anon %q", c.ip, ok, h, c.lists, c.count, c.cfd, c.anon)
		}
	}
}

func TestShrinkGuard(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.txt")
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	write := func(n int) {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "198.51.%d.%d\n", i/125, i%125*2+1) // odd addresses: no two merge into one prefix
		}
		if err := os.WriteFile(src, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	upd := func(l List, allow bool) error {
		s := ListSource{List: l.Defaults(), Dir: dir, AllowShrink: allow}
		_, err := s.Update(context.Background(), nil, now)
		return err
	}
	l := List{Name: "big", URL: "file://" + src, Format: "plain"}
	write(400)
	if err := upd(l, false); err != nil {
		t.Fatal(err)
	}
	write(150) // under half of 400
	err := upd(l, false)
	if !errors.Is(err, ErrShrunk) {
		t.Fatalf("shrink to 150 of 400: %v", err)
	}
	if m, _ := ReadMeta(dir, "big"); m.Prefixes != 400 {
		t.Fatalf("the last copy must stay: %+v", m)
	}
	if err := upd(List{Name: "big", URL: "file://" + src, Format: "plain", MinRatio: 0.3}, false); err != nil {
		t.Fatalf("150/400 is above min_ratio 0.3: %v", err)
	}
	write(20)
	if err := upd(l, false); !errors.Is(err, ErrShrunk) {
		t.Fatalf("shrink to 20 of 150: %v", err)
	}
	if err := upd(l, true); err != nil {
		t.Fatalf("--allow-shrink: %v", err)
	}
	// The previous copy has 20 prefixes, under ShrinkMinPrev: not checked.
	write(3)
	if err := upd(l, false); err != nil {
		t.Fatalf("small lists are not shrink-checked: %v", err)
	}
	if err := (List{Name: "x", URL: "https://example.org", MinRatio: 1.5}).Defaults().Validate(); err == nil {
		t.Fatal("min_ratio 1.5 accepted")
	}
}

// TestCatalogue keeps the places that list the built-in sources in step
// with intel.Builtin: the table in docs/install.md, the example config, and
// the weekly upstream check (scripts/check-sources.sh).
func TestCatalogue(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", p))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	install, example, check := read("docs/install.md"), read("deploy/warden.example.yaml"), read("scripts/check-sources.sh")
	floors := map[string]bool{}
	if i, j := strings.Index(check, `FLOORS="`), strings.LastIndex(check, "\n\"\n"); i >= 0 && j > i {
		for _, line := range strings.Split(check[i+len(`FLOORS="`):j], "\n") {
			if f := strings.Fields(line); len(f) > 0 {
				floors[f[0]] = true
			}
		}
	}
	if len(floors) == 0 {
		t.Fatal("no FLOORS table in scripts/check-sources.sh")
	}
	builtin := map[string]bool{}
	for _, b := range Builtin {
		builtin[b.Name] = true
		if !strings.Contains(install, "`"+b.Name+"`") {
			t.Errorf("docs/install.md does not mention built-in list %s", b.Name)
		}
		if !strings.Contains(example, b.Name) {
			t.Errorf("deploy/warden.example.yaml does not mention built-in list %s", b.Name)
		}
		if b.KeyEnv == "" && !floors[b.Name] {
			t.Errorf("scripts/check-sources.sh does not check built-in list %s (no key, so CI can)", b.Name)
		}
		if b.KeyEnv != "" && floors[b.Name] {
			t.Errorf("scripts/check-sources.sh checks %s, which needs a key CI does not have", b.Name)
		}
	}
	for n := range floors {
		switch {
		case builtin[n], n == "cdncheck", n == "cisa-kev", n == "first-epss", n == "ubuntu-security":
		default:
			t.Errorf("scripts/check-sources.sh checks %s, which is not a built-in source", n)
		}
	}
}

func TestExplainAndStatusProvenance(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	var lists []List
	for name, body := range map[string]string{"feodo": "198.51.100.7\n", "tor-exits": "198.51.100.7\n"} {
		src := filepath.Join(dir, name+".src")
		if err := os.WriteFile(src, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		lists = append(lists, List{Name: name, URL: "file://" + src, Format: "plain", Licence: "test licence"}.Defaults())
	}
	for _, r := range Update(context.Background(), nil, dir, lists, now, true) {
		if r.Err != nil {
			t.Fatal(r.Err)
		}
	}
	set, status, err := Load(dir, lists, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		ip    string
		lists []string
	}{
		{"198.51.100.7", []string{"feodo", "tor-exits"}},
		{"::ffff:198.51.100.7", []string{"feodo", "tor-exits"}},
		{"203.0.113.1", nil},
	}
	for _, c := range cases {
		hits := set.Explain(netip.MustParseAddr(c.ip))
		var got []string
		for _, h := range hits {
			got = append(got, h.List)
			if !h.Updated.Equal(now) {
				t.Errorf("%s in %s: updated %v, want the download time %v", c.ip, h.List, h.Updated, now)
			}
			if h.Provider == "" {
				t.Errorf("%s in %s: no provider", c.ip, h.List)
			}
		}
		if !slices.Equal(got, c.lists) {
			t.Errorf("Explain(%s) = %v, want %v", c.ip, got, c.lists)
		}
	}
	if set.Explain(netip.Addr{}) != nil || (*Set)(nil).Explain(netip.MustParseAddr("198.51.100.7")) != nil {
		t.Error("Explain on an invalid address or a nil set should be empty")
	}
	for _, sts := range [][]ListStatus{status, set.Status()} {
		for _, st := range sts {
			if st.Licence != "test licence" || st.Provider == "" || !strings.HasPrefix(st.URL, "file://") {
				t.Errorf("status %s lacks provenance: %+v", st.Name, st)
			}
		}
	}
}
