package filetraffic

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

type memState struct {
	mu sync.Mutex
	m  map[string]string
}

func (s *memState) GetState(_ context.Context, k string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[k]
	return v, ok, nil
}

func (s *memState) SetState(_ context.Context, k, v string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = v
	return nil
}

var t0 = time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)

func newDetector(t *testing.T, st *memState, clk clock.Clock, cfgYAML string) *Detector {
	t.Helper()
	d := &Detector{}
	var cfg module.Config
	if cfgYAML != "" {
		var n yaml.Node
		if err := yaml.Unmarshal([]byte(cfgYAML), &n); err != nil {
			t.Fatal(err)
		}
		cfg = n.Content[0]
	}
	if err := d.Provision(context.Background(), module.Deps{Clock: clk, State: st}, cfg); err != nil {
		t.Fatal(err)
	}
	return d
}

func req(at time.Time, ip, method, p, status string) *model.Event {
	return &model.Event{ID: model.NewID(at), Time: at, Kind: model.KindHTTPRequest, SrcIP: netip.MustParseAddr(ip),
		Fields: map[string]string{model.FieldMethod: method, model.FieldPath: p, model.FieldStatus: status}}
}

func flaggedEv(at time.Time, file string, mtime time.Time) *model.Event {
	return &model.Event{ID: model.NewID(at), Time: at, Kind: model.KindFileYara,
		Fields: map[string]string{model.FieldFile: file, model.FieldRule: "warden-webshells-php-eval-request-input", model.FieldMTime: mtime.Format(time.RFC3339Nano)}}
}

func TestUploadThenFlagged(t *testing.T) {
	clk := clock.NewFake(t0)
	st := &memState{m: map[string]string{}}
	d := newDetector(t, st, clk, "")
	// The upload, an unrelated POST outside the window, and a GET.
	up := req(t0, "203.0.113.5", "POST", "/wp-admin/async-upload.php", "200")
	if s := d.Observe(up); len(s) != 0 {
		t.Fatalf("a POST alone signals: %+v", s)
	}
	d.Observe(req(t0.Add(-30*time.Minute), "203.0.113.6", "POST", "/upload", "200"))
	d.Observe(req(t0, "203.0.113.7", "POST", "/wp-admin/async-upload.php", "403")) // refused upload
	d.Observe(req(t0, "203.0.113.8", "GET", "/wp-admin/upload.php", "200"))
	// Restart before the nightly scan: the POST is kept in the state.
	clk.Advance(2 * time.Minute)
	d.Observe(req(clk.Now(), "198.51.100.1", "GET", "/", "200")) // a save
	d = newDetector(t, st, clk, "")

	clk.Advance(6 * time.Hour)
	shell := "/var/www/html/wp-content/uploads/2026/11/thumb.php"
	sigs := d.Observe(flaggedEv(clk.Now(), shell, t0.Add(90*time.Second)))
	if len(sigs) != 1 {
		t.Fatalf("signals: %+v", sigs)
	}
	s := sigs[0]
	if s.RuleID != RuleUploadFlagged || s.Key != "src_ip:203.0.113.5" || s.Severity != model.SevCritical || len(s.Proposes) != 1 ||
		s.Proposes[0].Kind != model.ActBlockIP || s.Proposes[0].Target != "203.0.113.5" || s.Proposes[0].By != "rule:"+RuleUploadFlagged ||
		len(s.EventIDs) != 2 || s.EventIDs[0] != up.ID {
		t.Fatalf("signal %+v", s)
	}
	// The log line is written when the upload ends, after the file: still
	// tied to it.
	slow := req(t0.Add(12*time.Minute), "203.0.113.9", "POST", "/upload", "200")
	d.Observe(slow)
	if s := d.Observe(flaggedEv(clk.Now(), "/tmp/php1234", t0.Add(12*time.Minute-20*time.Second))); len(s) != 1 || s[0].Key != "src_ip:203.0.113.9" {
		t.Fatalf("a POST logged after the file: %+v", s)
	}
	// Not in an upload dir, or written after the window: nothing.
	if s := d.Observe(flaggedEv(clk.Now(), "/var/www/html/index.php", t0.Add(time.Minute))); len(s) != 0 {
		t.Fatalf("outside upload dirs: %+v", s)
	}
	if s := d.Observe(flaggedEv(clk.Now(), "/var/www/html/wp-content/uploads/late.php", t0.Add(-11*time.Minute))); len(s) != 0 {
		t.Fatalf("after the window: %+v", s)
	}
}

func TestRequestFlagged(t *testing.T) {
	clk := clock.NewFake(t0)
	d := newDetector(t, &memState{m: map[string]string{}}, clk, "mode: enforce\nttl: 2h\n")
	d.Observe(flaggedEv(t0, "/var/www/html/wp-content/uploads/2026/11/thumb.php", t0.Add(-time.Hour)))
	d.Observe(flaggedEv(t0, "/var/www/html/x.php", t0.Add(-time.Hour)))
	for i, c := range []struct {
		path string
		want int
	}{
		{"/wp-content/uploads/2026/11/thumb.php", 1},
		{"/11/thumb.php", 1}, // the file's path ends with it
		{"/thumb.php", 0},    // the nested file is not at the top
		{"/x.php", 1},        // the file directly in a webroot
		{"/2026/11/thumb.php.bak", 0},
		{"/other/11/thumb.php", 0},                        // same folder name, another path
		{"/blog/wp-content/uploads/2026/11/thumb.php", 0}, // longer than the file's path
		{"/wp-content/uploads/2026/12/a.php", 0},
	} {
		ip := "198.51.100." + strconv.Itoa(i+1)
		sigs := d.Observe(req(t0.Add(time.Minute), ip, "GET", c.path, "200"))
		if len(sigs) != c.want {
			t.Errorf("%s: %d signals, want %d", c.path, len(sigs), c.want)
		}
		for _, s := range sigs {
			if s.RuleID != RuleRequestFlagged || s.Proposes[0].TTL != 2*time.Hour || !strings.Contains(s.Summary, "flagged") {
				t.Errorf("%s: %+v", c.path, s)
			}
		}
	}
	// The same source and file within the cooldown: once.
	ip := "192.0.2.50"
	if n := len(d.Observe(req(t0.Add(2*time.Minute), ip, "GET", "/x.php", "200"))) + len(d.Observe(req(t0.Add(3*time.Minute), ip, "GET", "/x.php", "200"))); n != 1 {
		t.Fatalf("cooldown: %d signals", n)
	}
	for _, r := range d.Rules() {
		if r.Mode != "enforce" || r.Detector != "detector.filetraffic" {
			t.Fatalf("rules: %+v", d.Rules())
		}
	}
}

func TestDefaultsAndBounds(t *testing.T) {
	d := newDetector(t, &memState{m: map[string]string{}}, clock.NewFake(t0), "")
	for _, r := range d.Rules() {
		if r.Mode != "monitor" {
			t.Fatalf("default mode: %+v", r)
		}
	}
	for in, want := range map[string]string{
		"mode: on":            "mode",
		"ttl: 1s":             "ttl",
		"window: 48h":         "window",
		"upload_paths: []":    "upload_paths",
		"upload_dirs: [\"\"]": "upload_dirs",
		"webroots: [www]":     "webroots",
	} {
		var n yaml.Node
		_ = yaml.Unmarshal([]byte(in), &n)
		err := (&Detector{}).Provision(context.Background(), module.Deps{}, n.Content[0])
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", in, err)
		}
	}
	// The flagged-file table is bounded.
	for i := range maxFiles + 5 {
		d.Observe(flaggedEv(t0.Add(time.Duration(i)*time.Second), "/srv/f"+string(rune('a'+i%26))+"/"+time.Duration(i).String()+".php", t0))
	}
	if len(d.files) > maxFiles {
		t.Fatalf("%d files kept", len(d.files))
	}
}

// Run saves what the last minute added when the daemon stops.
func TestSaveOnStop(t *testing.T) {
	clk := clock.NewFake(t0)
	st := &memState{m: map[string]string{}}
	d := newDetector(t, st, clk, "")
	d.Observe(req(t0, "198.51.100.1", "GET", "/", "200")) // saves (empty)
	d.Observe(req(t0.Add(10*time.Second), "203.0.113.5", "POST", "/upload", "200"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := d.Run(ctx); err != nil {
		t.Fatal(err)
	}
	d = newDetector(t, st, clk, "")
	if len(d.posts) != 1 || d.posts[0].SrcIP != "203.0.113.5" {
		t.Fatalf("posts after a restart: %+v", d.posts)
	}
}

// Signals hold the flagged file, and its folder unless that is a webroot,
// for the correlator's links.
func TestSignalEntities(t *testing.T) {
	tests := []struct {
		file, request string
		want          []model.Entity
	}{
		{"/var/www/html/uploads/x.php", "/uploads/x.php", []model.Entity{{Kind: model.EntityFile, Value: "/var/www/html/uploads/x.php"}, {Kind: model.EntityDir, Value: "/var/www/html/uploads"}}},
		{"/var/www/html/x.php", "/x.php", []model.Entity{{Kind: model.EntityFile, Value: "/var/www/html/x.php"}}},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			d := newDetector(t, &memState{m: map[string]string{}}, clock.NewFake(t0), "")
			d.Observe(flaggedEv(t0, tt.file, t0.Add(-time.Hour)))
			sigs := d.Observe(req(t0.Add(time.Minute), "198.51.100.1", "GET", tt.request, "200"))
			if len(sigs) != 1 {
				t.Fatalf("signals = %d", len(sigs))
			}
			got := sigs[0].Entities
			if len(got) != len(tt.want) {
				t.Fatalf("entities %+v, want %+v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Fatalf("entities %+v, want %+v", got, tt.want)
				}
			}
		})
	}
}

// An upload signal dates its tie with the upload's write time (mtime) and
// carries the content hash; a second upload to the same path an hour later
// carries the newer tie, so the correlator moves the file to that requester.
func TestUploadTie(t *testing.T) {
	const p = "/var/www/html/uploads/x.php"
	clk := clock.NewFake(t0)
	d := newDetector(t, &memState{m: map[string]string{}}, clk, "")
	tests := []struct {
		src, hash string
		post      time.Time
	}{
		{"198.51.100.20", strings.Repeat("ab", 32), t0},
		{"198.51.100.30", strings.Repeat("cd", 32), t0.Add(time.Hour)},
	}
	for _, tt := range tests {
		clk.Set(tt.post)
		d.Observe(req(tt.post.Add(-30*time.Second), tt.src, "POST", "/upload.php", "200"))
		d.Observe(req(tt.post, tt.src, "POST", "/upload.php", "200"))
		ev := flaggedEv(tt.post.Add(2*time.Minute), p, tt.post.Add(time.Second))
		ev.Fields[model.FieldSHA256] = tt.hash
		sigs := d.Observe(ev)
		if len(sigs) != 1 || sigs[0].Key != "src_ip:"+tt.src {
			t.Fatalf("%s: signals %+v", tt.src, sigs)
		}
		for _, e := range sigs[0].Entities {
			if !e.At.Equal(tt.post.Add(time.Second)) || e.Hash != tt.hash {
				t.Fatalf("%s: entity %+v, want tie %s and hash %s", tt.src, e, tt.post.Add(time.Second), tt.hash)
			}
		}
		// A later request for the file is no upload: no tie time.
		rs := d.Observe(req(tt.post.Add(5*time.Minute), "192.0.2.9", "GET", "/uploads/x.php", "200"))
		if len(rs) != 1 || !rs[0].Entities[0].At.IsZero() || rs[0].Entities[0].Hash != tt.hash {
			t.Fatalf("%s: request entities %+v", tt.src, rs)
		}
	}
}

// Two sources POSTed around one write: the one nearest the write comes
// first, and both carry the same tie, so the correlator keeps the file with
// that one, not with a later unrelated POST.
func TestUploadTieNearest(t *testing.T) {
	clk := clock.NewFake(t0)
	d := newDetector(t, &memState{m: map[string]string{}}, clk, "")
	d.Observe(req(t0.Add(-5*time.Minute), "198.51.100.30", "POST", "/upload.php", "200"))
	d.Observe(req(t0, "198.51.100.20", "POST", "/upload.php", "200"))
	d.Observe(req(t0.Add(40*time.Second), "198.51.100.30", "POST", "/upload.php", "200"))
	sigs := d.Observe(flaggedEv(t0.Add(2*time.Minute), "/var/www/html/uploads/x.php", t0.Add(time.Second)))
	if len(sigs) != 2 || sigs[0].Key != "src_ip:198.51.100.20" || !sigs[0].Entities[0].At.Equal(sigs[1].Entities[0].At) {
		t.Fatalf("signals %+v", sigs)
	}
}
