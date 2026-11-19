package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/export"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"

	exporterhttp "github.com/pax-k/warden/modules/exporter/http"
)

var t0 = time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)

type fixture struct {
	st    *Store
	srv   *httptest.Server
	clock *clock.Fake
}

func newHub(t *testing.T) *fixture {
	t.Helper()
	st, err := OpenStore(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	c := clock.NewFake(t0)
	cfg := &Config{Customer: "acme"}
	if err := cfg.check(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(NewServer(cfg, st, slog.New(slog.NewTextHandler(io.Discard, nil)), c, "op-token").Handler())
	t.Cleanup(srv.Close)
	return &fixture{st: st, srv: srv, clock: c}
}

func (f *fixture) key(t *testing.T, host string, scopes ...string) string {
	t.Helper()
	if len(scopes) == 0 {
		scopes = []string{ScopeIngest}
	}
	k, err := f.st.AddKey(context.Background(), host, scopes, t0)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// exporter is a real exporter.http aimed at the hub with a key.
func exporter(t *testing.T, url, envName, key, host string) *exporterhttp.Exporter {
	t.Helper()
	t.Setenv(envName, key)
	var n yaml.Node
	if err := yaml.Unmarshal([]byte("url: "+url+"/hub/v1/ingest\ntoken_env: "+envName+"\n"), &n); err != nil {
		t.Fatal(err)
	}
	x := &exporterhttp.Exporter{}
	if err := x.Provision(context.Background(), module.Deps{Name: "hub", Host: host}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	return x
}

func batch(host string) []module.ExportRecord {
	inc := model.Incident{ID: "inc-" + host, Key: "src_ip:198.51.100.7", Opened: t0, Updated: t0.Add(time.Minute), Severity: model.SevHigh,
		State: model.IncidentActioned, Signals: []model.Signal{{RuleID: "ssh-bruteforce"}}}
	at := t0.Add(time.Minute)
	ban := model.Action{ID: "act-" + host, IncidentID: inc.ID, Kind: model.ActBlockIP, Target: "198.51.100.7", TTL: time.Hour,
		Status: model.ActionApplied, By: "rule:ssh-bruteforce", ApprovedBy: "web:alice", ApprovedAt: &at}
	return []module.ExportRecord{
		export.Incident(inc, host, "dev", true),
		export.Action(ban, "ask", host, "dev", at),
		export.Finding(model.Finding{Auditor: "sshd", Title: "root login"}, false, host, "dev", at),
	}
}

func get(t *testing.T, url, token string, v any) int {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if v != nil {
		_ = json.NewDecoder(resp.Body).Decode(v)
	}
	return resp.StatusCode
}

func post(t *testing.T, url, key string, body []byte) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", url+"/hub/v1/ingest", bytes.NewReader(body))
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// The W1 proof: two hosts' exporter.http push to the hub, which lists both
// with their last-seen time and incidents; a replayed batch stores nothing
// twice; findings are dropped; the bans view comes from the actions.
func TestTwoHostsPush(t *testing.T) {
	f := newHub(t)
	ctx := context.Background()
	for _, h := range []string{"web1", "web2"} {
		x := exporter(t, f.srv.URL, "HUB_KEY_"+strings.ToUpper(h), f.key(t, h), h)
		if err := x.Export(ctx, batch(h)); err != nil {
			t.Fatalf("%s: %v", h, err)
		}
		if err := x.Export(ctx, batch(h)); err != nil { // the outbox retries
			t.Fatalf("%s retry: %v", h, err)
		}
	}
	var hosts struct {
		Customer string `json:"customer"`
		Hosts    []Host `json:"hosts"`
	}
	if code := get(t, f.srv.URL+"/hub/v1/hosts", "op-token", &hosts); code != 200 || hosts.Customer != "acme" || len(hosts.Hosts) != 2 {
		t.Fatalf("hosts %d %+v", code, hosts)
	}
	for _, h := range hosts.Hosts {
		if !h.LastSeen.Equal(t0) || h.Incidents != 1 {
			t.Errorf("host %+v", h)
		}
	}
	var incs struct{ Incidents []Incident }
	get(t, f.srv.URL+"/hub/v1/incidents?host=web2", "op-token", &incs)
	if len(incs.Incidents) != 1 || incs.Incidents[0].ID != "inc-web2" || incs.Incidents[0].Key != "src_ip:198.51.100.7" {
		t.Fatalf("incidents %+v", incs)
	}
	var bans struct{ Bans []Ban }
	get(t, f.srv.URL+"/hub/v1/bans", "op-token", &bans)
	if len(bans.Bans) != 2 || bans.Bans[0].ApprovedBy != "web:alice" || !bans.Bans[0].Expires.Equal(t0.Add(time.Minute+time.Hour)) {
		t.Fatalf("bans %+v", bans)
	}
	// An hour and a bit later the bans have run out.
	f.clock.Set(t0.Add(2 * time.Hour))
	get(t, f.srv.URL+"/hub/v1/bans", "op-token", &bans)
	if len(bans.Bans) != 0 {
		t.Fatalf("expired bans still listed: %+v", bans)
	}
	// The replays stored nothing twice.
	var n int
	_ = f.st.db.QueryRow(`SELECT COUNT(*) FROM seen`).Scan(&n)
	if n != 4 {
		t.Errorf("seen rows %d, want 4 (2 hosts × incident + action)", n)
	}
}

func TestIngestAuth(t *testing.T) {
	f := newHub(t)
	body := []byte(`{"class_uid":2004,"metadata":{"uid":"x@1"},"finding_info":{"uid":"x"}}` + "\n")
	if code, _ := post(t, f.srv.URL, "", body); code != 401 {
		t.Errorf("no key: %d", code)
	}
	if code, _ := post(t, f.srv.URL, "whk_nope", body); code != 401 {
		t.Errorf("unknown key: %d", code)
	}
	reader := f.key(t, "reader", ScopeBansRead)
	if code, _ := post(t, f.srv.URL, reader, body); code != 401 {
		t.Errorf("a bans:read key ingested: %d", code)
	}
	if code := get(t, f.srv.URL+"/hub/v1/bans", reader, nil); code != 200 {
		t.Errorf("a bans:read key can't read bans: %d", code)
	}
	if code := get(t, f.srv.URL+"/hub/v1/hosts", reader, nil); code != 401 {
		t.Errorf("a host key read the fleet's hosts: %d", code)
	}
	k := f.key(t, "web1")
	if code, _ := post(t, f.srv.URL, k, body); code != 200 {
		t.Errorf("good key: %d", code)
	}
	if err := f.st.Revoke(context.Background(), "web1"); err != nil {
		t.Fatal(err)
	}
	if code, _ := post(t, f.srv.URL, k, body); code != 401 {
		t.Errorf("revoked key: %d", code)
	}
	if _, err := f.st.AddKey(context.Background(), "reader", []string{ScopeIngest}, t0); err != ErrHostExists {
		t.Errorf("a second live key for a host: %v", err)
	}
	if k2, err := f.st.AddKey(context.Background(), "web1", []string{ScopeIngest}, t0); err != nil || k2 == k {
		t.Errorf("a new key after revoke: %v", err)
	}
}

// A key writes as its own host: a record naming another host lands under
// the key's.
func TestHostSpoofing(t *testing.T) {
	f := newHub(t)
	k := f.key(t, "web1")
	b, _ := json.Marshal(batch("victim")[0].OCSF) // metadata labels say host:victim
	if code, out := post(t, f.srv.URL, k, append(b, '\n')); code != 200 {
		t.Fatalf("%d %s", code, out)
	}
	is, _ := f.st.Incidents(context.Background(), "", 0)
	if len(is) != 1 || is[0].Host != "web1" {
		t.Fatalf("stored as %+v", is)
	}
	if hs, _ := f.st.Hosts(context.Background()); len(hs) != 1 || hs[0].Name != "web1" {
		t.Fatalf("hosts %+v", hs)
	}
}

func TestIngestLimits(t *testing.T) {
	f := newHub(t)
	k := f.key(t, "web1")
	long := `{"class_uid":2004,"metadata":{"uid":"` + strings.Repeat("a", MaxLine) + `"}}` + "\n"
	for name, body := range map[string]string{
		"line over 64 KiB": long,
		"not json":         "{\"class_uid\":\n",
		"no uid":           `{"class_uid":2004}` + "\n",
		"incident no id":   `{"class_uid":2004,"metadata":{"uid":"a"}}` + "\n",
		"body over 4 MiB":  strings.Repeat(`{"class_uid":2003,"metadata":{"uid":"f"}}`+"\n", MaxBody/40+10),
	} {
		code, out := post(t, f.srv.URL, k, []byte(body))
		if code != 400 {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
	if is, _ := f.st.Incidents(context.Background(), "", 0); len(is) != 0 {
		t.Errorf("a refused batch stored %d incidents", len(is))
	}
	// The rate limit: RatePerMinute requests, then 429 until time passes.
	ok := `{"class_uid":2003,"metadata":{"uid":"f"}}` + "\n"
	code := 0
	for range RatePerMinute + 1 {
		code, _ = post(t, f.srv.URL, k, []byte(ok))
	}
	if code != 429 {
		t.Errorf("request %d: %d, want 429", RatePerMinute+1, code)
	}
	f.clock.Advance(time.Minute)
	if code, _ := post(t, f.srv.URL, k, []byte(ok)); code != 200 {
		t.Errorf("after a minute: %d", code)
	}
}

func TestConfigNeedsTLSOffLoopback(t *testing.T) {
	for listen, ok := range map[string]bool{"127.0.0.1:9480": true, "[::1]:9480": true, "localhost:9480": true, "0.0.0.0:9480": false, "203.0.113.5:9480": false} {
		c := &Config{Listen: listen}
		if err := c.check(); (err == nil) != ok {
			t.Errorf("%s: %v", listen, err)
		}
	}
	if err := (&Config{Listen: "0.0.0.0:9480", TLSCert: "c", TLSKey: "k"}).check(); err != nil {
		t.Errorf("with TLS: %v", err)
	}
}

// A hub with its own certificate: the host pins it with ca_file, and an
// exporter without the pin is refused by TLS.
func TestPinnedCA(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cfg := &Config{Customer: "acme"}
	_ = cfg.check()
	srv := httptest.NewTLSServer(NewServer(cfg, st, slog.New(slog.NewTextHandler(io.Discard, nil)), clock.NewFake(t0), "op").Handler())
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	key, _ := st.AddKey(context.Background(), "web1", []string{ScopeIngest}, t0)
	t.Setenv("HUB_KEY_TLS", key)
	mk := func(extra string) *exporterhttp.Exporter {
		var n yaml.Node
		_ = yaml.Unmarshal([]byte("url: "+srv.URL+"/hub/v1/ingest\ntoken_env: HUB_KEY_TLS\n"+extra), &n)
		x := &exporterhttp.Exporter{}
		if err := x.Provision(context.Background(), module.Deps{Name: "hub", Host: "web1"}, n.Content[0]); err != nil {
			t.Fatal(err)
		}
		return x
	}
	if err := mk("ca_file: "+ca+"\n").Export(context.Background(), batch("web1")); err != nil {
		t.Fatalf("pinned: %v", err)
	}
	if err := mk("").Export(context.Background(), batch("web1")); err == nil {
		t.Fatal("an unpinned exporter trusted the hub's own certificate")
	}
}

// Bad keys are limited per address; ids leave the dedup table after
// SeenFor; the incident list says when it was cut; metrics need the token.
func TestHubReviewFixes(t *testing.T) {
	f := newHub(t)
	body := []byte(`{"class_uid":2003,"metadata":{"uid":"f"}}` + "\n")
	code := 0
	for range FailuresPerMinute + 1 {
		code, _ = post(t, f.srv.URL, "whk_bad", body)
	}
	if code != 429 {
		t.Errorf("failed authentication %d: %d, want 429", FailuresPerMinute+1, code)
	}
	k := f.key(t, "web1")
	if c, _ := post(t, f.srv.URL, k, body); c != 429 {
		t.Errorf("a good key from a blocked address: %d (the address is limited, not the key)", c)
	}
	f.clock.Advance(time.Minute)
	if c, _ := post(t, f.srv.URL, k, body); c != 200 {
		t.Errorf("after a minute: %d", c)
	}

	ctx := context.Background()
	for i := range 3 {
		rec := fmt.Sprintf(`{"class_uid":2004,"time":%d,"metadata":{"uid":"i%d@1"},"finding_info":{"uid":"i%d"},"status":"open"}`+"\n", t0.UnixMilli()+int64(i), i, i)
		if _, err := f.st.Ingest(ctx, "web1", strings.NewReader(rec), t0); err != nil {
			t.Fatal(err)
		}
	}
	var page struct {
		Incidents []Incident
		More      bool
	}
	get(t, f.srv.URL+"/hub/v1/incidents?limit=2", "op-token", &page)
	if len(page.Incidents) != 2 || !page.More {
		t.Errorf("limit 2 of 3: %d more=%v", len(page.Incidents), page.More)
	}
	get(t, f.srv.URL+"/hub/v1/incidents", "op-token", &page)
	if len(page.Incidents) != 3 || page.More {
		t.Errorf("all 3: %d more=%v", len(page.Incidents), page.More)
	}

	var n int
	_ = f.st.db.QueryRow(`SELECT COUNT(*) FROM seen`).Scan(&n)
	if _, err := f.st.Ingest(ctx, "web1", strings.NewReader(""), t0.Add(SeenFor+time.Hour)); err != nil {
		t.Fatal(err)
	}
	var after int
	_ = f.st.db.QueryRow(`SELECT COUNT(*) FROM seen`).Scan(&after)
	if n == 0 || after != 0 {
		t.Errorf("seen rows %d, then %d after SeenFor", n, after)
	}

	if c := get(t, f.srv.URL+"/metrics", "", nil); c != 401 {
		t.Errorf("metrics without the token: %d", c)
	}
	if c := get(t, f.srv.URL+"/metrics", "op-token", nil); c != 200 {
		t.Errorf("metrics with the token: %d", c)
	}
}
