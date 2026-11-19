package ctl_test

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/ctl"
	"github.com/pax-k/warden/internal/harden"
	"github.com/pax-k/warden/internal/replay"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
	"gopkg.in/yaml.v3"

	_ "github.com/pax-k/warden/modules/actuator/dryrun"
	_ "github.com/pax-k/warden/modules/auditor/sshd"
	_ "github.com/pax-k/warden/modules/detector/pathprobe"
	_ "github.com/pax-k/warden/modules/detector/threshold"
	_ "github.com/pax-k/warden/modules/parser/nginx"
	_ "github.com/pax-k/warden/modules/parser/sshd"
)

// withReplayed replays the repository's sample logs and hands fn a test
// server over the resulting engine.
func withReplayed(t *testing.T, fn func(e *core.Engine, srv *httptest.Server)) {
	t.Helper()
	t.Chdir("../..")
	cfg, err := config.Load("testdata/replay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	ran := false
	_, err = replay.Run(context.Background(), cfg,
		[]replay.Input{{Path: "testdata/auth.log"}, {Path: "testdata/access.log", Tag: "nginx"}},
		replay.Options{Now: time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC), After: func(_ context.Context, e *core.Engine) error {
			srv := httptest.NewServer(ctl.Handler(e))
			defer srv.Close()
			ran = true
			fn(e, srv)
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	if !ran {
		t.Fatal("replay did not reach the After hook")
	}
}

func get(t *testing.T, srv *httptest.Server, path string, out any) int {
	t.Helper()
	resp, err := http.Get(srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatalf("GET %s: decode: %v", path, err)
		}
	}
	return resp.StatusCode
}

func TestAPI(t *testing.T) {
	withReplayed(t, func(e *core.Engine, srv *httptest.Server) {
		var status core.Status
		if code := get(t, srv, "/v1/status", &status); code != 200 || status.Counts["events"] == 0 || !status.Replay {
			t.Fatalf("status: %d %+v", code, status)
		}

		var evs struct {
			Events []model.Event `json:"events"`
			Next   string        `json:"next_cursor"`
		}
		if code := get(t, srv, "/v1/events?limit=5", &evs); code != 200 || len(evs.Events) != 5 || evs.Next == "" {
			t.Fatalf("events: %d %d next=%q", code, len(evs.Events), evs.Next)
		}
		first := evs.Events[0].ID
		get(t, srv, "/v1/events?limit=5&cursor="+evs.Next, &evs)
		if len(evs.Events) == 0 || evs.Events[0].ID == first {
			t.Fatal("cursor did not advance")
		}
		get(t, srv, "/v1/events?kind=auth.fail&src_ip=198.51.100.23&limit=1000", &evs)
		if len(evs.Events) == 0 {
			t.Fatal("no auth.fail events for the brute-forcing address")
		}
		for _, ev := range evs.Events {
			if ev.Kind != model.KindAuthFail || ev.SrcIP.String() != "198.51.100.23" {
				t.Fatalf("filter leaked %+v", ev)
			}
		}
		for _, bad := range []string{"/v1/events?src_ip=nope", "/v1/events?since=yesterday", "/v1/events?cursor=x",
			"/v1/stats/histogram?bucket=1ms", "/v1/stats/histogram?since=7d&bucket=1s", "/v1/ips/nope", "/v1/incidents?min_severity=huge"} {
			if code := get(t, srv, bad, nil); code != 400 {
				t.Errorf("GET %s = %d, want 400", bad, code)
			}
		}

		var hist struct {
			BucketSeconds float64        `json:"bucket_seconds"`
			Buckets       []store.Bucket `json:"buckets"`
		}
		if code := get(t, srv, "/v1/stats/histogram?since=7d", &hist); code != 200 || len(hist.Buckets) == 0 || hist.BucketSeconds == 0 {
			t.Fatalf("histogram: %d %+v", code, hist)
		}
		total := 0
		for _, b := range hist.Buckets {
			total += b.Total
		}
		if total != status.Counts["events"] {
			t.Fatalf("histogram total %d != events %d", total, status.Counts["events"])
		}

		var top struct {
			Sources []store.SourceStat `json:"sources"`
			Kinds   map[string]int     `json:"kinds"`
		}
		if code := get(t, srv, "/v1/stats/top?since=7d&limit=3", &top); code != 200 || len(top.Sources) != 3 || len(top.Kinds) == 0 {
			t.Fatalf("top: %d %+v", code, top)
		}

		var rules []core.RuleStatus
		if code := get(t, srv, "/v1/rules?since=7d", &rules); code != 200 {
			t.Fatalf("rules: %d", code)
		}
		byID := map[string]core.RuleStatus{}
		for _, r := range rules {
			byID[r.ID] = r
		}
		if r := byID["ssh-bruteforce"]; r.Hits == 0 || r.LastFire == nil || r.Summary == "" || r.YAML == "" {
			t.Fatalf("ssh-bruteforce rule status: %+v", r)
		}
		if _, ok := byID["http-path-probe"]; !ok {
			t.Fatal("pathprobe rule missing from listing")
		}

		var ip struct {
			Addr      string            `json:"addr"`
			Protected bool              `json:"protected"`
			Events    *store.SourceStat `json:"events"`
			Incidents []model.Incident  `json:"incidents"`
			Actions   []store.ActionRow `json:"actions"`
		}
		if code := get(t, srv, "/v1/ips/198.51.100.23", &ip); code != 200 || ip.Events == nil || len(ip.Incidents) == 0 || len(ip.Actions) == 0 || ip.Protected {
			t.Fatalf("ip page: %d %+v", code, ip)
		}
		get(t, srv, "/v1/ips/10.0.0.5", &ip)
		if !ip.Protected {
			t.Fatal("10.0.0.5 is in never_touch and should be reported as protected")
		}

		var evv ctl.EvidenceView
		if code := get(t, srv, "/v1/incidents/"+ip.Incidents[0].ID+"/evidence", &evv); code != 200 || evv.Hash == "" ||
			evv.Evidence == nil || evv.Evidence.Source == nil || evv.Evidence.Source.FailedLogins == "" ||
			len(evv.Evidence.Incident.Rules) == 0 {
			t.Fatalf("evidence: %d %+v", code, evv)
		}
		if code := get(t, srv, "/v1/incidents/nope/evidence", nil); code != 404 {
			t.Fatalf("evidence for a missing incident = %d, want 404", code)
		}

		var row store.ActionRow
		if code := get(t, srv, "/v1/actions/"+ip.Actions[0].ID, &row); code != 200 || row.ID != ip.Actions[0].ID {
			t.Fatalf("action by id: %d", code)
		}
		if code := get(t, srv, "/v1/actions/nope", nil); code != 404 {
			t.Fatalf("missing action = %d, want 404", code)
		}

		var cfgView map[string]any
		if code := get(t, srv, "/v1/config", &cfgView); code != 200 || cfgView["policy"] == nil {
			t.Fatalf("config: %d %v", code, cfgView)
		}
		for _, k := range []string{"enrichers", "enforcer", "rules", "pipeline", "audit", "reporting"} {
			if cfgView[k] == nil {
				t.Errorf("config view has no %q", k)
			}
		}
		if enf, _ := cfgView["enforcer"].(map[string]any); enf["on_unreachable"] != "queue" {
			t.Errorf("enforcer.on_unreachable = %v, want the default queue", enf["on_unreachable"])
		}
		// Empty lists are [] rather than null, so clients can iterate blindly.
		resp, err := http.Get(srv.URL + "/v1/incidents?key=src_ip:203.0.113.250")
		if err != nil {
			t.Fatal(err)
		}
		var raw json.RawMessage
		_ = json.NewDecoder(resp.Body).Decode(&raw)
		resp.Body.Close()
		if strings.TrimSpace(string(raw)) != "[]" {
			t.Fatalf("empty incidents list = %s, want []", raw)
		}
		// The replay has no container logs: a container filter finds nothing
		// (R7), and the parameter is accepted.
		var incs []model.Incident
		if code := get(t, srv, "/v1/incidents?container=shop-web", &incs); code != 200 || len(incs) != 0 {
			t.Fatalf("incidents by container: %d %d", code, len(incs))
		}
		if code := get(t, srv, "/v1/events?container=shop-web", &evs); code != 200 || len(evs.Events) != 0 {
			t.Fatalf("events by container: %d %d", code, len(evs.Events))
		}
	})
}

func TestStream(t *testing.T) {
	withReplayed(t, func(e *core.Engine, srv *httptest.Server) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/v1/stream?types=action", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
			t.Fatalf("content type %q", ct)
		}
		sc := bufio.NewScanner(resp.Body)
		if !sc.Scan() || sc.Text() != ": connected" {
			t.Fatalf("first line %q", sc.Text())
		}
		// The subscription is registered before ": connected" is flushed… but
		// the handler subscribes right after; give it a moment.
		deadline := time.Now().Add(2 * time.Second)
		for e.Bus().Subscribers() == 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		e.Bus().Publish(core.Update{Type: core.UpdateIncident, Data: "filtered out"})
		e.Bus().Publish(core.Update{Type: core.UpdateAction, Data: model.Action{ID: "A1", Status: model.ActionPending}})

		var event, data string
		for sc.Scan() {
			line := sc.Text()
			if v, ok := strings.CutPrefix(line, "event: "); ok {
				event = v
			}
			if v, ok := strings.CutPrefix(line, "data: "); ok {
				data = v
				break
			}
		}
		if event != "action" {
			t.Fatalf("event = %q, want action (incident should be filtered)", event)
		}
		var u struct {
			Type string       `json:"type"`
			Data model.Action `json:"data"`
		}
		if err := json.Unmarshal([]byte(data), &u); err != nil || u.Data.ID != "A1" {
			t.Fatalf("payload %q: %v", data, err)
		}
	})
}

func TestDecisionLogAPI(t *testing.T) {
	withReplayed(t, func(e *core.Engine, srv *httptest.Server) {
		var ds []store.DecisionRecord
		// testdata/replay.yaml has no analyst: a replay writes no rows.
		if code := get(t, srv, "/v1/decision-log", &ds); code != 200 || ds == nil || len(ds) != 0 {
			t.Fatalf("decision log after replay without analyst: %d %+v", code, ds)
		}
		ctx := context.Background()
		now := e.Now()
		for i, inc := range []string{"inc-a", "inc-b"} {
			d := store.DecisionRecord{ID: model.NewID(now), IncidentID: inc, Time: now.Add(time.Duration(i) * time.Second), By: "analyst:anthropic",
				Model: "claude-opus-5-5", ModelVersion: "claude-opus-5-5", EvidenceHash: "h", Verdict: "malicious", Confidence: 0.8,
				Answers: []model.Answer{{Question: "verdict", Answer: "malicious", Probability: 0.8}}}
			if err := e.Store().SaveDecision(ctx, d); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := e.Store().SaveLabel(ctx, store.DecisionLabel{IncidentID: "inc-a", Label: "confirm", Actor: "operator", Time: now}); err != nil {
			t.Fatal(err)
		}
		if code := get(t, srv, "/v1/decision-log?incident=inc-a", &ds); code != 200 || len(ds) != 1 || ds[0].Model != "claude-opus-5-5" ||
			ds[0].EvidenceHash != "h" || len(ds[0].Answers) != 1 || len(ds[0].Labels) != 1 || ds[0].Labels[0].Label != "confirm" {
			t.Fatalf("decision log for inc-a: %d %+v", code, ds)
		}
		if code := get(t, srv, "/v1/decision-log", &ds); code != 200 || len(ds) != 2 || ds[0].IncidentID != "inc-b" {
			t.Fatalf("decision log, newest first: %d %+v", code, ds)
		}
		if code := get(t, srv, "/v1/decision-log?since=bogus", nil); code != 400 {
			t.Fatalf("bad since: %d", code)
		}
	})
}

func TestLabelsAPI(t *testing.T) {
	withReplayed(t, func(e *core.Engine, _ *httptest.Server) {
		ctx := context.Background()
		incs, err := e.Store().FindIncidents(ctx, store.IncidentFilter{})
		if err != nil || len(incs) == 0 {
			t.Fatalf("replay made no incidents: %v", err)
		}
		inc := incs[0].ID
		dec := model.NewID(e.Now())
		if err := e.Store().SaveDecision(ctx, store.DecisionRecord{ID: dec, IncidentID: inc, Time: e.Now(), By: "analyst:test", Verdict: "malicious"}); err != nil {
			t.Fatal(err)
		}
		// The dashboard's API: the actor is "web" whatever the body says.
		srv := httptest.NewServer(ctl.WithActor(ctl.Handler(e), "web"))
		defer srv.Close()
		post := func(body string) (int, store.DecisionLabel) {
			t.Helper()
			resp, err := http.Post(srv.URL+"/v1/labels", "application/json", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var l store.DecisionLabel
			_ = json.NewDecoder(resp.Body).Decode(&l)
			return resp.StatusCode, l
		}
		for _, tt := range []struct {
			body string
			code int
		}{
			{`{"id":"` + inc + `","label":"malicious","note":"brute force","actor":"root"}`, 200},
			{`{"id":"` + dec + `","label":"confirm"}`, 200},
			{`{"id":"` + inc + `","label":"confirm"}`, 400},
			{`{"id":"` + dec + `","label":"benign"}`, 400},
			{`{"id":"nope","label":"benign"}`, 404},
			{`{"label":"benign"}`, 400},
			{`not json`, 400},
		} {
			code, l := post(tt.body)
			if code != tt.code {
				t.Fatalf("POST %s: %d, want %d", tt.body, code, tt.code)
			}
			if code == 200 && l.Actor != "web" {
				t.Fatalf("POST %s: actor %q, want web", tt.body, l.Actor)
			}
		}
		var ls []store.DecisionLabel
		if code := get(t, srv, "/v1/labels?incident="+inc, &ls); code != 200 || len(ls) != 1 || ls[0].Label != "malicious" || ls[0].Note != "brute force" {
			t.Fatalf("labels for the incident: %d %+v", code, ls)
		}
		var ds []store.DecisionRecord
		if code := get(t, srv, "/v1/decision-log?incident="+inc, &ds); code != 200 || len(ds) != 1 || len(ds[0].Labels) != 2 {
			t.Fatalf("decision log: %d %+v", code, ds)
		}
		for _, l := range ds[0].Labels {
			if l.Actor != "web" {
				t.Fatalf("decision log label actor: %+v", l)
			}
		}
	})
}

// The control socket names the connecting user, from the kernel.
func TestConnContextActor(t *testing.T) {
	dir, err := os.MkdirTemp("", "wctl")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	srv := &http.Server{ConnContext: ctl.ConnContext, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- core.Actor(r.Context())
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	c := http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	resp, err := c.Get("http://ctl/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	want := "ctl"
	if runtime.GOOS == "linux" {
		want = "ctl:uid:" + strconv.Itoa(os.Getuid())
		if u, err := user.Current(); err == nil && u.Username != "" {
			want = "ctl:" + u.Username
		}
	}
	if a := <-got; a != want {
		t.Fatalf("actor = %q, want %q", a, want)
	}
}

func TestRuntimesAPI(t *testing.T) {
	withReplayed(t, func(e *core.Engine, srv *httptest.Server) {
		var out struct {
			Time     *time.Time      `json:"time"`
			Runtimes []model.Runtime `json:"runtimes"`
		}
		if code := get(t, srv, "/v1/runtimes", &out); code != 200 || out.Time != nil || out.Runtimes == nil || len(out.Runtimes) != 0 {
			t.Fatalf("empty inventory: %d %+v", code, out)
		}
		at := e.Now()
		if err := e.Store().SaveRuntimes(context.Background(), at, []model.Runtime{{Kind: "nginx", PID: 100, Stale: true}}); err != nil {
			t.Fatal(err)
		}
		if code := get(t, srv, "/v1/runtimes", &out); code != 200 || out.Time == nil || len(out.Runtimes) != 1 || !out.Runtimes[0].Stale {
			t.Fatalf("inventory: %d %+v", code, out)
		}
		// The replay config has no auditor.runtime: submissions are refused.
		resp, err := http.Post(srv.URL+"/v1/runtimes", "application/json", strings.NewReader(`{"runtimes":[{"kind":"nginx","pid":1}]}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Fatalf("submission without a runtime auditor: %d", resp.StatusCode)
		}
	})
}

// The scan job's user may send results and nothing else (I7a).
func TestRestrictScanUser(t *testing.T) {
	withReplayed(t, func(e *core.Engine, _ *httptest.Server) {
		h := ctl.Restrict(ctl.Handler(e), "ctl:warden-scan", "POST /v1/scan")
		job := httptest.NewServer(ctl.WithActor(h, "ctl:warden-scan"))
		defer job.Close()
		admin := httptest.NewServer(ctl.WithActor(h, "ctl:root"))
		defer admin.Close()
		do := func(srv *httptest.Server, method, path, body string) int {
			req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			return resp.StatusCode
		}
		for _, c := range []struct{ method, path string }{
			{"GET", "/v1/health"}, {"POST", "/v1/block"}, {"POST", "/v1/rules/reload"}, {"GET", "/v1/events"}, {"POST", "/v1/scan/"},
		} {
			if code := do(job, c.method, c.path, "{}"); code != http.StatusForbidden {
				t.Errorf("job %s %s: %d", c.method, c.path, code)
			}
		}
		// The route is open to the job; the replay config has no scan.roots, so the engine refuses the report.
		if code := do(job, "POST", "/v1/scan", `{"hits":[]}`); code != 400 {
			t.Errorf("job POST /v1/scan: %d", code)
		}
		if code := do(admin, "GET", "/v1/health", ""); code != 200 {
			t.Errorf("another actor: %d", code)
		}
	})
}

// Only root (warden harden) may send a harden result.
func TestHardenOnlyFromRoot(t *testing.T) {
	withReplayed(t, func(e *core.Engine, _ *httptest.Server) {
		body := `{"result":"applied","backup":"20261119T120000Z","title":"2 fixes"}`
		for actor, want := range map[string]int{"ctl:alice": http.StatusForbidden, "ctl:warden": http.StatusForbidden, "ctl:root": http.StatusServiceUnavailable} {
			srv := httptest.NewServer(ctl.WithActor(ctl.Handler(e), actor))
			resp, err := http.Post(srv.URL+"/v1/harden", "application/json", strings.NewReader(body))
			srv.Close()
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != want {
				t.Errorf("%s: %d, want %d", actor, resp.StatusCode, want)
			}
		}
	})
}

// The dashboard's harden plan audits sshd now and reads files only (F1);
// the root command still applies it.
func TestHardenPlanAPI(t *testing.T) {
	withReplayed(t, func(_ *core.Engine, srv *httptest.Server) {
		var out struct {
			Auditors bool         `json:"auditors"`
			Plan     *harden.Plan `json:"plan"`
		}
		if code := get(t, srv, "/v1/harden/plan", &out); code != 200 || out.Auditors || out.Plan != nil {
			t.Fatalf("no sshd or sysctl auditor: %d %+v", code, out)
		}
	})

	root := t.TempDir()
	conf := filepath.Join(root, "etc/ssh/sshd_config")
	if err := os.MkdirAll(filepath.Dir(conf), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf, []byte("Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	defer ctl.SetHardenRoot(root)()
	// withReplayed left the working directory at the repository root.
	cfg, err := config.Load("testdata/replay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec config.ModuleSpec
	if err := yaml.Unmarshal([]byte("module: auditor.sshd\nconfig: {path: "+conf+"}\n"), &spec); err != nil {
		t.Fatal(err)
	}
	cfg.Auditors = append(cfg.Auditors, spec)
	_, err = replay.Run(context.Background(), cfg, []replay.Input{{Path: "testdata/auth.log"}},
		replay.Options{Now: time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC), After: func(_ context.Context, e *core.Engine) error {
			srv := httptest.NewServer(ctl.Handler(e))
			defer srv.Close()
			var out struct {
				Auditors bool         `json:"auditors"`
				Plan     *harden.Plan `json:"plan"`
			}
			if code := get(t, srv, "/v1/harden/plan", &out); code != 200 || !out.Auditors || out.Plan == nil {
				t.Fatalf("plan: %d %+v", code, out)
			}
			var root *harden.Entry
			for i, en := range out.Plan.Entries {
				if en.Fix.Key == "PermitRootLogin" {
					root = &out.Plan.Entries[i]
				}
			}
			if root == nil || root.File != harden.SSHDDropIn || root.Status != harden.StatusApply {
				t.Fatalf("PermitRootLogin entry = %+v in %+v", root, out.Plan.Entries)
			}
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, harden.SSHDDropIn)); !os.IsNotExist(err) {
		t.Fatalf("the plan wrote the drop-in: %v", err)
	}
}

// Scan status is off without scan.roots, and says so.
func TestScanStatusAPI(t *testing.T) {
	withReplayed(t, func(_ *core.Engine, srv *httptest.Server) {
		var out core.ScanStatus
		if code := get(t, srv, "/v1/scan/status", &out); code != 200 || out.Enabled || out.Roots == nil || out.LastRun != nil {
			t.Fatalf("scan status: %d %+v", code, out)
		}
	})
}

// The config view names its layers, the cascade's state and what each
// module sends off the host (ADR 0011).
func TestConfigViewSends(t *testing.T) {
	withReplayed(t, func(_ *core.Engine, srv *httptest.Server) {
		var v struct {
			Layers  []string `json:"layers"`
			Sources []struct {
				Module string `json:"module"`
				Sends  string `json:"sends"`
			} `json:"sources"`
			Outbound []any `json:"outbound"`
			Scorer   struct {
				Enabled bool `json:"enabled"`
				Shadow  bool `json:"shadow"`
			} `json:"scorer"`
		}
		if code := get(t, srv, "/v1/config", &v); code != 200 {
			t.Fatalf("config: %d", code)
		}
		if len(v.Layers) == 0 || v.Layers[len(v.Layers)-1] != "testdata/replay.yaml" {
			t.Errorf("layers = %v, want warden's file last", v.Layers)
		}
		if v.Outbound == nil {
			t.Error("outbound is null, want a list")
		}
		if v.Scorer.Enabled || !v.Scorer.Shadow {
			t.Errorf("scorer = %+v, want off and in shadow by default", v.Scorer)
		}
	})
}

// TestIntelRoutes: the intel view answers with an empty list when no IP
// lists are configured, checks a valid address and rejects a bad one.
func TestIntelRoutes(t *testing.T) {
	withReplayed(t, func(_ *core.Engine, srv *httptest.Server) {
		var lists []core.IntelList
		if code := get(t, srv, "/v1/intel/lists", &lists); code != http.StatusOK || lists == nil {
			t.Errorf("lists: %d %#v", code, lists)
		}
		var c core.IntelCheck
		if code := get(t, srv, "/v1/intel/check/198.51.100.23", &c); code != http.StatusOK || c.Addr != "198.51.100.23" || c.Lists == nil {
			t.Errorf("check: %d %+v", code, c)
		}
		if code := get(t, srv, "/v1/intel/check/not-an-ip", nil); code != http.StatusBadRequest {
			t.Errorf("bad address: %d, want 400", code)
		}
	})
}
