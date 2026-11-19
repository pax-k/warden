package agent_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/agent"
	"github.com/pax-k/warden/internal/chat"
	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/replay"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/modules/chat/anthropic"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"

	_ "github.com/pax-k/warden/modules/actuator/dryrun"
	_ "github.com/pax-k/warden/modules/detector/pathprobe"
	_ "github.com/pax-k/warden/modules/detector/threshold"
	_ "github.com/pax-k/warden/modules/parser/nginx"
	_ "github.com/pax-k/warden/modules/parser/sshd"
)

// withEngine replays the sample logs and hands fn the engine.
func withEngine(t *testing.T, fn func(e *core.Engine)) {
	t.Helper()
	withEngineCfg(t, nil, fn)
}

// withEngineCfg is withEngine with the replay config changed first.
func withEngineCfg(t *testing.T, change func(*config.Config), fn func(e *core.Engine)) {
	t.Helper()
	t.Chdir("../..")
	cfg, err := config.Load("testdata/replay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(cfg)
	}
	ran := false
	_, err = replay.Run(context.Background(), cfg,
		[]replay.Input{{Path: "testdata/auth.log"}, {Path: "testdata/access.log", Tag: "nginx"}},
		replay.Options{Now: time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC), After: func(_ context.Context, e *core.Engine) error {
			ran = true
			fn(e)
			return nil
		}})
	if err != nil || !ran {
		t.Fatalf("replay: ran=%v err=%v", ran, err)
	}
}

// fixtureServer serves the recorded Anthropic streams in order.
func fixtureServer(t *testing.T, files ...string) *httptest.Server {
	t.Helper()
	var bodies [][]byte
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join("testdata", f))
		if err != nil {
			t.Fatal(err)
		}
		bodies = append(bodies, b)
	}
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write(bodies[min(n, len(bodies)-1)])
		n++
	}))
	t.Cleanup(srv.Close)
	return srv
}

func provider(t *testing.T, url string) *anthropic.Chat {
	t.Helper()
	t.Setenv("ANTHROPIC_API_KEY", "test-key")
	var n yaml.Node
	_ = yaml.Unmarshal([]byte("base_url: "+url+"\neffort: low\n"), &n)
	p := &anthropic.Chat{}
	if err := p.Provision(context.Background(), module.Deps{Name: "chat.anthropic"}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	return p
}

func agentCfg() config.Agent {
	sev := model.SevMedium
	c := config.Agent{Level: config.AgentProactive, MaxConcurrent: 1, MaxTurns: 6, Timeout: time.Minute}
	c.Module = "chat.anthropic"
	c.Investigate.MinSeverity = &sev
	return c
}

func incidentFor(t *testing.T, e *core.Engine, ip string) model.Incident {
	t.Helper()
	incs, err := e.Store().ListIncidents(context.Background(), "src_ip:"+ip, time.Time{}, 1)
	if err != nil || len(incs) != 1 {
		t.Fatalf("incident for %s: %v %v", ip, incs, err)
	}
	return incs[0]
}

// The A1a proof: against recorded Anthropic streams, a manual Investigate
// run writes a run log, an inbox item and the assessment, with its proposal
// as ask and a decision-log row by agent:investigate.
func TestInvestigateWithRecordedFixtures(t *testing.T) {
	srv := fixtureServer(t, "investigate_1_tool.sse", "investigate_2_submit.sse")
	p := provider(t, srv.URL)
	withEngine(t, func(e *core.Engine) {
		ctx := context.Background()
		svc := chat.NewWith(e, p, "chat.anthropic", config.Chat{MaxTurns: 6, Timeout: time.Minute}, nil)
		a := agent.New(ctx, e, agentCfg(), svc, "", nil)
		inc := incidentFor(t, e, "198.51.100.23")
		r, err := a.RunNow(ctx, agent.JobInvestigate, inc.ID)
		if err != nil {
			t.Fatal(err)
		}
		if r.Status != store.RunDone || len(r.Trace) != 2 || r.Trace[0].Tool != "query_events" || r.Trace[1].Tool != "submit_assessment" || r.TokensIn != 5100 || r.TokensOut != 180 {
			t.Fatalf("run %+v", r)
		}
		stored, err := e.Store().Run(ctx, r.ID)
		if err != nil || stored.Status != store.RunDone || stored.Finished == nil {
			t.Fatalf("stored run %+v %v", stored, err)
		}
		item, err := e.Store().ItemFor(ctx, agent.JobInvestigate, inc.ID)
		if err != nil || item.Kind != store.ItemCase || !strings.Contains(item.Title, "malicious") || item.RunID != r.ID {
			t.Fatalf("item %+v %v", item, err)
		}
		got, _ := e.Store().GetIncident(ctx, inc.ID)
		if got.Assessment == nil || got.Assessment.By != "agent:investigate" || got.Assessment.Verdict != "malicious" {
			t.Fatalf("assessment %+v", got.Assessment)
		}
		ds, _ := e.Store().FindDecisions(ctx, store.DecisionFilter{IncidentID: inc.ID})
		if len(ds) != 1 || ds[0].By != "agent:investigate" {
			t.Fatalf("decision log %+v", ds)
		}
		for _, row := range must(e.Store().FindActions(ctx, store.ActionFilter{IncidentID: inc.ID})) {
			if row.Action.By == "agent:investigate" && row.Action.Status == model.ActionApplied {
				t.Fatalf("an agent proposal was applied: %+v", row.Action)
			}
		}
		if _, by := e.Ledger().Used(); by["agent:investigate"] != 5280 {
			t.Fatalf("ledger %v", by)
		}
		// A triggered run on the same evidence does nothing and says so.
		again, err := a.RunNowTrigger(ctx, agent.JobInvestigate, inc.ID, "incident")
		if err == nil || again.Status != store.RunSkipped || !strings.Contains(again.Error, "unchanged") {
			t.Fatalf("unchanged evidence: %+v %v", again, err)
		}
	})
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// An exhausted budget skips the job and raises a health item; pause stops
// runs; without a provider key health says "not configured".
func TestBudgetPauseAndHealth(t *testing.T) {
	srv := fixtureServer(t, "investigate_1_tool.sse", "investigate_2_submit.sse")
	p := provider(t, srv.URL)
	withEngine(t, func(e *core.Engine) {
		ctx := context.Background()
		svc := chat.NewWith(e, p, "chat.anthropic", config.Chat{MaxTurns: 6, Timeout: time.Minute}, nil)
		cfg := agentCfg()
		cfg.DailyTokenBudget = 1000 // investigate's share: 800
		a := agent.New(ctx, e, cfg, svc, "", nil)
		inc := incidentFor(t, e, "198.51.100.23")
		e.ChargeLLM("agent:investigate", 900)
		r, err := a.RunNow(ctx, agent.JobInvestigate, inc.ID)
		if !errors.Is(err, agent.ErrBudget) || r.Status != store.RunSkipped {
			t.Fatalf("over budget: %+v %v", r, err)
		}
		if it := health(e); it.Status != core.HealthWarn || !strings.Contains(it.Reason, "budget") {
			t.Fatalf("health %+v", it)
		}

		if err := a.Pause(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := a.RunNow(ctx, agent.JobInvestigate, inc.ID); !errors.Is(err, agent.ErrPaused) {
			t.Fatalf("paused: %v", err)
		}
		if it := health(e); it.Status != core.HealthOff || !strings.Contains(it.Reason, "paused") {
			t.Fatalf("paused health %+v", it)
		}
		// Pause survives a restart of the agent.
		if b := agent.New(ctx, e, agentCfg(), svc, "", nil); !b.Paused() {
			t.Fatal("pause was not kept")
		}
		_ = a.Resume(ctx)

		// No key: not configured.
		agent.New(ctx, e, agentCfg(), nil, "no API key (ANTHROPIC_API_KEY is not set)", nil)
		if it := health(e); it.Status != core.HealthOff || !strings.Contains(it.Reason, "not configured") {
			t.Fatalf("no key health %+v", it)
		}
	})
}

func health(e *core.Engine) core.HealthItem {
	for _, it := range e.Health().Items {
		if it.Component == "agent" {
			return it
		}
	}
	return core.HealthItem{}
}

// Pausing the agent leaves chat working: chat has its own service.
func TestPauseKeepsChat(t *testing.T) {
	withEngine(t, func(e *core.Engine) {
		ctx := context.Background()
		a := agent.New(ctx, e, agentCfg(), nil, "no provider", nil)
		_ = a.Pause(ctx)
		chatSvc := chat.NewWith(e, scriptedEnd{}, "test", config.Chat{DailyTokenBudget: 1_000_000, MaxTurns: 2, Timeout: time.Minute}, nil)
		conv, _ := chatSvc.Create(ctx)
		if err := chatSvc.Send(ctx, conv.ID, "hello", nil, func(chat.Event) {}); err != nil {
			t.Fatalf("chat while the agent is paused: %v", err)
		}
	})
}

type scriptedEnd struct{}

func (scriptedEnd) Provision(context.Context, module.Deps, module.Config) error { return nil }
func (scriptedEnd) Turn(context.Context, module.ChatRequest, func(module.ChatDelta)) (*module.ChatResponse, error) {
	return &module.ChatResponse{Stop: module.ChatStopEnd, Text: "hi"}, nil
}

// The endpoints behind warden ctl agent.
func TestHTTP(t *testing.T) {
	srv := fixtureServer(t, "investigate_1_tool.sse", "investigate_2_submit.sse")
	p := provider(t, srv.URL)
	withEngine(t, func(e *core.Engine) {
		ctx := context.Background()
		svc := chat.NewWith(e, p, "chat.anthropic", config.Chat{MaxTurns: 6, Timeout: time.Minute}, nil)
		a := agent.New(ctx, e, agentCfg(), svc, "", nil)
		mux := http.NewServeMux()
		a.Register(mux)
		do := func(method, path, body string) (int, string) {
			req := httptest.NewRequest(method, path, strings.NewReader(body))
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			return w.Code, w.Body.String()
		}
		inc := incidentFor(t, e, "198.51.100.23")
		if code, body := do("POST", "/v1/agent/run", `{"job":"investigate","ref":"`+inc.ID+`"}`); code != 200 || !strings.Contains(body, `"status":"done"`) {
			t.Fatalf("run: %d %s", code, body)
		}
		code, body := do("GET", "/v1/agent/inbox", "")
		var items []store.AgentItem
		if err := json.Unmarshal([]byte(body), &items); code != 200 || err != nil || len(items) != 1 {
			t.Fatalf("inbox: %d %s", code, body)
		}
		if code, body := do("GET", "/v1/agent/items/"+items[0].ID, ""); code != 200 || !strings.Contains(body, `"run"`) {
			t.Fatalf("show: %d %s", code, body)
		}
		if code, _ := do("POST", "/v1/agent/items/"+items[0].ID+"/dismiss", `{"reason":""}`); code != 400 {
			t.Fatalf("dismiss without a reason: %d", code)
		}
		if code, _ := do("POST", "/v1/agent/items/"+items[0].ID+"/dismiss", `{"reason":"already handled"}`); code != 200 {
			t.Fatalf("dismiss: %d", code)
		}
		if code, body := do("GET", "/v1/agent/inbox", ""); code != 200 || strings.TrimSpace(body) != "[]" {
			t.Fatalf("inbox after dismiss: %s", body)
		}
		if code, _ := do("POST", "/v1/agent/run", `{"job":"nope","ref":"x"}`); code != 400 {
			t.Fatalf("unknown job: %d", code)
		}
		if code, _ := do("POST", "/v1/agent/pause", ""); code != 200 || !a.Paused() {
			t.Fatalf("pause: %d", code)
		}
		if code, body := do("POST", "/v1/agent/run", `{"job":"investigate","ref":"`+inc.ID+`"}`); code != 200 || !strings.Contains(body, `"status":"skipped"`) {
			t.Fatalf("run while paused: %d %s", code, body)
		}
		if code, body := do("GET", "/v1/agent/runs", ""); code != 200 || !strings.Contains(body, "skipped") {
			t.Fatalf("runs: %d %s", code, body)
		}
		_, _ = do("POST", "/v1/agent/resume", "")
		off := agent.New(ctx, e, config.Agent{Level: config.AgentOff}, nil, "", nil)
		mux2 := http.NewServeMux()
		off.Register(mux2)
		req := httptest.NewRequest("POST", "/v1/agent/run", strings.NewReader(`{"job":"investigate","ref":"x"}`))
		w := httptest.NewRecorder()
		mux2.ServeHTTP(w, req)
		if w.Code != http.StatusConflict {
			t.Fatalf("not configured: %d %s", w.Code, w.Body.String())
		}
	})
}
