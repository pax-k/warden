package agent_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/agent"
	"github.com/pax-k/warden/internal/chat"
	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// testKEV stands for enricher.cve: the CVEs in kevSet are known exploited.
type testKEV struct{}

var (
	kevMu  sync.Mutex
	kevSet = map[string]bool{}
)

func (testKEV) Provision(context.Context, module.Deps, module.Config) error { return nil }
func (testKEV) Enrich(*model.Event)                                         {}
func (testKEV) CVEFact(id string) (model.CVEFact, bool) {
	kevMu.Lock()
	defer kevMu.Unlock()
	return model.CVEFact{ID: id, KEV: kevSet[id], KEVAdded: "2026-11-19"}, true
}

func init() { module.Register("enricher.testkev", func() module.Module { return testKEV{} }) }

// a4Agent makes an agent over the recorded submit_case answer (the
// fixture server is started before withEngine changes directory).
func a4Agent(t *testing.T, e *core.Engine, url string) *agent.Agent {
	t.Helper()
	svc := chat.NewWith(e, provider(t, url), "chat.anthropic", config.Chat{MaxTurns: 6, Timeout: time.Minute}, nil)
	cfg := agentCfg()
	cfg.UrgentPerDay = 5
	return agent.New(context.Background(), e, cfg, svc, "", nil)
}

func openItem(t *testing.T, e *core.Engine, job string) store.AgentItem {
	t.Helper()
	items, _ := e.Store().Items(context.Background(), store.ItemOpen, 50)
	for _, it := range items {
		if it.Job == job {
			return it
		}
	}
	t.Fatalf("no open %s item in %+v", job, items)
	return store.AgentItem{}
}

func httpReq(e *core.Engine, at time.Time, ip, path, status string) {
	e.Store().AppendEvent(model.Event{ID: model.NewID(at), Time: at, Source: "nginx", Kind: model.KindHTTPRequest, SrcIP: netip.MustParseAddr(ip),
		Raw: "GET " + path, Fields: map[string]string{model.FieldPath: path, model.FieldStatus: status}})
}

// The A4 proof for the retro-hunt: a CVE warden stored a probe for is
// added to KEV; the next check queues a retro-hunt, which finds the probe
// answered 2xx and raises an urgent item.
func TestRetroHuntOnKEVAddition(t *testing.T) {
	srv := fixtureServer(t, "a4_submit.sse")
	const cve = "CVE-2026-55501"
	kevMu.Lock()
	delete(kevSet, cve)
	kevMu.Unlock()
	withEngineCfg(t, func(c *config.Config) {
		c.Enrichers = append(c.Enrichers, config.ModuleSpec{Module: "enricher.testkev"})
	}, func(e *core.Engine) {
		ctx := context.Background()
		a := a4Agent(t, e, srv.URL)
		now := e.Now()
		ip := "203.0.113.77"
		opened := now.Add(-2 * time.Hour)
		httpReq(e, opened, ip, "/foocms/render?tpl={{constructor}}", "200")
		httpReq(e, opened.Add(time.Second), ip, "/foocms/render?tpl=x", "404")
		e.Store().Flush()
		inc := &model.Incident{ID: model.NewID(opened), Key: "src_ip:" + ip, Opened: opened, Updated: opened.Add(time.Minute), Severity: model.SevMedium,
			State: model.IncidentOpen, Labels: &model.Labels{CVE: []string{cve}}}
		if err := e.Store().SaveIncident(ctx, inc); err != nil {
			t.Fatal(err)
		}

		a.Poll(ctx) // the first check records what is in KEV
		for _, q := range a.Queued() {
			if strings.HasPrefix(q, agent.JobRetroHunt) {
				t.Fatalf("retro-hunt before any KEV change: %v", q)
			}
		}
		kevMu.Lock()
		kevSet[cve] = true
		kevMu.Unlock()
		// The KEV check runs every 10 minutes; a fresh agent starts due.
		b := a4Agent(t, e, srv.URL)
		b.Poll(ctx)
		var queued bool
		for _, q := range b.Queued() {
			queued = queued || q == agent.JobRetroHunt+"|"+cve
		}
		if !queued {
			t.Fatalf("no retro-hunt queued: %v", b.Queued())
		}
		r, err := b.RunNowTrigger(ctx, agent.JobRetroHunt, cve, "kev")
		if err != nil {
			t.Fatalf("retro-hunt: %v %+v", err, r)
		}
		it := openItem(t, e, agent.JobRetroHunt)
		if it.Priority != "urgent" || it.Kind != store.ItemCase || !strings.Contains(it.Title, "1 answers 2xx") ||
			!strings.Contains(it.Body, "in KEV since 2026-11-19") || !strings.Contains(it.Body, "/foocms/render") {
			t.Fatalf("item %+v", it)
		}
		if e.Metrics.Get("warden_agent_urgent_sent_total") != 1 {
			t.Fatalf("urgent not sent: %v", e.Metrics.Snapshot())
		}
		// Seen once: the next check queues nothing more.
		c := a4Agent(t, e, srv.URL)
		c.Poll(ctx)
		for _, q := range c.Queued() {
			if strings.HasPrefix(q, agent.JobRetroHunt) {
				t.Fatalf("queued again: %v", q)
			}
		}
	})
}

// The A4 proof for posture × traffic: a new listener in the audit, with
// probes for it in the store, comes first in a ranked posture item.
func TestPostureRanksProbedListener(t *testing.T) {
	srv := fixtureServer(t, "a4_submit.sse")
	withEngine(t, func(e *core.Engine) {
		ctx := context.Background()
		a := a4Agent(t, e, srv.URL)
		now := e.Now()
		for i, ip := range []string{"198.51.100.21", "198.51.100.22", "198.51.100.23"} {
			httpReq(e, now.Add(-time.Duration(i+1)*time.Hour), ip, "/_cat/indices", "200")
		}
		httpReq(e, now.Add(-time.Hour), "198.51.100.24", "/wp-content/uploads/2026/11/thumb.php", "200")
		httpReq(e, now.Add(-time.Hour), "198.51.100.25", "/x.php", "200")          // a file at the webroot's top
		httpReq(e, now.Add(-time.Hour), "198.51.100.26", "/scripts/app.js", "200") // not a Jenkins probe
		e.Store().Flush()
		added := []model.Finding{
			{Auditor: "listeners", CheckID: "port-5432", Severity: model.SevMedium, Title: "TCP port 5432 is listening on 0.0.0.0"},
			{Auditor: "listeners", CheckID: "port-9200", Severity: model.SevMedium, Title: "TCP port 9200 is listening on 0.0.0.0"},
			{Auditor: "scan", CheckID: "yara:warden-webshells-php-eval-post:/var/www/html/wp-content/uploads/2026/11/thumb.php", Severity: model.SevInfo, Title: "thumb.php matches"},
			{Auditor: "scan", CheckID: "yara:warden-webshells-php-eval-post:/var/www/html/x.php", Severity: model.SevInfo, Title: "x.php matches"},
			{Auditor: "listeners", CheckID: "port-8080", Severity: model.SevMedium, Title: "TCP port 8080 is listening on 0.0.0.0"},
		}
		if _, err := a.RunPosture(ctx, "run1", added); err != nil {
			t.Fatal(err)
		}
		it := openItem(t, e, agent.JobPosture)
		lines := strings.Split(it.Body[strings.Index(it.Body, "warden found:"):], "\n")
		if it.Priority != "normal" || !strings.Contains(it.Title, "5 new findings, 3 probed") || len(lines) < 6 ||
			!strings.HasPrefix(lines[1], "1. listeners/port-9200: 3 sources, 3 requests, 3 answered 2xx") ||
			!strings.HasPrefix(lines[2], "2. scan/yara:") || !strings.Contains(lines[2], "1 sources") ||
			!strings.HasPrefix(lines[3], "3. scan/yara:") || !strings.Contains(lines[3], "1 sources") ||
			!strings.Contains(it.Body, "listeners/port-8080: 0 sources") || !strings.Contains(it.Body, "listeners/port-5432: 0 sources") {
			t.Fatalf("item %q\n%s", it.Title, it.Body)
		}
	})
}

// The A4 proof for health triage: a source that stops gives an FYI with
// the fix, once.
func TestHealthTriageStoppedSource(t *testing.T) {
	srv := fixtureServer(t, "a4_submit.sse")
	withEngine(t, func(e *core.Engine) {
		ctx := context.Background()
		a := a4Agent(t, e, srv.URL)
		stopped := false
		e.RegisterHealth("sources", func() core.HealthItem {
			if stopped {
				return core.HealthItem{Component: "sources", Status: core.HealthWarn, Reason: "stopped: nginx-access"}
			}
			return core.HealthItem{Component: "sources", Status: core.HealthOK}
		})
		a.Poll(ctx)
		for _, q := range a.Queued() {
			if q == agent.JobHealth+"|sources" {
				t.Fatal("triage while healthy")
			}
		}
		stopped = true
		a.Poll(ctx)
		var queued bool
		for _, q := range a.Queued() {
			queued = queued || q == agent.JobHealth+"|sources"
		}
		if !queued {
			t.Fatalf("no triage queued: %v", a.Queued())
		}
		if _, err := a.RunNowTrigger(ctx, agent.JobHealth, "sources", "health:warn"); err != nil {
			t.Fatal(err)
		}
		it := openItem(t, e, agent.JobHealth)
		if it.Kind != store.ItemFYI || it.Title != "Health: sources is warn" || !strings.Contains(it.Body, "stopped: nginx-access") ||
			!strings.Contains(it.Body, "systemctl restart warden") || !strings.Contains(it.Body, "Steps:") {
			t.Fatalf("item %+v", it)
		}
		// The same reason again within a day: skipped.
		if _, err := a.RunNowTrigger(ctx, agent.JobHealth, "sources", "health:warn"); err == nil || !strings.Contains(err.Error(), "unchanged") {
			t.Fatalf("second triage: %v", err)
		}
	})
}

// No tool the A4 jobs can call reduces protection or acts.
func TestA4ToolsAreSafe(t *testing.T) {
	for job, names := range agent.A4Tools() {
		for _, name := range names {
			for _, bad := range []string{"unban", "allow", "never_touch", "config", "policy", "delete", "promote", "propose", "block", "draft"} {
				if strings.Contains(name, bad) {
					t.Errorf("%s may call %s", job, name)
				}
			}
		}
	}
}

// When the model fails, the item is still stored, with warden's facts.
func TestA4ItemWithoutTheModel(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "overloaded", 529) }))
	defer down.Close()
	withEngine(t, func(e *core.Engine) {
		ctx := context.Background()
		a := a4Agent(t, e, down.URL)
		_, err := a.RunPosture(ctx, "run2", []model.Finding{{Auditor: "listeners", CheckID: "port-2375", Title: "TCP port 2375 is listening on 0.0.0.0"}})
		if err == nil {
			t.Fatal("the model failure was not reported")
		}
		it := openItem(t, e, agent.JobPosture)
		if !strings.Contains(it.Body, "could not explain") || !strings.Contains(it.Body, "1. listeners/port-2375: 0 sources") || it.Priority != "low" {
			t.Fatalf("item %+v", it)
		}
	})
}
