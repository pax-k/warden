package chat_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/chat"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/drafts"
	"github.com/pax-k/warden/pkg/module"
)

// runTool calls one tool through a job run and returns what the model saw.
func runTool(t *testing.T, svc *chat.Service, p *scripted, name, input string) string {
	t.Helper()
	p.mu.Lock()
	p.turns = []module.ChatResponse{
		{Stop: module.ChatStopToolUse, Calls: []module.ChatToolCall{call("1", name, input)}},
		{Stop: module.ChatStopEnd, Text: "done"},
	}
	p.seen = nil
	p.mu.Unlock()
	if _, err := svc.RunJob(context.Background(), chat.JobRequest{Actor: "agent:test", Consumer: "agent:test", Prompt: "p", Allow: []string{name}, MaxTurns: 3}); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	last := p.seen[len(p.seen)-1].Messages
	res := last[len(last)-1].Results
	if len(res) != 1 {
		t.Fatalf("%s: results %+v", name, res)
	}
	if res[0].IsError {
		t.Fatalf("%s: %s", name, res[0].Content)
	}
	return res[0].Content
}

// The read tools compute their facts from the replayed store.
func TestAgentReadTools(t *testing.T) {
	withEngine(t, nil, func(e *core.Engine) {
		p := &scripted{}
		svc := chat.NewWith(e, p, "test", chatCfg(), nil)

		tl := runTool(t, svc, p, "timeline", `{"key":"src_ip:198.51.100.23","window_hours":168}`)
		if !strings.HasPrefix(tl, "<untrusted_log_data>") || !strings.Contains(tl, `"auth.fail":`) || !strings.Contains(tl, `"incidents":[{`) {
			t.Fatalf("timeline: %s", tl)
		}
		rel := runTool(t, svc, p, "related_keys", `{"key":"198.51.100.23","window_hours":168}`)
		if !strings.Contains(rel, `"users_tried":[{`) || !strings.Contains(rel, `"value":"root"`) || !strings.Contains(rel, `"prefix":"198.51.100.0/24"`) {
			t.Fatalf("related_keys: %s", rel)
		}
		ru := runTool(t, svc, p, "related_keys", `{"key":"user:root","window_hours":168}`)
		if !strings.Contains(ru, `"value":"198.51.100.23"`) {
			t.Fatalf("related_keys for a user: %s", ru)
		}
		hunt := runTool(t, svc, p, "retro_hunt", `{"kind":"path","value":"/wp-login.php","window_days":30}`)
		if !strings.Contains(hunt, `"sources":[{`) {
			t.Fatalf("retro_hunt path: %s", hunt)
		}
		stats := runTool(t, svc, p, "rule_stats", `{"rule":"ssh-bruteforce","window_days":30}`)
		var rs struct {
			Incidents int `json:"incidents"`
			Keys      int `json:"distinct_keys"`
		}
		if err := json.Unmarshal([]byte(stats), &rs); err != nil || rs.Incidents == 0 || rs.Keys == 0 {
			t.Fatalf("rule_stats: %s", stats)
		}
		incs, _ := e.Store().ListIncidents(context.Background(), "src_ip:198.51.100.23", time.Time{}, 1)
		ev := runTool(t, svc, p, "evidence", `{"id":"`+incs[0].ID+`"}`)
		if !strings.Contains(ev, `"failed_logins"`) {
			t.Fatalf("evidence: %s", ev)
		}
	})
}

type fakeSim struct{ fakeDrafts }

func (fakeSim) Simulate(context.Context, string, time.Duration) (*drafts.Result, error) {
	return &drafts.Result{}, nil
}

// simulate_rule and scores are offered only when their backing service is
// wired.
func TestAgentToolsAvailability(t *testing.T) {
	withEngine(t, nil, func(e *core.Engine) {
		svc := chat.NewWith(e, &scripted{}, "test", chatCfg(), nil)
		got := svc.Tools()
		if slices.Contains(got, "simulate_rule") || slices.Contains(got, "scores") || !slices.Contains(got, "timeline") {
			t.Fatalf("unwired: %v", got)
		}
		svc.SetDrafts(&fakeSim{})
		svc.SetScorer(func(context.Context, string) (string, error) { return `{"answers":[]}`, nil })
		got = svc.Tools()
		if !slices.Contains(got, "simulate_rule") || !slices.Contains(got, "scores") {
			t.Fatalf("wired: %v", got)
		}
	})
}

// No tool in a fully wired registry can reduce protection or reach outside
// warden: nothing unbans, allowlists, edits config or policy, loads or
// enables rules, runs commands or fetches URLs. The tools that create
// records are exactly the known ones, and all of them only propose.
func TestRegistryHasNoDangerousTools(t *testing.T) {
	withEngine(t, nil, func(e *core.Engine) {
		svc := chat.NewWith(e, &scripted{}, "test", chatCfg(), nil)
		svc.SetDrafts(&fakeSim{})
		svc.SetWatches(e)
		svc.SetScorer(func(context.Context, string) (string, error) { return "", nil })
		forbidden := []string{"unban", "allow", "never_touch", "whitelist", "config", "policy_set", "set_policy", "load", "enable",
			"disable", "delete", "remove", "revert", "exec", "command", "shell", "run_cmd", "fetch", "url", "http", "download", "promote"}
		for _, name := range svc.Tools() {
			for _, f := range forbidden {
				if strings.Contains(strings.ToLower(name), f) {
					t.Errorf("tool %q looks like it does %q", name, f)
				}
			}
		}
		writes := svc.WriteTools()
		slices.Sort(writes)
		if want := []string{"create_watch", "draft_rule", "propose_block"}; !slices.Equal(writes, want) {
			t.Errorf("tools that create records: %v, want %v", writes, want)
		}
	})
}
