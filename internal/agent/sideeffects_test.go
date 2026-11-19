package agent_test

import (
	"context"
	"encoding/json"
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
	"github.com/pax-k/warden/modules/chat/offline"
	"github.com/pax-k/warden/pkg/model"

	_ "github.com/pax-k/warden/modules/auditor/sshd"
)

func tool(t *testing.T, tools []chat.Tool, name string) chat.Tool {
	t.Helper()
	for _, x := range tools {
		if x.Name == name {
			return x
		}
	}
	t.Fatalf("no tool %s", name)
	return chat.Tool{}
}

func call(t *testing.T, x chat.Tool, input string) error {
	t.Helper()
	_, _, err := x.Run(context.Background(), json.RawMessage(input))
	return err
}

// Follow-ups: 10 minutes to 24 hours, at most 3 per case, depth 2. Audits:
// each auditor once an hour. urgent_per_day caps the notifications.
func TestSideEffectCaps(t *testing.T) {
	withEngine(t, func(e *core.Engine) {
		ctx := context.Background()
		a := offlineAgent(t, e)
		tools, state := a.SideEffects("case-1", 0)
		fu := tool(t, tools, "schedule_followup")
		if call(t, fu, `{"after_minutes":5,"reason":"x"}`) == nil || call(t, fu, `{"after_minutes":2000,"reason":"x"}`) == nil {
			t.Fatal("follow-up bounds not enforced")
		}
		for i := range 3 {
			if err := call(t, fu, `{"after_minutes":30,"reason":"look again"}`); err != nil {
				t.Fatalf("follow-up %d: %v", i, err)
			}
		}
		if call(t, fu, `{"after_minutes":30,"reason":"a fourth"}`) == nil {
			t.Fatal("a fourth follow-up on one case was accepted")
		}
		deep, _ := a.SideEffects("case-2", 2)
		if call(t, tool(t, deep, "schedule_followup"), `{"after_minutes":30,"reason":"x"}`) == nil {
			t.Fatal("a follow-up past depth 2 was accepted")
		}
		due, _ := e.Store().DueFollowups(ctx, e.Now().Add(time.Hour), 0)
		if len(due) != 3 || due[0].Depth != 1 {
			t.Fatalf("stored follow-ups %+v", due)
		}

		if err := call(t, tool(t, tools, "add_note"), `{"text":"checked the account"}`); err != nil {
			t.Fatal(err)
		}
		if err := call(t, tool(t, tools, "raise"), `{"reason":"likely guessed password"}`); err != nil {
			t.Fatal(err)
		}
		if notes, urgent := state(); !urgent || len(notes) != 4 { // 3 follow-up notes + 1
			t.Fatalf("state: %v %v", notes, urgent)
		}
		if call(t, tool(t, tools, "run_audit"), `{"auditor":"auditor.nope"}`) == nil {
			t.Fatal("unknown auditor accepted")
		}

		// urgent_per_day (5 by default; 1 here).
		cfgOne := agentCfg()
		cfgOne.UrgentPerDay = 1
		cfgOne.Module = "chat.offline"
		one := agent.New(ctx, e, cfgOne, chat.NewWith(e, &offline.Chat{}, "chat.offline", config.Chat{MaxTurns: 6, Timeout: time.Minute}, nil), "", nil)
		for range 2 {
			it := store.AgentItem{Title: "x"}
			one.Finish(ctx, &it, true, nil)
			if it.Priority != "urgent" {
				t.Fatal("raise did not make the item urgent")
			}
		}
		if e.Metrics.Get("warden_agent_urgent_sent_total") != 1 || e.Metrics.Get("warden_agent_urgent_suppressed_total") != 1 {
			t.Fatalf("urgent sent %d, suppressed %d", e.Metrics.Get("warden_agent_urgent_sent_total"), e.Metrics.Get("warden_agent_urgent_suppressed_total"))
		}
	})
}

// The A2b proof: replaying a successful login right after failed ones starts
// the Compromise follow-up through the agent's signal hook. It leaves an
// urgent item, a watch on the account and a fresh sshd audit.
func TestCompromiseFromReplayedLogin(t *testing.T) {
	sshdCfg, _ := filepath.Abs("../../modules/auditor/sshd/testdata/sshd_config")
	t.Chdir("../..")
	cfg, err := config.Load("testdata/replay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var n yaml.Node
	_ = yaml.Unmarshal([]byte("path: "+sshdCfg), &n)
	cfg.Auditors = append(cfg.Auditors, config.ModuleSpec{Module: "auditor.sshd", Config: *n.Content[0]})
	var a *agent.Agent
	var got store.AgentItem
	_, err = replay.Run(context.Background(), cfg, []replay.Input{{Path: "testdata/auth.log"}},
		replay.Options{Now: time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC),
			Before: func(ctx context.Context, e *core.Engine) error {
				a = offlineAgent(t, e)
				a.Start(ctx)
				return nil
			},
			After: func(ctx context.Context, e *core.Engine) error {
				incs, _ := e.Store().ListIncidents(ctx, "src_ip:10.0.0.5", time.Time{}, 1)
				if len(incs) != 1 {
					t.Fatalf("no incident for the login after failures: %v", incs)
				}
				for range 100 {
					if it, err := e.Store().ItemFor(ctx, agent.JobCompromise, incs[0].ID); err == nil {
						got = it
						break
					}
					time.Sleep(50 * time.Millisecond)
				}
				// A later signal of the same incident does not open a second case.
				again, err := a.RunNowTrigger(ctx, agent.JobCompromise, incs[0].ID, "signal:ssh-login-after-failures")
				if err == nil || again.Status != store.RunSkipped {
					t.Errorf("second compromise run: %+v %v", again, err)
				}
				ws, _ := e.Store().ListWatches(ctx)
				var watched bool
				for _, w := range ws {
					watched = watched || (w.Tag == "agent" && w.Query.User == "pax" && w.Query.Kind == model.KindAuthOK && w.Expires != nil)
				}
				if !watched {
					t.Errorf("no agent watch on the account: %+v", ws)
				}
				return nil
			}})
	if err != nil {
		t.Fatal(err)
	}
	if got.ID == "" || got.Priority != "urgent" || !strings.Contains(got.Title, "pax") ||
		!strings.Contains(got.Body, "sshd audit (auditor.sshd) run now") || !strings.Contains(got.Body, "Steps:") {
		t.Fatalf("compromise item %+v", got)
	}
}
