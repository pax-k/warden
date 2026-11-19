package chat_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/pax-k/warden/internal/chat"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// A job sees only its allowlist and its own tools, its records carry the
// agent's name (so policy forces ask), and it ends once its contract is met.
func TestRunJob(t *testing.T) {
	withEngine(t, nil, func(e *core.Engine) {
		ctx := context.Background()
		p := &scripted{turns: []module.ChatResponse{
			{Stop: module.ChatStopToolUse, Calls: []module.ChatToolCall{
				call("1", "list_rules", `{}`), // not on the allowlist
				call("2", "propose_block", `{"target":"198.51.100.250","ttl_hours":2,"reason":"probing"}`),
			}},
			{Stop: module.ChatStopToolUse, Calls: []module.ChatToolCall{call("3", "submit", `{"ok":true}`)}},
			{Stop: module.ChatStopEnd, Text: "never reached"},
		}}
		svc := chat.NewWith(e, p, "agent", chatCfg(), nil)
		submitted := false
		res, err := svc.RunJob(ctx, chat.JobRequest{Actor: "agent:investigate", Consumer: "agent", System: "s", Prompt: "investigate",
			Allow: []string{"query_events", "propose_block"},
			Extra: []chat.Tool{{ChatTool: module.ChatTool{Name: "submit", Schema: map[string]any{"type": "object"}},
				Run: func(context.Context, json.RawMessage) (string, string, error) {
					submitted = true
					return "stored", "stored", nil
				}}},
			MaxTurns: 4, Done: func() bool { return submitted }})
		if err != nil {
			t.Fatal(err)
		}
		if res.Turns != 2 || len(res.Trace) != 3 || res.Trace[0].OK || !res.Trace[1].OK || !res.Trace[2].OK || res.TokensIn != 200 {
			t.Fatalf("result %+v", res)
		}
		p.mu.Lock()
		offered := map[string]bool{}
		for _, tl := range p.seen[0].Tools {
			offered[tl.Name] = true
		}
		p.mu.Unlock()
		if offered["list_rules"] || !offered["propose_block"] || !offered["submit"] || len(offered) != 3 {
			t.Fatalf("offered %v", offered)
		}
		rows, _ := e.Store().FindActions(ctx, store.ActionFilter{Target: "198.51.100.250"})
		if len(rows) != 1 || rows[0].Action.By != "agent:investigate" || rows[0].Action.Status != model.ActionPending {
			t.Fatalf("agent proposal %+v", rows)
		}
		if _, by := e.Ledger().Used(); by["agent"] != 240 {
			t.Fatalf("ledger %v", by)
		}
		if _, err := svc.RunJob(ctx, chat.JobRequest{Actor: "chat:x", Prompt: "p"}); err == nil {
			t.Fatal("a non-agent actor was accepted")
		}
		p2 := &scripted{turns: []module.ChatResponse{{Stop: module.ChatStopEnd, Text: "a"}, {Stop: module.ChatStopEnd, Text: "b"}}}
		_, err = chat.NewWith(e, p2, "agent", chatCfg(), nil).RunJob(ctx, chat.JobRequest{Actor: "agent:x", Prompt: "p", MaxTurns: 2, Done: func() bool { return false }})
		if !errors.Is(err, chat.ErrJobTurns) {
			t.Fatalf("turn cap: %v", err)
		}
	})
}
