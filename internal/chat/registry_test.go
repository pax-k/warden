package chat_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/chat"
	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/ledger"
	"github.com/pax-k/warden/modules/chat/openaicompat"
	"github.com/pax-k/warden/pkg/module"
)

// Tools added from outside the package are offered only while available,
// and an unavailable tool the model calls anyway is refused.
func TestToolRegistry(t *testing.T) {
	withEngine(t, nil, func(e *core.Engine) {
		ctx := context.Background()
		on := false
		ran := 0
		p := &scripted{turns: []module.ChatResponse{
			{Stop: module.ChatStopToolUse, Calls: []module.ChatToolCall{{ID: "1", Name: "agent_scores", Input: json.RawMessage(`{}`)}}},
			{Stop: module.ChatStopEnd, Text: "done"},
		}}
		svc := chat.NewWith(e, p, "test", chatCfg(), nil)
		tool := chat.Tool{ChatTool: module.ChatTool{Name: "agent_scores", Description: "x", Schema: map[string]any{"type": "object"}},
			Available: func() bool { return on },
			Run: func(context.Context, json.RawMessage) (string, string, error) {
				ran++
				return "ok", "ok", nil
			}}
		if err := svc.AddTool(tool); err != nil {
			t.Fatal(err)
		}
		if err := svc.AddTool(tool); err == nil {
			t.Fatal("a duplicate name was accepted")
		}
		if slices.Contains(svc.Tools(), "agent_scores") || !slices.Contains(svc.Tools(), "query_events") {
			t.Fatalf("unavailable tool listed: %v", svc.Tools())
		}
		conv, _ := svc.Create(ctx)
		var evs []chat.Event
		if err := svc.Send(ctx, conv.ID, "scores?", nil, collect(&evs)); err != nil {
			t.Fatal(err)
		}
		if ran != 0 {
			t.Fatal("an unavailable tool ran")
		}
		var refused bool
		for _, ev := range evs {
			if ev.Type == "tool_end" && ev.OK != nil && !*ev.OK && strings.Contains(ev.Summary, "not available") {
				refused = true
			}
		}
		if !refused {
			t.Fatalf("the call was not refused: %+v", evs)
		}
		on = true
		if !slices.Contains(svc.Tools(), "agent_scores") {
			t.Fatalf("available tool not listed: %v", svc.Tools())
		}
	})
}

// Chat tokens go to the shared ledger, and once llm.daily_tokens is used up
// chat refuses new messages.
func TestChatChargesTheLedger(t *testing.T) {
	withEngine(t, func(c *config.Config) { c.LLM.DailyTokens = 100 }, func(e *core.Engine) {
		ctx := context.Background()
		p := &scripted{turns: []module.ChatResponse{{Stop: module.ChatStopEnd, Text: "ok"}}} // 120 tokens a turn
		svc := chat.NewWith(e, p, "test", chatCfg(), nil)
		conv, _ := svc.Create(ctx)
		before, _ := e.Ledger().Used()
		if err := svc.Send(ctx, conv.ID, "hi", nil, func(chat.Event) {}); err != nil {
			t.Fatal(err)
		}
		if total, by := e.Ledger().Used(); total-before != 120 || by[ledger.Chat] < 120 {
			t.Fatalf("ledger %d %v", total, by)
		}
		err := svc.Send(ctx, conv.ID, "again", nil, func(chat.Event) {})
		if err == nil || !strings.Contains(err.Error(), "llm.daily_tokens") {
			t.Fatalf("over the shared cap: %v", err)
		}
	})
}

// The G4 proof at the service level: chat.openaicompat answers a question
// with a tool call against a fake OpenAI-compatible server serving the
// module's fixtures.
func TestOpenAICompatChat(t *testing.T) {
	dir, err := filepath.Abs("../../modules/chat/openaicompat/testdata") // withEngine changes the directory
	if err != nil {
		t.Fatal(err)
	}
	fixtures := []string{"turn1_tool_call.json", "turn2_answer.json"}
	var n int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := os.ReadFile(filepath.Join(dir, fixtures[min(n, 1)]))
		if err != nil {
			t.Error(err)
		}
		n++
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	var node yaml.Node
	_ = yaml.Unmarshal([]byte("base_url: "+srv.URL+"/v1\nmodel: qwen3:14b\n"), &node)
	p := &openaicompat.Chat{}
	if err := p.Provision(context.Background(), module.Deps{}, node.Content[0]); err != nil {
		t.Fatal(err)
	}
	withEngine(t, nil, func(e *core.Engine) {
		ctx := context.Background()
		svc := chat.NewWith(e, p, "chat.openaicompat", chatCfg(), nil)
		conv, _ := svc.Create(ctx)
		var evs []chat.Event
		if err := svc.Send(ctx, conv.ID, "What is open right now?", nil, collect(&evs)); err != nil {
			t.Fatal(err)
		}
		var tool, answer bool
		for _, ev := range evs {
			tool = tool || (ev.Type == "tool_end" && ev.Name == "list_incidents" && ev.OK != nil && *ev.OK)
			answer = answer || (ev.Type == "text" && strings.Contains(ev.Text, "198.51.100.7"))
		}
		if !tool || !answer || n != 2 {
			t.Fatalf("tool %v answer %v calls %d: %+v", tool, answer, n, evs)
		}
	})
}
