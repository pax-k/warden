package anthropic

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/module"
)

func sse(w http.ResponseWriter, events ...map[string]any) {
	w.Header().Set("Content-Type", "text/event-stream")
	for _, ev := range events {
		b, _ := json.Marshal(ev)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev["type"], b)
	}
}

var toolTurn = []map[string]any{
	{"type": "message_start", "message": map[string]any{"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
		"content": []any{}, "stop_reason": nil, "stop_sequence": nil,
		"usage": map[string]any{"input_tokens": 10, "output_tokens": 1, "cache_creation_input_tokens": 900, "cache_read_input_tokens": 0}}},
	{"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "thinking", "thinking": "", "signature": ""}},
	{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "thinking_delta", "thinking": "Checking recent incidents."}},
	{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "signature_delta", "signature": "sig123"}},
	{"type": "content_block_stop", "index": 0},
	{"type": "content_block_start", "index": 1, "content_block": map[string]any{"type": "text", "text": ""}},
	{"type": "content_block_delta", "index": 1, "delta": map[string]any{"type": "text_delta", "text": "Let me "}},
	{"type": "content_block_delta", "index": 1, "delta": map[string]any{"type": "text_delta", "text": "look."}},
	{"type": "content_block_stop", "index": 1},
	{"type": "content_block_start", "index": 2, "content_block": map[string]any{"type": "tool_use", "id": "toolu_1", "name": "list_incidents", "input": map[string]any{}}},
	{"type": "content_block_delta", "index": 2, "delta": map[string]any{"type": "input_json_delta", "partial_json": `{"limit"`}},
	{"type": "content_block_delta", "index": 2, "delta": map[string]any{"type": "input_json_delta", "partial_json": `: 5}`}},
	{"type": "content_block_stop", "index": 2},
	{"type": "message_delta", "delta": map[string]any{"stop_reason": "tool_use", "stop_sequence": nil}, "usage": map[string]any{"output_tokens": 42}},
	{"type": "message_stop"},
}

var endTurn = []map[string]any{
	{"type": "message_start", "message": map[string]any{"id": "msg_2", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
		"content": []any{}, "stop_reason": nil, "stop_sequence": nil, "usage": map[string]any{"input_tokens": 5, "output_tokens": 1, "cache_read_input_tokens": 950}}},
	{"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "text", "text": ""}},
	{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": "One open incident."}},
	{"type": "content_block_stop", "index": 0},
	{"type": "message_delta", "delta": map[string]any{"stop_reason": "end_turn", "stop_sequence": nil}, "usage": map[string]any{"output_tokens": 7}},
	{"type": "message_stop"},
}

func newChat(t *testing.T, url string) *Chat {
	t.Helper()
	t.Setenv("ANTHROPIC_API_KEY", "test-key")
	var n yaml.Node
	_ = yaml.Unmarshal([]byte("base_url: "+url), &n)
	c := &Chat{}
	if err := c.Provision(context.Background(), module.Deps{Name: "chat.anthropic"}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTurnStreamsAndReplaysHistory(t *testing.T) {
	var bodies []map[string]any
	var betas []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body map[string]any
		if err := json.Unmarshal(b, &body); err != nil {
			t.Errorf("request body: %v", err)
		}
		bodies = append(bodies, body)
		betas = append(betas, r.Header.Get("anthropic-beta"))
		if len(bodies) == 1 {
			sse(w, toolTurn...)
		} else {
			sse(w, endTurn...)
		}
	}))
	defer srv.Close()
	c := newChat(t, srv.URL)

	tools := []module.ChatTool{
		{Name: "status", Description: "Status.", Schema: map[string]any{"type": "object", "properties": map[string]any{}, "required": []string{}}},
		{Name: "list_incidents", Description: "List.", Schema: map[string]any{"type": "object",
			"properties": map[string]any{"limit": map[string]any{"type": "integer"}}, "required": []string{}}},
	}
	history := []module.ChatMessage{{Role: module.ChatUser, Text: "what is open?", Context: "The operator is currently looking at the incident list."}}

	var text, thinking string
	resp, err := c.Turn(context.Background(), module.ChatRequest{System: "SYSTEM", Tools: tools, Messages: history}, func(d module.ChatDelta) {
		text += d.Text
		thinking += d.Thinking
	})
	if err != nil {
		t.Fatal(err)
	}
	if text != "Let me look." || thinking != "Checking recent incidents." || resp.Text != "Let me look." {
		t.Fatalf("streamed text=%q thinking=%q final=%q", text, thinking, resp.Text)
	}
	if resp.Stop != module.ChatStopToolUse || len(resp.Calls) != 1 || resp.Calls[0].ID != "toolu_1" || resp.Calls[0].Name != "list_incidents" {
		t.Fatalf("calls: %+v stop=%s", resp.Calls, resp.Stop)
	}
	var in struct{ Limit int }
	if err := json.Unmarshal(resp.Calls[0].Input, &in); err != nil || in.Limit != 5 {
		t.Fatalf("tool input %s: %v", resp.Calls[0].Input, err)
	}
	if resp.TokensIn != 910 || resp.TokensOut != 42 {
		t.Fatalf("usage: in=%d out=%d (cached input must be counted)", resp.TokensIn, resp.TokensOut)
	}

	// Request shape of the first call.
	b := bodies[0]
	if b["stream"] != true || b["model"] != "claude-opus-5-5" {
		t.Errorf("stream/model: %v %v", b["stream"], b["model"])
	}
	if th, _ := b["thinking"].(map[string]any); th["type"] != "adaptive" || th["display"] != "summarized" {
		t.Errorf("thinking config: %v", b["thinking"])
	}
	if oc, _ := b["output_config"].(map[string]any); oc["effort"] != "medium" {
		t.Errorf("output_config: %v", b["output_config"])
	}
	if b["cache_control"] == nil {
		t.Error("conversation cache breakpoint missing")
	}
	if b["fallbacks"] != "default" || !strings.Contains(betas[0], "server-side-fallback") {
		t.Errorf("fallbacks: %v beta=%q", b["fallbacks"], betas[0])
	}
	bt := b["tools"].([]any)
	if bt[0].(map[string]any)["cache_control"] != nil || bt[1].(map[string]any)["cache_control"] == nil {
		t.Error("exactly the last tool should carry the cache breakpoint")
	}
	msgs := b["messages"].([]any)
	if len(msgs) != 2 || msgs[0].(map[string]any)["role"] != "user" || msgs[1].(map[string]any)["role"] != "system" {
		t.Fatalf("page context should be a separate system message after the user turn: %v", msgs)
	}
	if s, _ := json.Marshal(msgs[0]); strings.Contains(string(s), "currently looking") {
		t.Error("operator context leaked into the user turn")
	}

	// Second call: the assistant message is replayed exactly, thinking included.
	history = append(history,
		module.ChatMessage{Role: module.ChatAssistant, Raw: resp.Raw, Provider: "chat.anthropic", Text: resp.Text, Calls: resp.Calls},
		module.ChatMessage{Role: module.ChatTools, Results: []module.ChatToolResult{{CallID: "toolu_1", Content: "<untrusted_log_data>\n{}\n</untrusted_log_data>"}}})
	resp2, err := c.Turn(context.Background(), module.ChatRequest{System: "SYSTEM", Tools: tools, Messages: history}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp2.Stop != module.ChatStopEnd || resp2.Text != "One open incident." {
		t.Fatalf("second turn: %+v", resp2)
	}
	msgs = bodies[1]["messages"].([]any)
	if len(msgs) != 4 {
		t.Fatalf("want user, system, assistant, tool results; got %d messages", len(msgs))
	}
	asst := msgs[2].(map[string]any)
	content := asst["content"].([]any)
	if asst["role"] != "assistant" || len(content) != 3 {
		t.Fatalf("assistant replay: %v", asst)
	}
	if th := content[0].(map[string]any); th["type"] != "thinking" || th["signature"] != "sig123" || th["thinking"] != "Checking recent incidents." {
		t.Errorf("thinking block must be replayed unchanged: %v", th)
	}
	if tu := content[2].(map[string]any); tu["type"] != "tool_use" || tu["id"] != "toolu_1" {
		t.Errorf("tool_use replay: %v", tu)
	}
	tr := msgs[3].(map[string]any)["content"].([]any)[0].(map[string]any)
	if tr["type"] != "tool_result" || tr["tool_use_id"] != "toolu_1" {
		t.Errorf("tool result: %v", tr)
	}
}

func TestForeignHistoryIsRebuilt(t *testing.T) {
	c := newChat(t, "http://127.0.0.1:1")
	msgs, err := c.messages([]module.ChatMessage{
		{Role: module.ChatUser, Text: "hi"},
		{Role: module.ChatAssistant, Provider: "chat.other", Raw: json.RawMessage(`{"not":"ours"}`), Text: "checking",
			Calls: []module.ChatToolCall{{ID: "x1", Name: "status", Input: json.RawMessage(`{}`)}}},
		{Role: module.ChatTools, Results: []module.ChatToolResult{{CallID: "x1", Content: "boom", IsError: true}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(msgs)
	for _, want := range []string{`"type":"tool_use"`, `"id":"x1"`, `"text":"checking"`, `"is_error":true`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("rebuilt history lacks %s: %s", want, b)
		}
	}
	if strings.Contains(string(b), "not") && strings.Contains(string(b), "ours") {
		t.Errorf("another provider's raw payload was sent: %s", b)
	}
}

func TestRefusalIsReported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sse(w,
			map[string]any{"type": "message_start", "message": map[string]any{"id": "m", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
				"content": []any{}, "usage": map[string]any{"input_tokens": 3, "output_tokens": 0}}},
			map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": "refusal"}, "usage": map[string]any{"output_tokens": 0}},
			map[string]any{"type": "message_stop"})
	}))
	defer srv.Close()
	c := newChat(t, srv.URL)
	resp, err := c.Turn(context.Background(), module.ChatRequest{System: "S", Messages: []module.ChatMessage{{Role: module.ChatUser, Text: "x"}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Stop != module.ChatStopRefusal || resp.Text == "" {
		t.Fatalf("refusal: %+v", resp)
	}
}
