package openaicompat

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/module"
)

// fakeServer answers each call with the next fixture and records requests.
func fakeServer(t *testing.T, fixtures ...string) (*httptest.Server, *[]map[string]any) {
	t.Helper()
	var reqs []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer test-key" {
			t.Errorf("request %s auth %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		reqs = append(reqs, req)
		f := fixtures[min(len(reqs)-1, len(fixtures)-1)]
		if strings.HasPrefix(f, "{") {
			_, _ = w.Write([]byte(f))
			return
		}
		b, err := os.ReadFile("testdata/" + f)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv, &reqs
}

func provision(t *testing.T, url string) *Chat {
	t.Helper()
	t.Setenv("WARDEN_TEST_OAI_KEY", "test-key")
	var n yaml.Node
	_ = yaml.Unmarshal([]byte("base_url: "+url+"/v1\nmodel: qwen3:14b\napi_key_env: WARDEN_TEST_OAI_KEY\nmax_tokens: 4096\n"), &n)
	c := &Chat{}
	if err := c.Provision(context.Background(), module.Deps{Name: "chat.openaicompat"}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	return c
}

var tools = []module.ChatTool{{Name: "list_incidents", Description: "Recent incidents.", Schema: map[string]any{"type": "object", "properties": map[string]any{"limit": map[string]any{"type": "integer"}}}}}

// A question answered with a tool call, then a text answer, as the chat
// service drives it.
func TestTurnWithToolCall(t *testing.T) {
	srv, reqs := fakeServer(t, "turn1_tool_call.json", "turn2_answer.json")
	c := provision(t, srv.URL)
	msgs := []module.ChatMessage{{Role: module.ChatUser, Text: "What is open right now?", Context: "Viewing the incidents page."}}
	r1, err := c.Turn(context.Background(), module.ChatRequest{System: "sys", Tools: tools, Messages: msgs}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r1.Stop != module.ChatStopToolUse || len(r1.Calls) != 1 || r1.Calls[0].Name != "list_incidents" || string(r1.Calls[0].Input) != `{"limit":5}` || r1.TokensIn != 1830 || r1.TokensOut != 24 {
		t.Fatalf("turn 1: %+v", r1)
	}
	msgs = append(msgs, module.ChatMessage{Role: module.ChatAssistant, Calls: r1.Calls},
		module.ChatMessage{Role: module.ChatTools, Results: []module.ChatToolResult{{CallID: "call_0", Content: `[{"id":"i1"}]`}}})
	var streamed string
	r2, err := c.Turn(context.Background(), module.ChatRequest{System: "sys", Tools: tools, Messages: msgs}, func(d module.ChatDelta) { streamed += d.Text })
	if err != nil {
		t.Fatal(err)
	}
	if r2.Stop != module.ChatStopEnd || !strings.Contains(r2.Text, "198.51.100.7") || streamed != r2.Text {
		t.Fatalf("turn 2: %+v (streamed %q)", r2, streamed)
	}
	// The second request carried the whole history in the API's form.
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode((*reqs)[1]["messages"])
	got := []byte(buf.String())
	if strings.Count(string(got), `"role":"system"`) != 1 {
		t.Errorf("only the first message may be a system message:\n%s", got)
	}
	for _, want := range []string{`{"content":"sys","role":"system"}`, `<page_context>\nViewing the incidents page.\n</page_context>","role":"user"}`,
		`"name":"list_incidents"},"id":"call_0","type":"function"`, `{"content":"[{\"id\":\"i1\"}]","role":"tool","tool_call_id":"call_0"}`} {
		if !strings.Contains(string(got), want) {
			t.Errorf("history lacks %s:\n%s", want, got)
		}
	}
	if (*reqs)[0]["max_tokens"] != float64(4096) || (*reqs)[0]["tools"] == nil {
		t.Errorf("request: %v", (*reqs)[0])
	}
}

func TestTurnStops(t *testing.T) {
	for _, tc := range []struct {
		name, body, stop string
		calls            int
	}{
		{"cut off", `{"model":"m","choices":[{"message":{"role":"assistant","tool_calls":[{"id":"x","type":"function","function":{"name":"list_incidents","arguments":"{\"li"}}]},"finish_reason":"length"}]}`, module.ChatStopMaxTokens, 0},
		{"refusal", `{"model":"m","choices":[{"message":{"role":"assistant","refusal":"no"},"finish_reason":"stop"}]}`, module.ChatStopRefusal, 0},
		{"filter", `{"model":"m","choices":[{"message":{"role":"assistant"},"finish_reason":"content_filter"}]}`, module.ChatStopRefusal, 0},
		{"bad arguments", `{"model":"m","choices":[{"message":{"role":"assistant","tool_calls":[{"id":"x","type":"function","function":{"name":"list_incidents","arguments":"not json"}}]},"finish_reason":"tool_calls"}]}`, module.ChatStopToolUse, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := fakeServer(t, tc.body)
			r, err := provision(t, srv.URL).Turn(context.Background(), module.ChatRequest{System: "s", Messages: []module.ChatMessage{{Role: module.ChatUser, Text: "hi"}}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if r.Stop != tc.stop || len(r.Calls) != tc.calls {
				t.Fatalf("%+v", r)
			}
			for _, c := range r.Calls {
				if !json.Valid(c.Input) {
					t.Fatalf("call input is not JSON: %s", c.Input)
				}
			}
		})
	}
}
