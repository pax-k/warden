// Package openaicompat implements the chat provider against any server
// speaking the OpenAI-style /chat/completions API with function calling, so
// the dashboard chat (and later the agent) can run on a local model. It makes
// single model calls; warden's chat service owns the tool loop and decides
// what the tools may do. History is rebuilt from warden's neutral form
// (Text, Calls, Results), so a conversation can move between providers.
package openaicompat

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/pax-k/warden/modules/internal/oaiwire"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("chat.openaicompat", func() module.Module { return &Chat{} })
	module.DeclareSends("chat.openaicompat", module.SendsHost, "the configured base_url (what the operator asks, and the warden state the agent reads)")
}

type config struct {
	BaseURL   string        `yaml:"base_url"` // e.g. http://127.0.0.1:11434/v1
	Model     string        `yaml:"model"`
	APIKeyEnv string        `yaml:"api_key_env"`
	Timeout   time.Duration `yaml:"timeout"`
	// MaxTokens caps each answer (0: the server's default). Temperature,
	// when set, is sent as is.
	MaxTokens   int      `yaml:"max_tokens"`
	Temperature *float64 `yaml:"temperature"`
}

// Chat is the OpenAI-compatible chat provider.
type Chat struct {
	cfg    config
	client oaiwire.Client
}

func (c *Chat) Provision(_ context.Context, _ module.Deps, mc module.Config) error {
	cfg := config{BaseURL: "http://127.0.0.1:11434/v1", Timeout: 5 * time.Minute}
	if err := mc.Decode(&cfg); err != nil {
		return err
	}
	if cfg.Model == "" {
		return errors.New("chat.openaicompat: model is required")
	}
	if cfg.MaxTokens < 0 {
		return errors.New("chat.openaicompat: max_tokens must not be negative")
	}
	if t := cfg.Temperature; t != nil && (*t < 0 || *t > 2) {
		return errors.New("chat.openaicompat: temperature must be between 0 and 2")
	}
	c.cfg = cfg
	c.client = oaiwire.Client{BaseURL: cfg.BaseURL, HTTP: &http.Client{Timeout: cfg.Timeout}}
	if cfg.APIKeyEnv != "" {
		c.client.Key = os.Getenv(cfg.APIKeyEnv)
	}
	return nil
}

// messages converts warden's history to API messages.
func messages(system string, in []module.ChatMessage) []oaiwire.Message {
	out := []oaiwire.Message{{Role: "system", Content: system}}
	for _, m := range in {
		switch m.Role {
		case module.ChatUser:
			text := m.Text
			if m.Context != "" {
				// An operator-authored note on what the operator is looking
				// at. It goes in the user turn, fenced off: many chat
				// templates (Mistral-family on vLLM, for one) reject a system
				// message after the first.
				text += "\n\n<page_context>\n" + m.Context + "\n</page_context>"
			}
			out = append(out, oaiwire.Message{Role: "user", Content: text})
		case module.ChatAssistant:
			am := oaiwire.Message{Role: "assistant", Content: m.Text}
			for _, call := range m.Calls {
				tc := oaiwire.ToolCall{ID: call.ID, Type: "function"}
				tc.Function.Name, tc.Function.Arguments = call.Name, string(call.Input)
				am.ToolCalls = append(am.ToolCalls, tc)
			}
			if am.Content == "" && len(am.ToolCalls) == 0 {
				continue
			}
			out = append(out, am)
		case module.ChatTools:
			for _, r := range m.Results {
				content := r.Content
				if r.IsError {
					content = "error: " + content
				}
				out = append(out, oaiwire.Message{Role: "tool", ToolCallID: r.CallID, Content: content})
			}
		}
	}
	return out
}

// Turn implements module.Chat. The answer is not streamed: emit gets the
// whole text once.
func (c *Chat) Turn(ctx context.Context, req module.ChatRequest, emit func(module.ChatDelta)) (*module.ChatResponse, error) {
	tools := make([]oaiwire.Tool, len(req.Tools))
	for i, t := range req.Tools {
		tools[i] = oaiwire.Tool{Name: t.Name, Description: t.Description, Schema: t.Schema}
	}
	r := oaiwire.Request{Model: c.cfg.Model, Messages: messages(req.System, req.Messages), Tools: oaiwire.Tools(tools),
		MaxTokens: c.cfg.MaxTokens, Temperature: c.cfg.Temperature}
	ans, err := c.client.Complete(ctx, r)
	resp := &module.ChatResponse{TokensIn: ans.TokensIn, TokensOut: ans.TokensOut}
	switch {
	case errors.Is(err, oaiwire.ErrRefused):
		resp.Stop, resp.Text = module.ChatStopRefusal, "The model declined to answer this request."
		return resp, nil
	case err != nil:
		return nil, err
	}
	resp.Text = ans.Message.Content
	for _, tc := range ans.Message.ToolCalls {
		input := json.RawMessage(tc.Function.Arguments)
		if !json.Valid(input) {
			// Some servers send broken JSON; the tool then reports a bad
			// input to the model instead of the history becoming invalid.
			input, _ = json.Marshal(map[string]string{"invalid_arguments": tc.Function.Arguments})
		}
		resp.Calls = append(resp.Calls, module.ChatToolCall{ID: tc.ID, Name: tc.Function.Name, Input: input})
	}
	switch {
	case ans.FinishReason == oaiwire.FinishLength:
		// A cut-off answer may hold half a tool call: never run it.
		resp.Stop, resp.Calls = module.ChatStopMaxTokens, nil
	case len(resp.Calls) > 0:
		resp.Stop = module.ChatStopToolUse
	default:
		resp.Stop = module.ChatStopEnd
	}
	if emit != nil && resp.Text != "" {
		emit(module.ChatDelta{Text: resp.Text})
	}
	return resp, nil
}
