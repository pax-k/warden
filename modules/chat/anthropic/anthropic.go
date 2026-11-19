// Package anthropic implements the chat provider with Claude via the official
// Go SDK. It makes single streamed model calls; warden's chat service owns the
// tool loop and decides what the tools may do.
package anthropic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	sdk "github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("chat.anthropic", func() module.Module { return &Chat{} })
	module.DeclareSends("chat.anthropic", module.SendsHost, "the Anthropic API (what the operator asks, and the warden state the agent reads)")
}

type config struct {
	Model     string `yaml:"model"`
	Effort    string `yaml:"effort"`      // low | medium | high | xhigh | max
	APIKeyEnv string `yaml:"api_key_env"` // default ANTHROPIC_API_KEY
	MaxTokens int64  `yaml:"max_tokens"`
	BaseURL   string `yaml:"base_url"`
	// Fallbacks re-serves a request the model declines on a fallback model
	// chosen by the API (server-side, beta). On by default: security logs
	// are full of attack strings, which safety classifiers can misread.
	Fallbacks *bool `yaml:"fallbacks"`
}

// Chat is the Claude chat provider.
type Chat struct {
	cfg    config
	name   string
	client sdk.Client
}

func (c *Chat) Provision(_ context.Context, deps module.Deps, mc module.Config) error {
	cfg := config{Model: "claude-opus-5-5", Effort: "medium", APIKeyEnv: "ANTHROPIC_API_KEY", MaxTokens: 32000}
	if err := mc.Decode(&cfg); err != nil {
		return err
	}
	switch cfg.Effort {
	case "low", "medium", "high", "xhigh", "max":
	default:
		return fmt.Errorf("chat.anthropic: invalid effort %q", cfg.Effort)
	}
	var opts []option.RequestOption
	if key := os.Getenv(cfg.APIKeyEnv); key != "" {
		opts = append(opts, option.WithAPIKey(key))
	}
	if cfg.BaseURL != "" {
		opts = append(opts, option.WithBaseURL(cfg.BaseURL))
	}
	c.cfg, c.name = cfg, deps.Name
	c.client = sdk.NewClient(opts...) // falls back to the SDK's normal credential resolution
	return nil
}

func (c *Chat) tools(in []module.ChatTool) []sdk.BetaToolUnionParam {
	out := make([]sdk.BetaToolUnionParam, 0, len(in))
	for i, t := range in {
		props, _ := t.Schema["properties"].(map[string]any)
		req, _ := t.Schema["required"].([]string)
		tp := sdk.BetaToolParam{
			Name:        t.Name,
			Description: sdk.String(t.Description),
			InputSchema: sdk.BetaToolInputSchemaParam{
				Properties:  props,
				Required:    req,
				ExtraFields: map[string]any{"additionalProperties": false},
			},
		}
		// Tools and system prompt are identical on every call: cache them
		// together with one breakpoint on the last tool.
		if i == len(in)-1 {
			tp.CacheControl = sdk.NewBetaCacheControlEphemeralParam()
		}
		out = append(out, sdk.BetaToolUnionParam{OfTool: &tp})
	}
	return out
}

// messages converts warden's history to API messages. Assistant messages this
// provider produced are replayed exactly as the API returned them, which keeps
// thinking blocks valid; history is only ever appended to.
func (c *Chat) messages(in []module.ChatMessage) ([]sdk.BetaMessageParam, error) {
	out := make([]sdk.BetaMessageParam, 0, len(in)+2)
	for _, m := range in {
		switch m.Role {
		case module.ChatUser:
			out = append(out, sdk.NewBetaUserMessage(sdk.NewBetaTextBlock(m.Text)))
			if m.Context != "" {
				// An operator-authored note, kept out of the user turn so it
				// cannot be confused with what the operator typed.
				out = append(out, sdk.NewBetaSystemMessage(sdk.BetaSystemMessageOutputConfigParam{},
					sdk.BetaSystemMessageParamContentUnion{OfText: &sdk.BetaTextBlockParam{Text: m.Context}}))
			}
		case module.ChatAssistant:
			if len(m.Raw) > 0 && m.Provider == c.name {
				var msg sdk.BetaMessage
				if err := json.Unmarshal(m.Raw, &msg); err != nil {
					return nil, fmt.Errorf("stored assistant message: %w", err)
				}
				out = append(out, msg.ToParam())
				continue
			}
			// Written by another provider: rebuild from the normalized form.
			var blocks []sdk.BetaContentBlockParamUnion
			if m.Text != "" {
				blocks = append(blocks, sdk.NewBetaTextBlock(m.Text))
			}
			for _, call := range m.Calls {
				var input any
				if err := json.Unmarshal(call.Input, &input); err != nil {
					input = map[string]any{}
				}
				blocks = append(blocks, sdk.NewBetaToolUseBlock(call.ID, input, call.Name))
			}
			if len(blocks) == 0 {
				continue
			}
			out = append(out, sdk.BetaMessageParam{OfAssistant: &sdk.BetaAssistantMessageParam{Content: blocks}})
		case module.ChatTools:
			blocks := make([]sdk.BetaContentBlockParamUnion, 0, len(m.Results))
			for _, r := range m.Results {
				blocks = append(blocks, sdk.NewBetaToolResultBlock(r.CallID, r.Content, r.IsError))
			}
			out = append(out, sdk.NewBetaUserMessage(blocks...))
		}
	}
	return out, nil
}

// Turn implements module.Chat.
func (c *Chat) Turn(ctx context.Context, req module.ChatRequest, emit func(module.ChatDelta)) (*module.ChatResponse, error) {
	msgs, err := c.messages(req.Messages)
	if err != nil {
		return nil, err
	}
	adaptive := sdk.BetaThinkingConfigAdaptiveParam{Display: sdk.BetaThinkingConfigAdaptiveDisplaySummarized}
	p := sdk.BetaMessageNewParams{
		Model:        sdk.Model(c.cfg.Model),
		MaxTokens:    c.cfg.MaxTokens,
		System:       []sdk.BetaTextBlockParam{{Text: req.System}},
		Tools:        c.tools(req.Tools),
		Messages:     msgs,
		Thinking:     sdk.BetaThinkingConfigParamUnion{OfAdaptive: &adaptive},
		OutputConfig: sdk.BetaOutputConfigParam{Effort: sdk.BetaOutputConfigEffort(c.cfg.Effort)},
		// Cache the growing conversation too, so each turn re-reads the prefix.
		CacheControl: sdk.NewBetaCacheControlEphemeralParam(),
	}
	if c.cfg.Fallbacks == nil || *c.cfg.Fallbacks {
		p.Betas = []sdk.AnthropicBeta{sdk.AnthropicBetaServerSideFallback2026_07_01}
		p.Fallbacks = sdk.BetaFallbacksParamOfDefault()
	}

	stream := c.client.Beta.Messages.NewStreaming(ctx, p)
	defer stream.Close()
	var msg sdk.BetaMessage
	for stream.Next() {
		ev := stream.Current()
		if err := msg.Accumulate(ev); err != nil {
			return nil, err
		}
		if emit == nil {
			continue
		}
		if d, ok := ev.AsAny().(sdk.BetaRawContentBlockDeltaEvent); ok {
			switch v := d.Delta.AsAny().(type) {
			case sdk.BetaTextDelta:
				emit(module.ChatDelta{Text: v.Text})
			case sdk.BetaThinkingDelta:
				emit(module.ChatDelta{Thinking: v.Thinking})
			}
		}
	}
	if err := stream.Err(); err != nil {
		return nil, err
	}

	resp := &module.ChatResponse{Raw: json.RawMessage(msg.RawJSON()),
		TokensIn:  int(msg.Usage.InputTokens + msg.Usage.CacheCreationInputTokens + msg.Usage.CacheReadInputTokens),
		TokensOut: int(msg.Usage.OutputTokens)}
	if len(resp.Raw) == 0 {
		// Accumulated messages have no raw JSON of their own; serialize the
		// accumulated value so it can be replayed.
		b, err := json.Marshal(msg)
		if err != nil {
			return nil, err
		}
		resp.Raw = b
	}
	for _, block := range msg.Content {
		switch b := block.AsAny().(type) {
		case sdk.BetaTextBlock:
			resp.Text += b.Text
		case sdk.BetaToolUseBlock:
			resp.Calls = append(resp.Calls, module.ChatToolCall{ID: b.ID, Name: b.Name, Input: json.RawMessage(b.JSON.Input.Raw())})
		}
	}
	switch msg.StopReason {
	case sdk.BetaStopReasonToolUse:
		resp.Stop = module.ChatStopToolUse
	case sdk.BetaStopReasonRefusal:
		resp.Stop = module.ChatStopRefusal
		if resp.Text == "" {
			resp.Text = "The model declined to answer this request."
		}
	case sdk.BetaStopReasonMaxTokens:
		resp.Stop = module.ChatStopMaxTokens
	case sdk.BetaStopReasonEndTurn, sdk.BetaStopReasonStopSequence:
		resp.Stop = module.ChatStopEnd
	default:
		return nil, errors.New("chat.anthropic: unexpected stop reason " + string(msg.StopReason))
	}
	return resp, nil
}
