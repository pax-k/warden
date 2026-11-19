// Package openaicompat implements the analyst against any server speaking the
// OpenAI-style /chat/completions API with function calling — typically a
// local model (Ollama, llama.cpp, vLLM) so logs never leave the machine.
package openaicompat

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/pax-k/warden/modules/analyst/internal/triage"
	"github.com/pax-k/warden/modules/internal/oaiwire"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("analyst.openaicompat", func() module.Module { return &Analyst{} })
	module.DeclareSends("analyst.openaicompat", module.SendsAttacker, "the configured base_url (incident evidence and the events the model asks for)")
}

type config struct {
	BaseURL   string        `yaml:"base_url"` // e.g. http://127.0.0.1:11434/v1
	Model     string        `yaml:"model"`
	APIKeyEnv string        `yaml:"api_key_env"`
	Timeout   time.Duration `yaml:"timeout"`
	// MaxTokens caps each answer (0: the server's default). Temperature, when
	// set, is sent as is; unset leaves the server's default.
	MaxTokens   int      `yaml:"max_tokens"`
	Temperature *float64 `yaml:"temperature"`
	MaxTurns    int      `yaml:"max_turns"` // tool-loop bound (default 8, at most 32)
}

// ErrRefused and ErrTruncated end an assessment without a result.
var (
	ErrRefused   = oaiwire.ErrRefused
	ErrTruncated = oaiwire.ErrTruncated
)

type Analyst struct {
	cfg    config
	turns  int
	client oaiwire.Client
	tools  []map[string]any
}

func (a *Analyst) Provision(_ context.Context, _ module.Deps, c module.Config) error {
	cfg := config{BaseURL: "http://127.0.0.1:11434/v1", Timeout: 5 * time.Minute}
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	if cfg.Model == "" {
		return errors.New("analyst.openaicompat: model is required")
	}
	if cfg.MaxTokens < 0 {
		return errors.New("analyst.openaicompat: max_tokens must not be negative")
	}
	if t := cfg.Temperature; t != nil && (*t < 0 || *t > 2) {
		return errors.New("analyst.openaicompat: temperature must be between 0 and 2")
	}
	turns, err := triage.Turns(cfg.MaxTurns)
	if err != nil {
		return fmt.Errorf("analyst.openaicompat: %w", err)
	}
	a.cfg, a.turns = cfg, turns
	a.client = oaiwire.Client{BaseURL: cfg.BaseURL, HTTP: &http.Client{Timeout: cfg.Timeout}}
	if cfg.APIKeyEnv != "" {
		a.client.Key = os.Getenv(cfg.APIKeyEnv)
	}
	tools := make([]oaiwire.Tool, len(triage.Tools))
	for i, t := range triage.Tools {
		tools[i] = oaiwire.Tool{Name: t.Name, Description: t.Description, Schema: t.Schema}
	}
	a.tools = oaiwire.Tools(tools)
	return nil
}

func (a *Analyst) request(msgs []oaiwire.Message, withTools bool) oaiwire.Request {
	r := oaiwire.Request{Model: a.cfg.Model, Messages: msgs, MaxTokens: a.cfg.MaxTokens, Temperature: a.cfg.Temperature}
	if withTools {
		r.Tools = a.tools
	}
	return r
}

func (a *Analyst) Assess(ctx context.Context, inc *model.Incident, tb module.Toolbox) (*model.Assessment, error) {
	msgs := []oaiwire.Message{{Role: "system", Content: triage.SystemPrompt}, {Role: "user", Content: triage.Prompt(ctx, tb, inc)}}
	var tokIn, tokOut int
	for turn := 0; turn < a.turns; turn++ {
		resp, err := a.client.Complete(ctx, a.request(msgs, true))
		tokIn, tokOut = tokIn+resp.TokensIn, tokOut+resp.TokensOut
		if err != nil {
			return nil, err
		}
		if resp.FinishReason == oaiwire.FinishLength {
			// A cut-off answer may hold a half-written tool call: stop
			// rather than act on it.
			return nil, ErrTruncated
		}
		m := resp.Message
		m.Role = "assistant"
		msgs = append(msgs, m)
		if len(m.ToolCalls) == 0 {
			msgs = append(msgs, oaiwire.Message{Role: "user", Content: "Call submit_assessment now with your final assessment."})
			continue
		}
		for _, tc := range m.ToolCalls {
			args := []byte(tc.Function.Arguments)
			if tc.Function.Name == triage.SubmitTool {
				as, err := triage.ParseAssessment(args)
				if err == nil {
					as.Model, as.ModelVersion = a.cfg.Model, resp.Model
					as.TokensIn, as.TokensOut = tokIn, tokOut
					return as, nil
				}
				msgs = append(msgs, oaiwire.Message{Role: "tool", ToolCallID: tc.ID, Content: "error: " + err.Error()})
				continue
			}
			out, err := triage.RunTool(ctx, tb, tc.Function.Name, args)
			if err != nil {
				out = "error: " + err.Error()
			}
			msgs = append(msgs, oaiwire.Message{Role: "tool", ToolCallID: tc.ID, Content: out})
		}
	}
	return nil, fmt.Errorf("no assessment after %d turns", a.turns)
}

func (a *Analyst) Summarize(ctx context.Context, fs []model.Finding) (string, error) {
	resp, err := a.client.Complete(ctx, a.request([]oaiwire.Message{{Role: "user", Content: triage.FindingsPrompt(fs)}}, false))
	if err != nil {
		return "", err
	}
	if resp.FinishReason == oaiwire.FinishLength {
		return "", ErrTruncated
	}
	return strings.TrimSpace(resp.Message.Content), nil
}
