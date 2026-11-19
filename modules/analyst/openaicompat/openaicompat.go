// Package openaicompat implements the analyst against any server speaking the
// OpenAI-style /chat/completions API with function calling — typically a
// local model (Ollama, llama.cpp, vLLM) so logs never leave the machine.
package openaicompat

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/pax-k/warden/modules/analyst/internal/triage"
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
}

type Analyst struct {
	cfg    config
	key    string
	client *http.Client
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
	a.cfg = cfg
	if cfg.APIKeyEnv != "" {
		a.key = os.Getenv(cfg.APIKeyEnv)
	}
	a.client = &http.Client{Timeout: cfg.Timeout}
	for _, t := range triage.Tools {
		a.tools = append(a.tools, map[string]any{"type": "function", "function": map[string]any{
			"name": t.Name, "description": t.Description, "parameters": t.Schema,
		}})
	}
	return nil
}

type toolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type message struct {
	Role       string     `json:"role"`
	Content    string     `json:"content"`
	ToolCalls  []toolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
}

// chat sends one request and returns the first choice and the model the
// server says answered it.
func (a *Analyst) chat(ctx context.Context, msgs []message, withTools bool) (message, string, error) {
	body := map[string]any{"model": a.cfg.Model, "messages": msgs}
	if withTools {
		body["tools"] = a.tools
	}
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(a.cfg.BaseURL, "/")+"/chat/completions", bytes.NewReader(b))
	if err != nil {
		return message{}, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if a.key != "" {
		req.Header.Set("Authorization", "Bearer "+a.key)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return message{}, "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode >= 300 {
		return message{}, "", fmt.Errorf("chat completions: %s: %s", resp.Status, truncate(string(raw), 300))
	}
	var out struct {
		Model   string `json:"model"`
		Choices []struct {
			Message message `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return message{}, "", err
	}
	if len(out.Choices) == 0 {
		return message{}, "", errors.New("chat completions: no choices")
	}
	return out.Choices[0].Message, out.Model, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (a *Analyst) Assess(ctx context.Context, inc *model.Incident, tb module.Toolbox) (*model.Assessment, error) {
	msgs := []message{{Role: "system", Content: triage.SystemPrompt}, {Role: "user", Content: triage.Prompt(ctx, tb, inc)}}
	for turn := 0; turn < triage.MaxTurns; turn++ {
		m, served, err := a.chat(ctx, msgs, true)
		if err != nil {
			return nil, err
		}
		m.Role = "assistant"
		msgs = append(msgs, m)
		if len(m.ToolCalls) == 0 {
			msgs = append(msgs, message{Role: "user", Content: "Call submit_assessment now with your final assessment."})
			continue
		}
		for _, tc := range m.ToolCalls {
			args := []byte(tc.Function.Arguments)
			if tc.Function.Name == triage.SubmitTool {
				as, err := triage.ParseAssessment(args)
				if err == nil {
					as.Model, as.ModelVersion = a.cfg.Model, served
					return as, nil
				}
				msgs = append(msgs, message{Role: "tool", ToolCallID: tc.ID, Content: "error: " + err.Error()})
				continue
			}
			out, err := triage.RunTool(ctx, tb, tc.Function.Name, args)
			if err != nil {
				out = "error: " + err.Error()
			}
			msgs = append(msgs, message{Role: "tool", ToolCallID: tc.ID, Content: out})
		}
	}
	return nil, fmt.Errorf("no assessment after %d turns", triage.MaxTurns)
}

func (a *Analyst) Summarize(ctx context.Context, fs []model.Finding) (string, error) {
	m, _, err := a.chat(ctx, []message{{Role: "user", Content: triage.FindingsPrompt(fs)}}, false)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(m.Content), nil
}
