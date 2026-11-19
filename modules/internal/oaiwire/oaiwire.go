// Package oaiwire speaks the OpenAI-style /chat/completions API with
// function calling, for analyst.openaicompat and chat.openaicompat: local
// models (Ollama, llama.cpp, vLLM) and hosted services that copy the API.
package oaiwire

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Finish reasons the callers act on.
const (
	FinishStop      = "stop"
	FinishToolCalls = "tool_calls"
	FinishLength    = "length"
	FinishFilter    = "content_filter"
)

// ErrTruncated: the answer hit max_tokens. ErrRefused: the model refused,
// or the server's content filter stopped it.
var (
	ErrTruncated = errors.New("the model's answer was cut off at max_tokens")
	ErrRefused   = errors.New("model refused the request")
)

// maxBody bounds a response read from the server.
const maxBody = 8 << 20

// ToolCall is a function call in an assistant message.
type ToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

// Message is one chat message.
type Message struct {
	Role       string     `json:"role"`
	Content    string     `json:"content"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
	// Refusal is set by servers that report refusals separately.
	Refusal string `json:"refusal,omitempty"`
}

// Request is one completion request.
type Request struct {
	Model       string           `json:"model"`
	Messages    []Message        `json:"messages"`
	Tools       []map[string]any `json:"tools,omitempty"`
	MaxTokens   int              `json:"max_tokens,omitempty"`
	Temperature *float64         `json:"temperature,omitempty"`
}

// Response is the first choice of a completion.
type Response struct {
	Model        string // the model the server says answered
	Message      Message
	FinishReason string
	TokensIn     int
	TokensOut    int
}

// Client posts to one server.
type Client struct {
	BaseURL string // e.g. http://127.0.0.1:11434/v1
	Key     string // sent as a bearer token when set
	HTTP    *http.Client
}

// Complete sends req and returns the first choice. A refusal or a filtered
// answer is returned with ErrRefused; a cut-off one is returned as is (the
// caller decides), with FinishReason "length".
func (c Client) Complete(ctx context.Context, req Request) (Response, error) {
	b, err := json.Marshal(req)
	if err != nil {
		return Response{}, err
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.BaseURL, "/")+"/chat/completions", bytes.NewReader(b))
	if err != nil {
		return Response{}, err
	}
	hr.Header.Set("Content-Type", "application/json")
	if c.Key != "" {
		hr.Header.Set("Authorization", "Bearer "+c.Key)
	}
	resp, err := c.HTTP.Do(hr)
	if err != nil {
		return Response{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if resp.StatusCode >= 300 {
		return Response{}, fmt.Errorf("chat completions: %s: %s", resp.Status, truncate(string(raw), 300))
	}
	var out struct {
		Model   string `json:"model"`
		Choices []struct {
			Message      Message `json:"message"`
			FinishReason string  `json:"finish_reason"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return Response{}, err
	}
	if len(out.Choices) == 0 {
		return Response{}, errors.New("chat completions: no choices")
	}
	ch := out.Choices[0]
	r := Response{Model: out.Model, Message: ch.Message, FinishReason: ch.FinishReason,
		TokensIn: out.Usage.PromptTokens, TokensOut: out.Usage.CompletionTokens}
	if ch.Message.Refusal != "" || ch.FinishReason == FinishFilter {
		return r, ErrRefused
	}
	return r, nil
}

// Tool is a provider-neutral tool definition.
type Tool struct {
	Name        string
	Description string
	Schema      map[string]any
}

// Tools converts tools to the API's function definitions.
func Tools(in []Tool) []map[string]any {
	out := make([]map[string]any, 0, len(in))
	for _, t := range in {
		out = append(out, map[string]any{"type": "function", "function": map[string]any{
			"name": t.Name, "description": t.Description, "parameters": t.Schema,
		}})
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
