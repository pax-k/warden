package module

import (
	"context"
	"encoding/json"
)

// Chat is a conversational model with tool use, used by the dashboard's chat
// agent. The agent loop (which tools exist, what they may do, when to stop)
// lives in warden; a Chat module only performs single model calls.
type Chat interface {
	Module
	// Turn makes one model call over the whole conversation and streams
	// partial output through emit (which may be nil).
	Turn(ctx context.Context, req ChatRequest, emit func(ChatDelta)) (*ChatResponse, error)
}

// ChatTool describes one tool the model may call.
type ChatTool struct {
	Name        string
	Description string
	Schema      map[string]any // JSON Schema of the input object
}

// Chat message roles.
const (
	ChatUser      = "user"
	ChatAssistant = "assistant"
	ChatTools     = "tool" // results of the preceding assistant message's calls
)

// ChatMessage is one conversation entry.
type ChatMessage struct {
	Role string
	// Text is the user's message (role user).
	Text string
	// Context is a short operator-authored note attached to a user message
	// (what the user is looking at). It is never user- or log-controlled text.
	Context string
	// Raw is the provider's own representation of an assistant message, as
	// returned in ChatResponse.Raw. Providers replay it verbatim.
	Raw json.RawMessage
	// Provider names the module that produced Raw.
	Provider string
	// Calls are the assistant's tool calls (role assistant), for providers
	// that cannot use Raw.
	Calls []ChatToolCall
	// Results answer the previous assistant message's calls (role tool).
	Results []ChatToolResult
}

// ChatToolCall is a tool invocation requested by the model.
type ChatToolCall struct {
	ID    string          `json:"id"`
	Name  string          `json:"name"`
	Input json.RawMessage `json:"input"`
}

// ChatToolResult is warden's answer to a tool call.
type ChatToolResult struct {
	CallID  string `json:"call_id"`
	Content string `json:"content"`
	IsError bool   `json:"is_error,omitempty"`
}

// ChatRequest is one model call.
type ChatRequest struct {
	System   string
	Tools    []ChatTool
	Messages []ChatMessage
}

// ChatDelta is a piece of streamed output.
type ChatDelta struct {
	Text     string // visible answer text
	Thinking string // reasoning summary / progress note, if the provider exposes one
}

// Stop reasons.
const (
	ChatStopEnd       = "end"
	ChatStopToolUse   = "tool_use"
	ChatStopRefusal   = "refusal"
	ChatStopMaxTokens = "max_tokens"
)

// ChatResponse is the complete result of one model call.
type ChatResponse struct {
	Raw       json.RawMessage
	Text      string
	Calls     []ChatToolCall
	Stop      string
	TokensIn  int
	TokensOut int
}
