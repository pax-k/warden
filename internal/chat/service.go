// Package chat is the dashboard's chat agent: a bounded tool loop over a
// module.Chat provider.
//
// The agent can read warden's state and create proposals. It cannot act:
// every proposal goes through the policy engine, which forces anything
// attributed to "chat:" to wait for the operator (see internal/policy).
package chat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/ledger"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

const (
	maxUserText        = 8000
	maxWritesPerPrompt = 3
	maxConversationLen = 400 // stored messages; start a new conversation beyond this
)

// Errors returned to API callers.
var (
	ErrBusy   = fmt.Errorf("%w: this conversation is already answering", core.ErrConflict)
	ErrBudget = fmt.Errorf("%w: the daily chat token budget is used up", core.ErrUnavailable)
	ErrInput  = errors.New("bad request")
)

// PageContext says what the operator is looking at. It is structured and
// validated; it never carries free text.
type PageContext struct {
	Route    string `json:"route"`
	EntityID string `json:"entity_id,omitempty"`
}

var (
	routes   = map[string]string{"live": "the live overview", "incidents": "the incident list", "incident": "incident", "actions": "approvals and bans", "events": "the event explorer", "posture": "the host audit findings", "rules": "the detection rules", "system": "the system page", "ip": "the page for address"}
	entityRE = regexp.MustCompile(`^[A-Za-z0-9:._-]{1,64}$`)
)

func (p *PageContext) valid() bool {
	if p == nil {
		return true
	}
	_, ok := routes[p.Route]
	return ok && (p.EntityID == "" || entityRE.MatchString(p.EntityID))
}

// note renders the context for the model.
func (p *PageContext) note() string {
	if p == nil {
		return ""
	}
	s := "The operator is currently looking at " + routes[p.Route]
	if p.EntityID != "" && (p.Route == "incident" || p.Route == "ip") {
		s += " " + p.EntityID
	}
	return s + "."
}

// Event is one item of the response stream sent to the browser.
type Event struct {
	Type      string          `json:"type"` // text | thinking | tool_start | tool_end | usage | done | error
	Text      string          `json:"text,omitempty"`
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	OK        *bool           `json:"ok,omitempty"`
	Summary   string          `json:"summary,omitempty"`
	Card      *Card           `json:"card,omitempty"`
	Stop      string          `json:"stop,omitempty"`
	Message   string          `json:"message,omitempty"`
	TokensIn  int             `json:"tokens_in,omitempty"`
	TokensOut int             `json:"tokens_out,omitempty"`
}

// Stored views (what the UI renders and history is rebuilt from).
type userView struct {
	Text    string       `json:"text"`
	Context *PageContext `json:"context,omitempty"`
}

type assistantView struct {
	Text     string                `json:"text"`
	Calls    []module.ChatToolCall `json:"calls,omitempty"`
	Stop     string                `json:"stop"`
	Provider string                `json:"provider"`
}

type toolResultView struct {
	CallID  string `json:"call_id"`
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	Summary string `json:"summary"`
	Card    *Card  `json:"card,omitempty"`
}

type toolView struct {
	Results []toolResultView `json:"results"`
}

// Service runs conversations.
type Service struct {
	e     *core.Engine
	p     module.Chat
	name  string
	cfg   config.Chat
	log   *slog.Logger
	tools []tool
	index map[string]*tool

	drafts  RuleDrafter
	watches WatchCreator
	scorer  Scorer

	mu   sync.Mutex
	busy map[string]context.CancelFunc // conversations with an answer in flight
}

// New provisions the configured chat module.
func New(ctx context.Context, e *core.Engine, cfg *config.Config, log *slog.Logger) (*Service, error) {
	deps := module.Deps{Log: log, Host: cfg.Host}
	p, err := core.Provision[module.Chat](ctx, cfg.Chat.ModuleSpec, deps)
	if err != nil {
		return nil, err
	}
	return NewWith(e, p, cfg.Chat.DisplayName(), cfg.Chat, log), nil
}

// NewWith builds a service over an already provisioned provider.
func NewWith(e *core.Engine, p module.Chat, name string, cfg config.Chat, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	s := &Service{e: e, p: p, name: name, cfg: cfg, log: log, busy: map[string]context.CancelFunc{}, index: map[string]*tool{}}
	s.tools = append(readTools(), proposeTools()...)
	s.tools = append(s.tools, extraTools()...)
	s.tools = append(s.tools, agentTools()...)
	s.reindex()
	return s
}

// chatTools lists the tools offered on this call: every registered tool
// that is available now. The model is not offered tools that could only fail.
func (s *Service) chatTools() []module.ChatTool {
	out := make([]module.ChatTool, 0, len(s.tools))
	for i := range s.tools {
		if s.tools[i].isAvailable(s) {
			out = append(out, s.tools[i].ChatTool)
		}
	}
	return out
}

// Tools lists the names of the tools offered now.
func (s *Service) Tools() []string {
	var out []string
	for _, t := range s.chatTools() {
		out = append(out, t.Name)
	}
	return out
}

// Budget reports tokens used today and the daily limit.
func (s *Service) Budget(ctx context.Context) (used, limit int, err error) {
	day := time.Now().UTC().Truncate(24 * time.Hour)
	used, err = s.e.Store().ChatTokensSince(ctx, day)
	return used, s.cfg.DailyTokenBudget, err
}

// Create starts an empty conversation.
func (s *Service) Create(ctx context.Context) (store.Conversation, error) {
	now := time.Now().UTC()
	c := store.Conversation{ID: model.NewID(now), Created: now, Updated: now}
	return c, s.e.Store().CreateConversation(ctx, c)
}

// history rebuilds provider messages from stored rows.
func (s *Service) history(rows []store.ChatRow) []module.ChatMessage {
	var out []module.ChatMessage
	answered := true // whether the last assistant tool calls have results
	var pending []module.ChatToolCall
	closeDangling := func() {
		if answered {
			return
		}
		// A turn was interrupted between the model asking for tools and the
		// results being stored. Every call needs a result for the history to
		// be valid, so answer them as interrupted. This is derived the same
		// way on every request, so the history stays append-only.
		m := module.ChatMessage{Role: module.ChatTools}
		for _, c := range pending {
			m.Results = append(m.Results, module.ChatToolResult{CallID: c.ID, Content: "interrupted before this tool ran", IsError: true})
		}
		out = append(out, m)
		answered = true
	}
	for _, r := range rows {
		switch r.Role {
		case module.ChatUser:
			closeDangling()
			var v userView
			_ = json.Unmarshal(r.View, &v)
			out = append(out, module.ChatMessage{Role: module.ChatUser, Text: v.Text, Context: v.Context.note()})
		case module.ChatAssistant:
			closeDangling()
			var v assistantView
			_ = json.Unmarshal(r.View, &v)
			out = append(out, module.ChatMessage{Role: module.ChatAssistant, Text: v.Text, Calls: v.Calls, Raw: r.Raw, Provider: v.Provider})
			if len(v.Calls) > 0 {
				answered, pending = false, v.Calls
			}
		case module.ChatTools:
			var res []module.ChatToolResult
			_ = json.Unmarshal(r.Raw, &res)
			out = append(out, module.ChatMessage{Role: module.ChatTools, Results: res})
			answered = true
		}
	}
	closeDangling()
	return out
}

func title(text string) string {
	t := strings.Join(strings.Fields(text), " ")
	if len(t) > 60 {
		t = t[:60] + "…"
	}
	return t
}

// Send appends the operator's message to a conversation and runs the agent
// until it answers, streaming progress through emit.
func (s *Service) Send(ctx context.Context, convID, text string, page *PageContext, emit func(Event)) error {
	text = strings.TrimSpace(text)
	switch {
	case text == "":
		return fmt.Errorf("%w: message is empty", ErrInput)
	case len(text) > maxUserText:
		return fmt.Errorf("%w: message is longer than %d characters", ErrInput, maxUserText)
	case !page.valid():
		return fmt.Errorf("%w: invalid page context", ErrInput)
	}
	st := s.e.Store()
	if _, err := st.GetConversation(ctx, convID); err != nil {
		return err
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	s.mu.Lock()
	if _, running := s.busy[convID]; running {
		s.mu.Unlock()
		return ErrBusy
	}
	s.busy[convID] = stop
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.busy, convID)
		s.mu.Unlock()
	}()

	if used, limit, err := s.Budget(ctx); err != nil {
		return err
	} else if limit > 0 && used >= limit {
		return ErrBudget
	}
	if err := s.e.Ledger().Allow(); err != nil {
		s.e.Metrics.Inc(`warden_llm_budget_exhausted_total{consumer="chat"}`)
		return fmt.Errorf("%w: %v", core.ErrUnavailable, err)
	}
	rows, err := st.ChatMessages(ctx, convID)
	if err != nil {
		return err
	}
	if len(rows) >= maxConversationLen {
		return fmt.Errorf("%w: this conversation is too long; start a new one", ErrInput)
	}

	// Writes outlive a cancelled request so the stored history is never left
	// half-written (a tool call without its result).
	wctx := context.WithoutCancel(ctx)
	uv, _ := json.Marshal(userView{Text: text, Context: page})
	if _, err := st.AppendChat(wctx, convID, store.ChatRow{Role: module.ChatUser, View: uv, Created: time.Now().UTC()}, title(text)); err != nil {
		return err
	}
	msgs := append(s.history(rows), module.ChatMessage{Role: module.ChatUser, Text: text, Context: page.note()})

	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	writes := 0
	for turn := 0; turn < s.cfg.MaxTurns; turn++ {
		resp, err := s.p.Turn(ctx, module.ChatRequest{System: SystemPrompt, Tools: s.chatTools(), Messages: msgs}, func(d module.ChatDelta) {
			if d.Text != "" {
				emit(Event{Type: "text", Text: d.Text})
			}
			if d.Thinking != "" {
				emit(Event{Type: "thinking", Text: d.Thinking})
			}
		})
		if err != nil {
			s.e.Metrics.Inc(`warden_chat_calls_total{ok="false"}`)
			return err
		}
		s.e.Metrics.Inc(`warden_chat_calls_total{ok="true"}`)
		s.e.Metrics.Add("warden_chat_tokens_total", uint64(resp.TokensIn+resp.TokensOut))
		s.e.ChargeLLM(ledger.Chat, resp.TokensIn+resp.TokensOut)

		av, _ := json.Marshal(assistantView{Text: resp.Text, Calls: resp.Calls, Stop: resp.Stop, Provider: s.name})
		if _, err := st.AppendChat(wctx, convID, store.ChatRow{Role: module.ChatAssistant, Raw: resp.Raw, View: av, Created: time.Now().UTC(),
			TokensIn: resp.TokensIn, TokensOut: resp.TokensOut}, ""); err != nil {
			return err
		}
		emit(Event{Type: "usage", TokensIn: resp.TokensIn, TokensOut: resp.TokensOut})
		msgs = append(msgs, module.ChatMessage{Role: module.ChatAssistant, Text: resp.Text, Calls: resp.Calls, Raw: resp.Raw, Provider: s.name})

		if resp.Stop != module.ChatStopToolUse || len(resp.Calls) == 0 {
			emit(Event{Type: "done", Stop: resp.Stop})
			return nil
		}

		results := make([]module.ChatToolResult, 0, len(resp.Calls))
		views := make([]toolResultView, 0, len(resp.Calls))
		for _, c := range resp.Calls {
			emit(Event{Type: "tool_start", ID: c.ID, Name: c.Name, Input: c.Input})
			res, err := s.runTool(wctx, c, &writes)
			ok := err == nil
			if err != nil {
				res = toolResult{Content: "error: " + err.Error(), Summary: err.Error()}
			}
			if len(res.Content) > maxToolBytes {
				res.Content = res.Content[:maxToolBytes] + "\n[truncated: narrow the query]"
			}
			results = append(results, module.ChatToolResult{CallID: c.ID, Content: res.Content, IsError: !ok})
			views = append(views, toolResultView{CallID: c.ID, Name: c.Name, OK: ok, Summary: res.Summary, Card: res.Card})
			emit(Event{Type: "tool_end", ID: c.ID, Name: c.Name, OK: &ok, Summary: res.Summary, Card: res.Card})
		}
		raw, _ := json.Marshal(results)
		tv, _ := json.Marshal(toolView{Results: views})
		if _, err := st.AppendChat(wctx, convID, store.ChatRow{Role: module.ChatTools, Raw: raw, View: tv, Created: time.Now().UTC()}, ""); err != nil {
			return err
		}
		msgs = append(msgs, module.ChatMessage{Role: module.ChatTools, Results: results})
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	emit(Event{Type: "done", Stop: "turn_limit"})
	return nil
}

// Cancel stops the answer in flight for a conversation, if there is one. The
// stored history stays valid: tool calls already requested still get results.
func (s *Service) Cancel(convID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	stop, ok := s.busy[convID]
	if ok {
		stop()
	}
	return ok
}

func (s *Service) runTool(ctx context.Context, c module.ChatToolCall, writes *int) (toolResult, error) {
	t, ok := s.index[c.Name]
	if !ok {
		return toolResult{}, fmt.Errorf("unknown tool %q", c.Name)
	}
	if !t.isAvailable(s) {
		return toolResult{}, fmt.Errorf("tool %q is not available on this daemon", c.Name)
	}
	if t.write && *writes >= maxWritesPerPrompt {
		return toolResult{}, fmt.Errorf("limit of %d proposals per request reached; ask the operator before proposing more", maxWritesPerPrompt)
	}
	tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res, err := t.run(tctx, s, c.Input)
	if t.write && err == nil {
		*writes++ // only calls that created a record use up the allowance
	}
	if err != nil && errors.Is(err, store.ErrNotFound) {
		err = errors.New("not found")
	}
	return res, err
}
