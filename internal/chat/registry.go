package chat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/pax-k/warden/pkg/module"
)

// The chat tool registry. Kept out of tools.go, whose types the dashboard's
// generated types are built from.

// Tool is a chat tool added from outside this package (the agent, the
// scorer), through AddTool.
type Tool struct {
	module.ChatTool
	// Write marks a tool that creates records for the operator to approve;
	// those count against the per-message proposal cap.
	Write bool
	// Available reports whether the tool can work right now; nil means
	// always.
	Available func() bool
	// Run answers a call. content goes back to the model, summary is one
	// line for the UI.
	Run func(ctx context.Context, input json.RawMessage) (content, summary string, err error)
}

// AddTool adds a tool to the registry. Names are unique. Call it while
// setting the service up, before it serves requests: the registry is not
// locked.
func (s *Service) AddTool(t Tool) error {
	switch {
	case t.Name == "" || t.Run == nil:
		return errors.New("chat: a tool needs a name and a run function")
	case s.index[t.Name] != nil:
		return fmt.Errorf("chat: tool %q is already registered", t.Name)
	}
	tl := tool{ChatTool: t.ChatTool, write: t.Write, run: func(ctx context.Context, _ *Service, input json.RawMessage) (toolResult, error) {
		content, summary, err := t.Run(ctx, input)
		return toolResult{Content: content, Summary: summary}, err
	}}
	if t.Available != nil {
		tl.available = func(*Service) bool { return t.Available() }
	}
	s.tools = append(s.tools, tl)
	s.reindex()
	return nil
}

// reindex rebuilds the name index; tools are only appended, so pointers
// into s.tools change when it grows.
func (s *Service) reindex() {
	s.index = make(map[string]*tool, len(s.tools))
	for i := range s.tools {
		s.index[s.tools[i].Name] = &s.tools[i]
	}
}

func (t *tool) isAvailable(s *Service) bool { return t.available == nil || t.available(s) }

// WriteTools lists the offered tools that create records (proposals, drafts,
// watches); the registry safety test checks it.
func (s *Service) WriteTools() []string {
	var out []string
	for i := range s.tools {
		if s.tools[i].write && s.tools[i].isAvailable(s) {
			out = append(out, s.tools[i].Name)
		}
	}
	return out
}
