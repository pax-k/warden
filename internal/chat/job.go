package chat

import (
	"context"

	"errors"
	"fmt"
	"time"

	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/module"
)

type actorKey struct{}

// actor is who a tool call's records are attributed to: the job running it
// ("agent:investigate"), else this chat ("chat:<name>"). Policy forces
// both to ask.
func (s *Service) actor(ctx context.Context) string {
	if a, ok := ctx.Value(actorKey{}).(string); ok && a != "" {
		return a
	}
	return "chat:" + s.name
}

// JobRequest is one agent job run on the chat tool loop (A1a): no
// conversation is stored; the caller keeps the run log.
type JobRequest struct {
	// Actor attributes what the job's tools create ("agent:<job>"). It must
	// start with "agent:" so policy forces its proposals to ask.
	Actor string
	// Consumer is what the run is charged to in the token ledger.
	Consumer string
	System   string
	Prompt   string
	// Allow names the registry tools the job may use; Extra are tools for
	// this run only (its output contract). Unavailable tools stay hidden.
	Allow    []string
	Extra    []Tool
	MaxTurns int
	// Done, when set, ends the loop after a turn once it returns true (the
	// output contract was met).
	Done func() bool
}

// JobResult is what a run produced.
type JobResult struct {
	Text      string // the model's last text
	Trace     []store.AgentTraceStep
	TokensIn  int
	TokensOut int
	Turns     int
}

// ErrJobTurns is returned when a job used its turns without meeting its
// output contract.
var ErrJobTurns = errors.New("the job used all its turns")

// RunJob runs req on this service's provider and tools.
func (s *Service) RunJob(ctx context.Context, req JobRequest) (JobResult, error) {
	var res JobResult
	if len(req.Actor) < len("agent:x") || req.Actor[:6] != "agent:" {
		return res, fmt.Errorf("chat: job actor %q must start with agent:", req.Actor)
	}
	ctx = context.WithValue(ctx, actorKey{}, req.Actor)
	extra := map[string]Tool{}
	tools := []module.ChatTool{}
	for _, name := range req.Allow {
		if t := s.index[name]; t != nil && t.isAvailable(s) {
			tools = append(tools, t.ChatTool)
		}
	}
	for _, t := range req.Extra {
		extra[t.Name] = t
		tools = append(tools, t.ChatTool)
	}
	allowed := map[string]bool{}
	for _, n := range req.Allow {
		allowed[n] = true
	}
	msgs := []module.ChatMessage{{Role: module.ChatUser, Text: req.Prompt}}
	writes := 0
	for res.Turns < max(req.MaxTurns, 1) {
		if err := s.e.Ledger().Allow(); err != nil {
			return res, err
		}
		resp, err := s.p.Turn(ctx, module.ChatRequest{System: req.System, Tools: tools, Messages: msgs}, nil)
		res.Turns++
		if err != nil {
			return res, err
		}
		res.TokensIn, res.TokensOut = res.TokensIn+resp.TokensIn, res.TokensOut+resp.TokensOut
		s.e.ChargeLLM(req.Consumer, resp.TokensIn+resp.TokensOut)
		res.Text = resp.Text
		msgs = append(msgs, module.ChatMessage{Role: module.ChatAssistant, Text: resp.Text, Calls: resp.Calls, Raw: resp.Raw, Provider: s.name})
		if resp.Stop != module.ChatStopToolUse || len(resp.Calls) == 0 {
			if req.Done == nil || req.Done() {
				return res, nil
			}
			// Text instead of the output contract: remind it once per turn.
			msgs = append(msgs, module.ChatMessage{Role: module.ChatUser, Text: "Finish by calling the tool the task asks for."})
			continue
		}
		results := make([]module.ChatToolResult, 0, len(resp.Calls))
		for _, c := range resp.Calls {
			var out toolResult
			var err error
			switch {
			case extra[c.Name].Run != nil:
				tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
				out.Content, out.Summary, err = extra[c.Name].Run(tctx, c.Input)
				cancel()
			case allowed[c.Name]:
				out, err = s.runTool(ctx, c, &writes)
			default:
				err = fmt.Errorf("tool %q is not available to this job", c.Name)
			}
			if err != nil {
				out = toolResult{Content: "error: " + err.Error(), Summary: err.Error()}
			}
			if len(out.Content) > maxToolBytes {
				out.Content = out.Content[:maxToolBytes] + "\n[truncated: narrow the query]"
			}
			results = append(results, module.ChatToolResult{CallID: c.ID, Content: out.Content, IsError: err != nil})
			res.Trace = append(res.Trace, store.AgentTraceStep{Tool: c.Name, OK: err == nil, Summary: trunc(out.Summary, 200)})
		}
		msgs = append(msgs, module.ChatMessage{Role: module.ChatTools, Results: results})
		if req.Done != nil && req.Done() {
			return res, nil
		}
		if err := ctx.Err(); err != nil {
			return res, err
		}
	}
	return res, ErrJobTurns
}
