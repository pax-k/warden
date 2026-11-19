// Package offline is a chat provider with no model behind it. It follows a
// fixed script (look at status and recent incidents, then summarize; or
// propose a block when asked to "block <address>") so the chat UI, the tool
// loop and the approval flow can be tried and tested without an API key.
// It is not an assistant: it does not understand questions.
package offline

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("chat.offline", func() module.Module { return &Chat{} })
	module.DeclareSends("chat.offline", module.SendsNothing, "")
}

// Chat is the scripted provider.
type Chat struct{}

func (*Chat) Provision(context.Context, module.Deps, module.Config) error { return nil }

const sampleRule = `id: offline-ssh-fail-fast
description: Three failed logins from one address within ten minutes
match: {kind: auth.fail}
group_by: src_ip
count: 3
window: 10m
severity: high
propose: {kind: block_ip, ttl: 1h}
`

var blockRE = regexp.MustCompile(`(?i)\bblock\s+([0-9a-f:.]{3,45})`)

func call(n int, name string, input any) module.ChatToolCall {
	b, _ := json.Marshal(input)
	return module.ChatToolCall{ID: fmt.Sprintf("offline_%d_%s", n, name), Name: name, Input: b}
}

// Turn implements module.Chat.
func (*Chat) Turn(ctx context.Context, req module.ChatRequest, emit func(module.ChatDelta)) (*module.ChatResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	n := len(req.Messages)
	if n == 0 {
		return say(emit, "Ask a question to begin."), nil
	}
	last := req.Messages[n-1]
	// Agent jobs (A1a, A1b) end with a submit tool: answer it at once, so
	// the inbox can be tried without a model. The result says it is offline.
	if last.Role == module.ChatUser && n == 1 {
		for _, t := range req.Tools {
			switch t.Name {
			case "submit_assessment":
				return &module.ChatResponse{Stop: module.ChatStopToolUse, Calls: []module.ChatToolCall{call(n, t.Name, map[string]any{
					"verdict": "unknown", "confidence": 0.5,
					"summary": "Offline provider: no model looked at this incident. Its evidence is on the incident page.",
				})}}, nil
			case "submit_case":
				return &module.ChatResponse{Stop: module.ChatStopToolUse, Calls: []module.ChatToolCall{call(n, t.Name, map[string]any{
					"summary": "Offline provider: no model looked at this case. A login succeeded after repeated failures.",
					"steps":   []string{"Check whether the login was expected.", "If not, rotate the account's password and review its authorized_keys."},
				})}}, nil
			case "submit_review":
				return &module.ChatResponse{Stop: module.ChatStopToolUse, Calls: []module.ChatToolCall{call(n, t.Name, map[string]any{
					"summary": "Offline provider: no model reviewed this rule, so no narrower rule was drafted.",
				})}}, nil
			case "submit_briefing":
				return &module.ChatResponse{Stop: module.ChatStopToolUse, Calls: []module.ChatToolCall{call(n, t.Name, map[string]any{
					"text": "Offline briefing: no model wrote this. warden's own counts follow.",
				})}}, nil
			}
		}
	}
	if last.Role == module.ChatUser {
		if m := blockRE.FindStringSubmatch(last.Text); m != nil {
			if a, err := netip.ParseAddr(m[1]); err == nil {
				return &module.ChatResponse{Stop: module.ChatStopToolUse, Calls: []module.ChatToolCall{call(n, "propose_block",
					map[string]any{"target": a.String(), "ttl_hours": 24, "reason": "Requested by the operator in chat (offline provider)."})}}, nil
			}
		}
		lower := strings.ToLower(last.Text)
		if strings.Contains(lower, "draft") && strings.Contains(lower, "rule") {
			return &module.ChatResponse{Stop: module.ChatStopToolUse, Calls: []module.ChatToolCall{call(n, "draft_rule", map[string]any{
				"yaml":      sampleRule,
				"rationale": "A sample rule from the offline provider: three failed logins from one address within ten minutes.",
			})}}, nil
		}
		if strings.Contains(lower, "watch") {
			return &module.ChatResponse{Stop: module.ChatStopToolUse, Calls: []module.ChatToolCall{call(n, "create_watch", map[string]any{
				"name": "Failed logins", "kind": "auth.fail", "window_minutes": 60, "threshold": 5,
			})}}, nil
		}
		return &module.ChatResponse{Stop: module.ChatStopToolUse, Calls: []module.ChatToolCall{
			call(n, "status", map[string]any{}),
			call(n, "list_incidents", map[string]any{"limit": 5}),
		}}, nil
	}
	if last.Role != module.ChatTools {
		return say(emit, "Nothing to add."), nil
	}

	var b strings.Builder
	b.WriteString("This is the offline chat provider: no language model is configured, so this is a fixed summary rather than an answer to your question.\n\n")
	for _, r := range last.Results {
		body := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(r.Content), "<untrusted_log_data>"), "</untrusted_log_data>")
		switch {
		case r.IsError:
			fmt.Fprintf(&b, "A tool call failed: %s\n", r.Content)
		case strings.HasSuffix(r.CallID, "_status"):
			var st struct {
				Mode   string         `json:"mode"`
				Totals map[string]int `json:"totals"`
			}
			if json.Unmarshal([]byte(body), &st) == nil {
				fmt.Fprintf(&b, "Policy mode is **%s**. Stored: %d events, %d incidents; %d addresses blocked, %d proposals awaiting approval.\n\n",
					st.Mode, st.Totals["events"], st.Totals["incidents"], st.Totals["bans_active"], st.Totals["actions_pending"])
			}
		case strings.HasSuffix(r.CallID, "_list_incidents"):
			var li struct {
				Incidents []struct {
					ID       string         `json:"id"`
					Key      string         `json:"key"`
					Severity string         `json:"severity"`
					State    string         `json:"state"`
					Rules    map[string]int `json:"rules"`
				} `json:"incidents"`
			}
			if json.Unmarshal([]byte(body), &li) == nil {
				if len(li.Incidents) == 0 {
					b.WriteString("There are no incidents.\n")
				} else {
					b.WriteString("Most recent incidents:\n")
				}
				for _, inc := range li.Incidents {
					rules := make([]string, 0, len(inc.Rules))
					for r := range inc.Rules {
						rules = append(rules, r)
					}
					sort.Strings(rules)
					fmt.Fprintf(&b, "- %s `%s` (%s): %s\n", inc.Severity, strings.TrimPrefix(inc.Key, "src_ip:"), inc.State, strings.Join(rules, ", "))
				}
			}
		case strings.HasSuffix(r.CallID, "_draft_rule"):
			var dr struct {
				RuleID     string `json:"rule_id"`
				Simulation struct {
					Fires int `json:"fires"`
					Keys  int `json:"distinct_keys"`
				} `json:"simulation"`
			}
			_ = json.Unmarshal([]byte(body), &dr)
			fmt.Fprintf(&b, "I drafted the rule `%s`. Replayed against stored events it would have fired %d times for %d sources. It is waiting for your review and is not active.\n",
				dr.RuleID, dr.Simulation.Fires, dr.Simulation.Keys)
		case strings.HasSuffix(r.CallID, "_create_watch"):
			var cw struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal([]byte(body), &cw)
			fmt.Fprintf(&b, "I created the watch \"%s\". It shows on the Live page; notifications for it are off unless you switch them on.\n", cw.Name)
		case strings.HasSuffix(r.CallID, "_propose_block"):
			var pr struct {
				Status   string `json:"status"`
				Target   string `json:"target"`
				Decision string `json:"policy_decision"`
				Reason   string `json:"reason"`
			}
			_ = json.Unmarshal([]byte(body), &pr)
			switch pr.Status {
			case "pending":
				fmt.Fprintf(&b, "I proposed blocking `%s`. It is waiting for your approval; nothing is blocked yet.\n", pr.Target)
			case "not_created":
				fmt.Fprintf(&b, "No proposal was created: %s.\n", pr.Reason)
			default:
				fmt.Fprintf(&b, "The proposal for `%s` came back as **%s** (%s).\n", pr.Target, pr.Status, pr.Decision)
			}
		}
	}
	return say(emit, b.String()), nil
}

func say(emit func(module.ChatDelta), text string) *module.ChatResponse {
	full := text
	if emit != nil {
		// Stream in a few pieces, as a real provider would.
		for len(text) > 0 {
			n := min(48, len(text))
			for n < len(text) && text[n]&0xC0 == 0x80 {
				n++ // do not split a UTF-8 sequence
			}
			emit(module.ChatDelta{Text: text[:n]})
			text = text[n:]
		}
	}
	return &module.ChatResponse{Stop: module.ChatStopEnd, Text: full}
}
