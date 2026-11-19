package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pax-k/warden/internal/chat"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/llmsafe"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// Bounded side effects (A2b). These tools exist only inside agent jobs (as
// per-run tools), never in the dashboard chat. What they ask for is kept in
// the run's state; the job stores it when it finishes.
const (
	maxFollowupsPerRef = 3
	maxFollowupDepth   = 2
	minFollowup        = 10 * time.Minute
	maxFollowup        = 24 * time.Hour
	auditEvery         = time.Hour
	maxNotes           = 5
	maxNoteLen         = 1000
)

// runState is what a run's side-effect tools asked for.
type runState struct {
	notes        []string
	urgent       bool
	urgentReason string
}

// limits is the agent's memory of rate-limited actions.
type limits struct {
	mu        sync.Mutex
	audits    map[string]time.Time // auditor → last run
	urgentDay string
	urgentN   int
}

// sideEffectTools are the per-run tools: follow-ups on this case, read-only
// audit runs, notes and raise.
func (a *Agent) sideEffectTools(t task, rs *runState) []chat.Tool {
	obj := func(req []string, props map[string]any) map[string]any {
		return map[string]any{"type": "object", "properties": props, "required": req}
	}
	str := func(d string) map[string]any { return map[string]any{"type": "string", "description": d} }
	num := func(d string) map[string]any { return map[string]any{"type": "integer", "description": d} }
	return []chat.Tool{
		{
			ChatTool: module.ChatTool{Name: "schedule_followup", Description: fmt.Sprintf("Look at this case again later: between 10 minutes and 24 hours from now. At most %d per case, and a follow-up may schedule one more at most.", maxFollowupsPerRef),
				Schema: obj([]string{"after_minutes", "reason"}, map[string]any{"after_minutes": num("Minutes from now (10 to 1440)."), "reason": str("What to check then.")})},
			Run: func(ctx context.Context, input json.RawMessage) (string, string, error) {
				var in struct {
					After  int    `json:"after_minutes"`
					Reason string `json:"reason"`
				}
				if err := json.Unmarshal(input, &in); err != nil {
					return "", "", err
				}
				after := time.Duration(in.After) * time.Minute
				switch {
				case after < minFollowup || after > maxFollowup:
					return "", "", errors.New("after_minutes must be between 10 and 1440")
				case t.depth+1 > maxFollowupDepth:
					a.e.Metrics.Inc(`warden_agent_followups_refused_total{reason="depth"}`)
					return "", "", errors.New("this run is already a follow-up of a follow-up; no more follow-ups")
				}
				st := a.e.Store()
				n, err := st.CountFollowups(ctx, t.ref)
				if err != nil {
					return "", "", err
				}
				if n >= maxFollowupsPerRef {
					a.e.Metrics.Inc(`warden_agent_followups_refused_total{reason="per_case"}`)
					return "", "", fmt.Errorf("this case already has %d follow-ups", n)
				}
				now := a.e.Now()
				f := store.AgentFollowup{ID: model.NewID(now), Job: JobInvestigate, Ref: t.ref, Depth: t.depth + 1, Due: now.Add(after), Created: now}
				if err := st.SaveFollowup(ctx, f); err != nil {
					return "", "", err
				}
				rs.notes = append(rs.notes, fmt.Sprintf("Follow-up at %s: %s", f.Due.Format(time.RFC3339), oneLine(in.Reason, 200)))
				return fmt.Sprintf(`{"scheduled":%q}`, f.Due.Format(time.RFC3339)), "follow-up " + after.String(), nil
			},
		},
		{
			ChatTool: module.ChatTool{Name: "run_audit", Description: "Run one of warden's read-only auditors now (for example the sshd one after a suspicious login) and read its findings. Each auditor at most once an hour. Nothing on the host changes.",
				Schema: obj([]string{"auditor"}, map[string]any{"auditor": str("Auditor name: " + strings.Join(a.e.Auditors(), ", "))})},
			Run: func(ctx context.Context, input json.RawMessage) (string, string, error) {
				var in struct {
					Auditor string `json:"auditor"`
				}
				if err := json.Unmarshal(input, &in); err != nil {
					return "", "", err
				}
				fs, err := a.audit(ctx, in.Auditor)
				if err != nil {
					return "", "", err
				}
				return findingsText(fs), fmt.Sprintf("%s: %d findings", in.Auditor, len(fs)), nil
			},
		},
		{
			ChatTool: module.ChatTool{Name: "add_note", Description: "Add a short note to this case for the operator (plain text, shown as written by the agent).",
				Schema: obj([]string{"text"}, map[string]any{"text": str("The note, at most 1000 characters.")})},
			Run: func(_ context.Context, input json.RawMessage) (string, string, error) {
				var in struct {
					Text string `json:"text"`
				}
				if err := json.Unmarshal(input, &in); err != nil {
					return "", "", err
				}
				if strings.TrimSpace(in.Text) == "" {
					return "", "", errors.New("text is required")
				}
				if len(rs.notes) >= maxNotes {
					return "", "", fmt.Errorf("at most %d notes per run", maxNotes)
				}
				rs.notes = append(rs.notes, oneLine(in.Text, maxNoteLen))
				return `{"noted":true}`, "note", nil
			},
		},
		{
			ChatTool: module.ChatTool{Name: "raise", Description: "Mark this case urgent: the operator should act now (for example a likely compromised account). Urgent cases reach the notifiers a few times a day at most; use it only when waiting would cost.",
				Schema: obj([]string{"reason"}, map[string]any{"reason": str("Why it cannot wait, in one sentence.")})},
			Run: func(_ context.Context, input json.RawMessage) (string, string, error) {
				var in struct {
					Reason string `json:"reason"`
				}
				if err := json.Unmarshal(input, &in); err != nil {
					return "", "", err
				}
				rs.urgent, rs.urgentReason = true, oneLine(in.Reason, 300)
				return `{"priority":"urgent"}`, "urgent", nil
			},
		},
	}
}

// audit runs one auditor, at most once an hour each.
func (a *Agent) audit(ctx context.Context, name string) ([]model.Finding, error) {
	if !slices.Contains(a.e.Auditors(), name) {
		return nil, fmt.Errorf("no auditor named %q; configured: %s", name, strings.Join(a.e.Auditors(), ", "))
	}
	now := a.e.Now()
	a.lim.mu.Lock()
	if last, ok := a.lim.audits[name]; ok && now.Sub(last) < auditEvery {
		a.lim.mu.Unlock()
		a.e.Metrics.Inc(`warden_agent_audits_refused_total`)
		return nil, fmt.Errorf("%s ran %s ago; at most once an hour", name, now.Sub(last).Round(time.Minute))
	}
	a.lim.audits[name] = now
	a.lim.mu.Unlock()
	return a.e.AuditOne(ctx, name)
}

// findingsText renders findings for a model: titles can quote host data
// that local users chose, so they are fenced.
func findingsText(fs []model.Finding) string {
	rows := make([]map[string]string, 0, len(fs))
	for i, f := range fs {
		if i >= 50 {
			break
		}
		rows = append(rows, map[string]string{"severity": f.Severity.String(), "check": f.Auditor + "/" + f.CheckID, "title": f.Title, "fix": f.Remediation})
	}
	return llmsafe.Untrusted(rows)
}

// finish applies a run's notes and urgency to its item and, for an urgent
// item within agent.urgent_per_day, notifies. The notification is rendered
// from the stored records; the agent's own words in it are quoted.
func (a *Agent) finish(ctx context.Context, item *store.AgentItem, rs *runState, inc *model.Incident) {
	if len(rs.notes) > 0 {
		item.Body = strings.TrimSpace(item.Body + "\n\nNotes:\n- " + strings.Join(rs.notes, "\n- "))
	}
	if !rs.urgent && item.Priority != "urgent" {
		return
	}
	item.Priority = "urgent"
	day := a.e.Now().UTC().Format(time.DateOnly)
	a.lim.mu.Lock()
	if a.lim.urgentDay != day {
		a.lim.urgentDay, a.lim.urgentN = day, 0
	}
	send := a.lim.urgentN < a.cfg.UrgentPerDay
	if send {
		a.lim.urgentN++
	}
	a.lim.mu.Unlock()
	if !send {
		a.e.Metrics.Inc("warden_agent_urgent_suppressed_total")
		return
	}
	host := a.e.Config().Host
	why := rs.urgentReason
	if why == "" {
		why = item.Body
	}
	r := model.Report{Kind: model.ReportIncident, Time: a.e.Now(), Host: host, Severity: model.SevCritical,
		Title: fmt.Sprintf("[%s] urgent: %s", host, item.Title),
		Body:  "The agent marked this case urgent. Its words, quoted (model output):\n" + llmsafe.Untrusted(oneLine(why, 1000)), Incident: inc}
	a.e.SendReport(r)
	a.e.Metrics.Inc("warden_agent_urgent_sent_total")
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		s = s[:n] + "…"
	}
	return s
}
