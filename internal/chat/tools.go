package chat

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/report"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/llmsafe"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

const (
	maxRawLen    = 400   // per log line shown to the model
	maxToolBytes = 48000 // per tool result
)

// Card points the UI at a stored record created by a tool call. The UI
// renders it from that record, never from model-written text.
type Card struct {
	Type string `json:"type" tstype:"'action' | 'rule_draft' | 'watch'"`
	ID   string `json:"id"`
}

// toolResult is what running a tool produces.
type toolResult struct {
	Content string // sent back to the model
	Summary string // one line for the UI
	Card    *Card
}

type tool struct {
	module.ChatTool
	// write tools create pending records and are capped per user message.
	write bool
	// available reports whether the tool can work on this daemon (its
	// backing service is set). nil means always. An unavailable tool is
	// neither offered to the model nor run.
	available func(s *Service) bool
	run       func(ctx context.Context, s *Service, input json.RawMessage) (toolResult, error)
}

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

// AddTool adds a tool to the registry. Names are unique.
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

func obj(required []string, props map[string]any) map[string]any {
	if required == nil {
		required = []string{}
	}
	return map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false}
}

func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func num(desc string) map[string]any { return map[string]any{"type": "integer", "description": desc} }

// decode parses tool input strictly: unknown fields are an error the model can correct.
func decode(input json.RawMessage, v any) error {
	if len(bytes.TrimSpace(input)) == 0 {
		input = json.RawMessage(`{}`)
	}
	dec := json.NewDecoder(bytes.NewReader(input))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid input: %w", err)
	}
	return nil
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func clampInt(v, def, max int) int {
	if v <= 0 {
		return def
	}
	if v > max {
		return max
	}
	return v
}

func sinceMinutes(now time.Time, minutes, def int) time.Time {
	return now.Add(-time.Duration(clampInt(minutes, def, 60*24*30)) * time.Minute)
}

func normIP(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "", fmt.Errorf("%q is not an IP address", s)
	}
	return a.Unmap().String(), nil
}

func plain(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

type eventRow struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"`
	SrcIP  string    `json:"src_ip,omitempty"`
	User   string    `json:"user,omitempty"`
	Source string    `json:"source"`
	Raw    string    `json:"raw"`
}

type incidentRow struct {
	ID       string         `json:"id"`
	Key      string         `json:"key"`
	Severity model.Severity `json:"severity"`
	State    string         `json:"state"`
	Opened   time.Time      `json:"opened"`
	Updated  time.Time      `json:"updated"`
	Rules    map[string]int `json:"rules"`
	Verdict  string         `json:"analyst_verdict,omitempty"`
}

func toIncidentRow(inc model.Incident) incidentRow {
	r := incidentRow{ID: inc.ID, Key: inc.Key, Severity: inc.Severity, State: string(inc.State), Opened: inc.Opened, Updated: inc.Updated, Rules: map[string]int{}}
	for _, s := range inc.Signals {
		r.Rules[s.RuleID]++
	}
	if inc.Assessment != nil {
		r.Verdict = inc.Assessment.Verdict
	}
	return r
}

type actionRow struct {
	ID       string    `json:"id"`
	Kind     string    `json:"kind"`
	Target   string    `json:"target"`
	TTL      string    `json:"ttl"`
	By       string    `json:"by"`
	Status   string    `json:"status"`
	Created  time.Time `json:"created"`
	Decision string    `json:"policy_decision,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Incident string    `json:"incident_id,omitempty"`
}

func toActionRow(a store.ActionRow) actionRow {
	return actionRow{ID: a.ID, Kind: string(a.Kind), Target: a.Target, TTL: a.TTL.String(), By: a.By, Status: string(a.Status),
		Created: a.Created, Decision: a.Decision, Reason: trunc(a.Reason, 300), Incident: a.IncidentID}
}

// readTools are the read-only tools. They never change state.
func readTools() []tool {
	return []tool{
		{
			ChatTool: module.ChatTool{Name: "status", Description: "Current state of the daemon: policy mode (enforce or dryrun), the server's current time, log sources, and totals (stored events, incidents, active bans, proposals awaiting approval). Call this first when you need the current time or a quick overview.", Schema: obj(nil, map[string]any{})},
			run: func(ctx context.Context, s *Service, _ json.RawMessage) (toolResult, error) {
				st, err := s.e.Status(ctx)
				if err != nil {
					return toolResult{}, err
				}
				out := map[string]any{"host": st.Host, "mode": st.Mode, "now": st.Now, "uptime": st.Uptime, "sources": st.Sources,
					"analyst_enabled": st.Analyst, "totals": st.Counts}
				return toolResult{Content: plain(out), Summary: fmt.Sprintf("mode %s, %d events stored", st.Mode, st.Counts["events"])}, nil
			},
		},
		{
			ChatTool: module.ChatTool{Name: "query_events", Description: "Search stored events (parsed log lines), newest first. Filter by source address, user, kind (auth.fail, auth.ok, auth.invalid_user, auth.preauth_disconnect, http.req) or a substring of the raw line. Returns the raw log line for each event, so use it to look at what an address actually did.",
				Schema: obj(nil, map[string]any{
					"src_ip": str("Source IP address to match exactly."), "user": str("User name to match exactly."), "kind": str("Event kind to match exactly."),
					"text":          str("Case-insensitive substring of the raw log line."),
					"since_minutes": num("Look back this many minutes from now. Default 1440 (24 hours)."),
					"limit":         num("Maximum events to return. Default 50, maximum 200."),
				})},
			run: func(ctx context.Context, s *Service, input json.RawMessage) (toolResult, error) {
				var in struct {
					SrcIP        string `json:"src_ip"`
					User         string `json:"user"`
					Kind         string `json:"kind"`
					Text         string `json:"text"`
					SinceMinutes int    `json:"since_minutes"`
					Limit        int    `json:"limit"`
				}
				if err := decode(input, &in); err != nil {
					return toolResult{}, err
				}
				ip, err := normIP(in.SrcIP)
				if err != nil {
					return toolResult{}, err
				}
				q := module.EventQuery{SrcIP: ip, User: in.User, Kind: in.Kind, Text: trunc(in.Text, 200),
					Since: sinceMinutes(s.e.Now(), in.SinceMinutes, 1440), Limit: clampInt(in.Limit, 50, 200)}
				evs, err := s.e.Store().QueryEvents(ctx, q)
				if err != nil {
					return toolResult{}, err
				}
				total, _ := s.e.Store().CountEvents(ctx, q)
				rows := make([]eventRow, 0, len(evs))
				for _, e := range evs {
					r := eventRow{Time: e.Time, Kind: e.Kind, User: e.User, Source: e.Source, Raw: trunc(e.Raw, maxRawLen)}
					if e.SrcIP.IsValid() {
						r.SrcIP = e.SrcIP.String()
					}
					rows = append(rows, r)
				}
				return toolResult{Content: llmsafe.Untrusted(map[string]any{"matching_total": total, "returned": len(rows), "events": rows}),
					Summary: fmt.Sprintf("%d of %d matching events", len(rows), total)}, nil
			},
		},
		{
			ChatTool: module.ChatTool{Name: "event_stats", Description: "Aggregate view of stored events over a time window: totals per kind, the busiest source addresses, and counts per time bucket. Use this for questions about volume, trends or \"who is hitting us most\" before reading individual events.",
				Schema: obj(nil, map[string]any{
					"since_minutes": num("Look back this many minutes from now. Default 1440 (24 hours)."),
					"src_ip":        str("Restrict to one source IP address."), "kind": str("Restrict to one event kind."),
				})},
			run: func(ctx context.Context, s *Service, input json.RawMessage) (toolResult, error) {
				var in struct {
					SinceMinutes int    `json:"since_minutes"`
					SrcIP        string `json:"src_ip"`
					Kind         string `json:"kind"`
				}
				if err := decode(input, &in); err != nil {
					return toolResult{}, err
				}
				ip, err := normIP(in.SrcIP)
				if err != nil {
					return toolResult{}, err
				}
				now := s.e.Now()
				q := module.EventQuery{SrcIP: ip, Kind: in.Kind, Since: sinceMinutes(now, in.SinceMinutes, 1440)}
				st := s.e.Store()
				kinds, err := st.KindCounts(ctx, q)
				if err != nil {
					return toolResult{}, err
				}
				top, err := st.TopSources(ctx, q, 10)
				if err != nil {
					return toolResult{}, err
				}
				bucket := now.Sub(q.Since) / 24
				if bucket < time.Minute {
					bucket = time.Minute
				}
				bs, err := st.EventHistogram(ctx, q, bucket)
				if err != nil {
					return toolResult{}, err
				}
				total := 0
				for _, n := range kinds {
					total += n
				}
				type b struct {
					Start time.Time `json:"start"`
					Total int       `json:"total"`
				}
				series := make([]b, 0, len(bs))
				for _, x := range bs {
					series = append(series, b{x.Time, x.Total})
				}
				out := map[string]any{"since": q.Since, "until": now, "total": total, "by_kind": kinds, "top_sources": top,
					"bucket": bucket.String(), "non_empty_buckets": series}
				return toolResult{Content: llmsafe.Untrusted(out), Summary: fmt.Sprintf("%d events, %d sources listed", total, len(top))}, nil
			},
		},
		{
			ChatTool: module.ChatTool{Name: "list_incidents", Description: "List incidents (correlated rule hits for one source), most recently updated first. Each row has the id, correlation key (for example src_ip:198.51.100.23), severity, state (open, actioned, closed), and which rules fired how often.",
				Schema: obj(nil, map[string]any{
					"state":         map[string]any{"type": "string", "enum": []string{"open", "actioned", "closed"}, "description": "Only incidents in this state."},
					"min_severity":  map[string]any{"type": "string", "enum": []string{"low", "medium", "high", "critical"}, "description": "Only incidents at least this severe."},
					"key":           str("Exact correlation key, e.g. src_ip:198.51.100.23."),
					"since_minutes": num("Only incidents updated within this many minutes. Default: all."),
					"limit":         num("Maximum incidents to return. Default 20, maximum 50."),
				})},
			run: func(ctx context.Context, s *Service, input json.RawMessage) (toolResult, error) {
				var in struct {
					State        string `json:"state"`
					MinSeverity  string `json:"min_severity"`
					Key          string `json:"key"`
					SinceMinutes int    `json:"since_minutes"`
					Limit        int    `json:"limit"`
				}
				if err := decode(input, &in); err != nil {
					return toolResult{}, err
				}
				f := store.IncidentFilter{Key: in.Key, State: model.IncidentState(in.State), Limit: clampInt(in.Limit, 20, 50)}
				if in.MinSeverity != "" {
					sev, ok := model.ParseSeverity(in.MinSeverity)
					if !ok {
						return toolResult{}, fmt.Errorf("unknown severity %q", in.MinSeverity)
					}
					f.MinSeverity = sev
				}
				if in.SinceMinutes > 0 {
					f.Since = sinceMinutes(s.e.Now(), in.SinceMinutes, 0)
				}
				incs, err := s.e.Store().FindIncidents(ctx, f)
				if err != nil {
					return toolResult{}, err
				}
				rows := make([]incidentRow, 0, len(incs))
				for _, inc := range incs {
					rows = append(rows, toIncidentRow(inc))
				}
				return toolResult{Content: llmsafe.Untrusted(map[string]any{"incidents": rows}), Summary: fmt.Sprintf("%d incidents", len(rows))}, nil
			},
		},
		{
			ChatTool: module.ChatTool{Name: "get_incident", Description: "Full detail of one incident by id: every signal with its rule, time and summary, the analyst's assessment if there is one, and the actions proposed or taken for it.",
				Schema: obj([]string{"id"}, map[string]any{"id": str("Incident id, as returned by list_incidents.")})},
			run: func(ctx context.Context, s *Service, input json.RawMessage) (toolResult, error) {
				var in struct {
					ID string `json:"id"`
				}
				if err := decode(input, &in); err != nil {
					return toolResult{}, err
				}
				inc, err := s.e.Store().GetIncident(ctx, in.ID)
				if err != nil {
					return toolResult{}, err
				}
				type sig struct {
					Time     time.Time      `json:"time"`
					Rule     string         `json:"rule"`
					Severity model.Severity `json:"severity"`
					Summary  string         `json:"summary"`
					Events   int            `json:"events"`
				}
				sigs := make([]sig, 0, len(inc.Signals))
				for i, x := range inc.Signals {
					if i >= 40 {
						break
					}
					sigs = append(sigs, sig{x.Time, x.RuleID, x.Severity, trunc(x.Summary, 300), len(x.EventIDs)})
				}
				acts, err := s.e.Store().FindActions(ctx, store.ActionFilter{IncidentID: inc.ID, Limit: 20})
				if err != nil {
					return toolResult{}, err
				}
				arows := make([]actionRow, 0, len(acts))
				for _, a := range acts {
					arows = append(arows, toActionRow(a))
				}
				out := map[string]any{"incident": toIncidentRow(*inc), "signals_total": len(inc.Signals), "signals": sigs, "actions": arows}
				if a := inc.Assessment; a != nil {
					out["analyst"] = map[string]any{"verdict": a.Verdict, "confidence": a.Confidence, "summary": trunc(a.Summary, 1500), "by": a.By}
				}
				return toolResult{Content: llmsafe.Untrusted(out), Summary: fmt.Sprintf("%s, %d signals, %d actions", inc.Key, len(inc.Signals), len(acts))}, nil
			},
		},
		{
			ChatTool: module.ChatTool{Name: "list_actions", Description: "List proposed and decided actions, newest first, with the policy's reason for each decision. Statuses: pending (awaiting the operator's approval), applied (blocked now), dryrun (would have been blocked; policy is in dry-run mode), denied (policy refused, e.g. a never_touch address), rejected (operator said no), reverted (operator unbanned), expired, failed.",
				Schema: obj(nil, map[string]any{
					"status": map[string]any{"type": "string", "enum": []string{"pending", "applied", "dryrun", "denied", "rejected", "reverted", "expired", "failed"}, "description": "Only actions with this status."},
					"target": str("Only actions on this IP address."),
					"limit":  num("Maximum actions to return. Default 20, maximum 100."),
				})},
			run: func(ctx context.Context, s *Service, input json.RawMessage) (toolResult, error) {
				var in struct {
					Status string `json:"status"`
					Target string `json:"target"`
					Limit  int    `json:"limit"`
				}
				if err := decode(input, &in); err != nil {
					return toolResult{}, err
				}
				ip, err := normIP(in.Target)
				if err != nil {
					return toolResult{}, err
				}
				acts, err := s.e.Store().FindActions(ctx, store.ActionFilter{Status: model.ActionStatus(in.Status), Target: ip, Limit: clampInt(in.Limit, 20, 100)})
				if err != nil {
					return toolResult{}, err
				}
				rows := make([]actionRow, 0, len(acts))
				for _, a := range acts {
					rows = append(rows, toActionRow(a))
				}
				return toolResult{Content: llmsafe.Untrusted(map[string]any{"actions": rows}), Summary: fmt.Sprintf("%d actions", len(rows))}, nil
			},
		},
		{
			ChatTool: module.ChatTool{Name: "cve_info", Description: "Whether CVE ids are known exploited (CISA KEV list, with the date added and known ransomware use) and their EPSS score (probability of exploitation in the next 30 days). Use it for CVE ids in incident labels (labels.cve, from the nuclei-cves pack) or in audit findings. Unknown ids are left out.",
				Schema: obj([]string{"ids"}, map[string]any{"ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "CVE ids such as CVE-2021-41773 (max 20)"}})},
			run: func(_ context.Context, s *Service, in json.RawMessage) (toolResult, error) {
				var a struct {
					IDs []string `json:"ids"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return toolResult{}, err
				}
				if len(a.IDs) > 20 {
					a.IDs = a.IDs[:20]
				}
				f := s.e.CVEFacts(a.IDs)
				kev := 0
				for _, x := range f {
					if x.KEV {
						kev++
					}
				}
				return toolResult{Content: plain(map[string]any{"facts": f, "unknown": len(a.IDs) - len(f)}), Summary: fmt.Sprintf("%d of %d CVEs known, %d on KEV", len(f), len(a.IDs), kev)}, nil
			},
		},
		{
			ChatTool: module.ChatTool{Name: "active_bans", Description: "Addresses that are blocked right now, with when each block was applied and when it expires.", Schema: obj(nil, map[string]any{})},
			run: func(ctx context.Context, s *Service, _ json.RawMessage) (toolResult, error) {
				bans, err := s.e.ActiveBans(ctx)
				if err != nil {
					return toolResult{}, err
				}
				type row struct {
					Target  string    `json:"target"`
					Applied time.Time `json:"applied"`
					Expires time.Time `json:"expires"`
				}
				rows := make([]row, 0, len(bans))
				for _, b := range bans {
					rows = append(rows, row{b.Target, b.Applied, b.Expires})
				}
				return toolResult{Content: plain(map[string]any{"now": s.e.Now(), "bans": rows}), Summary: fmt.Sprintf("%d active bans", len(rows))}, nil
			},
		},
		{
			ChatTool: module.ChatTool{Name: "audit_findings", Description: "Findings of the most recent host audit (sshd configuration, listening ports, sysctl settings, SUID files, pending updates), most severe first, each with detail and suggested remediation, plus what changed since the previous audit. warden only reports these; it does not change host settings.", Schema: obj(nil, map[string]any{})},
			run: func(ctx context.Context, s *Service, _ json.RawMessage) (toolResult, error) {
				st := s.e.Store()
				run, fs, err := st.LatestFindings(ctx, "")
				if err != nil {
					return toolResult{}, err
				}
				if run == "" {
					return toolResult{Content: plain(map[string]any{"audit": "no audit has run yet"}), Summary: "no audit yet"}, nil
				}
				type row struct {
					Auditor     string         `json:"auditor"`
					Check       string         `json:"check"`
					Severity    model.Severity `json:"severity"`
					Title       string         `json:"title"`
					Detail      string         `json:"detail,omitempty"`
					Remediation string         `json:"remediation,omitempty"`
				}
				rows := make([]row, 0, len(fs))
				for i, f := range fs {
					if i >= 60 {
						break
					}
					rows = append(rows, row{f.Auditor, f.CheckID, f.Severity, f.Title, trunc(f.Detail, 500), trunc(f.Remediation, 500)})
				}
				out := map[string]any{"run_id": run, "findings_total": len(fs), "findings": rows}
				if prevRun, prev, err := st.LatestFindings(ctx, run); err == nil && prevRun != "" {
					added, resolved := report.DiffFindings(prev, fs)
					out["new_since_previous"], out["resolved_since_previous"] = len(added), len(resolved)
				}
				return toolResult{Content: llmsafe.Untrusted(out), Summary: fmt.Sprintf("%d findings", len(fs))}, nil
			},
		},
		{
			ChatTool: module.ChatTool{Name: "list_rules", Description: "The detection rules that are loaded, with each rule's condition, severity, what it proposes when it fires, its YAML definition where available, and how often it fired in the last 7 days.", Schema: obj(nil, map[string]any{})},
			run: func(ctx context.Context, s *Service, _ json.RawMessage) (toolResult, error) {
				rules, err := s.e.Rules(ctx, s.e.Now().Add(-7*24*time.Hour))
				if err != nil {
					return toolResult{}, err
				}
				return toolResult{Content: plain(map[string]any{"rules": rules}), Summary: fmt.Sprintf("%d rules", len(rules))}, nil
			},
		},
		{
			ChatTool: module.ChatTool{Name: "get_policy", Description: "The active policy: mode, the never_touch address ranges, the ordered rules that map proposals to auto / ask / deny, the default verdict, rate limit, maximum ban duration and the escalation ladder for repeat offenders. Use it to explain why something was or was not blocked.", Schema: obj(nil, map[string]any{})},
			run: func(ctx context.Context, s *Service, _ json.RawMessage) (toolResult, error) {
				p := s.e.Policy()
				type rule struct {
					Kind   string `json:"kind,omitempty"`
					By     string `json:"by,omitempty"`
					MaxTTL string `json:"max_ttl,omitempty"`
					Decide string `json:"decide"`
				}
				rules := make([]rule, 0, len(p.Rules))
				for _, r := range p.Rules {
					x := rule{Kind: r.Match.Kind, By: r.Match.By, Decide: string(r.Decide)}
					if r.Match.MaxTTL > 0 {
						x.MaxTTL = r.Match.MaxTTL.String()
					}
					rules = append(rules, x)
				}
				esc := map[string][]string{}
				for k, v := range p.Escalation {
					for _, d := range v {
						esc[string(k)] = append(esc[string(k)], d.String())
					}
				}
				out := map[string]any{"mode": p.Mode, "never_touch": p.NeverTouch, "always_protected": "loopback addresses",
					"rules_first_match_wins": rules, "default": p.Default, "max_ttl": p.MaxTTL.String(),
					"rate_limit": fmt.Sprintf("%d automatic actions per %s", p.RateLimit.MaxActions, p.RateLimit.Per), "escalation": esc,
					"note": "Proposals from the analyst and from this chat always need operator approval, whatever the rules say."}
				return toolResult{Content: plain(out), Summary: "policy: " + p.Mode}, nil
			},
		},
	}
}

// proposeTools create pending records for the operator to approve.
func proposeTools() []tool {
	return []tool{
		{
			write: true,
			ChatTool: module.ChatTool{Name: "propose_block", Description: "Propose blocking one IP address for a limited time. This does not block anything: it creates a proposal that goes through the policy engine and then waits for the operator to approve or reject it in the dashboard. The result tells you the proposal's status (normally \"pending\"; \"denied\" if policy refuses, for example for a never_touch address) and the policy's reason. Use it only for addresses that tool results show as the source of malicious activity, and at most a few times per request.",
				Schema: obj([]string{"target", "ttl_hours", "reason"}, map[string]any{
					"target":      str("The IP address to block."),
					"ttl_hours":   num("How long to block, in hours (1 to 168). Policy may lengthen it for repeat offenders and caps it at its maximum."),
					"reason":      str("One or two sentences of evidence the operator will read on the approval card: what the address did, how often, when."),
					"incident_id": str("The incident this relates to, if any."),
				})},
			run: func(ctx context.Context, s *Service, input json.RawMessage) (toolResult, error) {
				var in struct {
					Target     string `json:"target"`
					TTLHours   int    `json:"ttl_hours"`
					Reason     string `json:"reason"`
					IncidentID string `json:"incident_id"`
				}
				if err := decode(input, &in); err != nil {
					return toolResult{}, err
				}
				ip, err := normIP(in.Target)
				if err != nil || ip == "" {
					return toolResult{}, fmt.Errorf("target must be an IP address")
				}
				if in.TTLHours < 1 || in.TTLHours > 168 {
					return toolResult{}, errors.New("ttl_hours must be between 1 and 168")
				}
				if in.Reason == "" {
					return toolResult{}, errors.New("reason is required")
				}
				row, err := s.e.Propose(ctx, model.Proposal{Kind: model.ActBlockIP, Target: ip, TTL: time.Duration(in.TTLHours) * time.Hour,
					Reason: trunc(in.Reason, 500), By: "chat:" + s.name}, in.IncidentID)
				if errors.Is(err, core.ErrDuplicate) {
					return toolResult{Content: plain(map[string]any{"status": "not_created",
						"reason": "this address is already blocked, already awaiting approval, or was decided moments ago; check list_actions for the target"}),
						Summary: ip + ": already handled"}, nil
				}
				if err != nil {
					return toolResult{}, err
				}
				out := map[string]any{"action_id": row.ID, "status": row.Status, "target": row.Target, "ttl": row.TTL.String(), "policy_decision": row.Decision}
				switch row.Status {
				case model.ActionPending:
					out["next"] = "Waiting for the operator to approve or reject this in the dashboard. Nothing is blocked yet."
				case model.ActionDenied:
					out["next"] = "Policy refused this proposal. Nothing was blocked and the operator cannot approve it."
				}
				return toolResult{Content: plain(out), Summary: fmt.Sprintf("%s: %s", row.Target, row.Status), Card: &Card{Type: "action", ID: row.ID}}, nil
			},
		},
	}
}
