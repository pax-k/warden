package chat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pax-k/warden/internal/drafts"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/llmsafe"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// The agent's read tools (A2a): facts computed in code from the store, so
// the model explains them instead of recounting log lines. All are reads,
// bounded in rows, and log-derived text in them is fenced as untrusted.
// Chat can use them too.

const (
	maxScan    = 5000 // events one tool looks at
	maxRelated = 20   // entries per related list
)

// RuleSimulator replays stored events through a candidate rule without
// saving anything (internal/drafts).
type RuleSimulator interface {
	Simulate(ctx context.Context, text string, lookback time.Duration) (*drafts.Result, error)
}

// Scorer answers the scorer's typed questions for an incident (J1). Until
// J1 wires one, the scores tool is not offered.
type Scorer func(ctx context.Context, incidentID string) (string, error)

// SetScorer enables the scores tool.
func (s *Service) SetScorer(fn Scorer) { s.scorer = fn }

func window(hours, def, max int) time.Duration {
	return time.Duration(clampInt(hours, def, max)) * time.Hour
}

// keyQuery turns an incident key ("src_ip:1.2.3.4", "user:root") into an
// event query.
func keyQuery(key string) (module.EventQuery, string, error) {
	if ip, ok := model.KeyField(key, "src_ip"); ok {
		a, err := normIP(ip)
		if err != nil {
			return module.EventQuery{}, "", err
		}
		return module.EventQuery{SrcIP: a}, a, nil
	}
	if u, ok := model.KeyField(key, "user"); ok && u != "" {
		return module.EventQuery{User: u}, "", nil
	}
	if a, err := normIP(key); err == nil && a != "" {
		return module.EventQuery{SrcIP: a}, a, nil
	}
	return module.EventQuery{}, "", errors.New(`key must be "src_ip:<address>", "user:<name>" or an address`)
}

func topN(m map[string]int, n int) []map[string]any {
	type kv struct {
		k string
		v int
	}
	l := make([]kv, 0, len(m))
	for k, v := range m {
		l = append(l, kv{k, v})
	}
	sort.Slice(l, func(i, j int) bool { return l[i].v > l[j].v || (l[i].v == l[j].v && l[i].k < l[j].k) })
	out := []map[string]any{}
	for i, e := range l {
		if i >= n {
			break
		}
		out = append(out, map[string]any{"value": e.k, "events": e.v})
	}
	return out
}

func statusClass(s string) string {
	if len(s) == 3 && s[0] >= '1' && s[0] <= '5' {
		return s[:1] + "xx"
	}
	return "other"
}

func agentTools() []tool {
	return []tool{
		{
			ChatTool: module.ChatTool{Name: "timeline", Description: "What a key did over time, computed by warden: events per kind, per-bucket counts, its incidents and the actions on it. Use it before reading raw events.",
				Schema: obj([]string{"key"}, map[string]any{
					"key":          str(`An incident key or part of one: "src_ip:203.0.113.7", "user:deploy", or a bare address.`),
					"window_hours": num("How far back, in hours (default 24, max 168)."),
				})},
			run: func(ctx context.Context, s *Service, input json.RawMessage) (toolResult, error) {
				var in struct {
					Key         string `json:"key"`
					WindowHours int    `json:"window_hours"`
				}
				if err := decode(input, &in); err != nil {
					return toolResult{}, err
				}
				q, ip, err := keyQuery(in.Key)
				if err != nil {
					return toolResult{}, err
				}
				st := s.e.Store()
				w := window(in.WindowHours, 24, 168)
				now := s.e.Now()
				q.Since, q.Until = now.Add(-w), now.Add(time.Second)
				kinds, err := st.KindCounts(ctx, q)
				if err != nil {
					return toolResult{}, err
				}
				hist, err := st.EventHistogram(ctx, q, w/12)
				if err != nil {
					return toolResult{}, err
				}
				buckets := []map[string]any{}
				for _, b := range hist {
					if b.Total > 0 {
						buckets = append(buckets, map[string]any{"start": b.Time, "events": b.Total})
					}
				}
				var incs []incidentRow
				key := in.Key
				if ip != "" {
					key = "src_ip:" + ip
				}
				if list, err := st.FindIncidents(ctx, store.IncidentFilter{Key: key, Since: q.Since, Limit: 20}); err == nil {
					for _, inc := range list {
						incs = append(incs, toIncidentRow(inc))
					}
				}
				var acts []actionRow
				if ip != "" {
					if rows, err := st.FindActions(ctx, store.ActionFilter{Target: ip, Limit: 20}); err == nil {
						for _, a := range rows {
							acts = append(acts, toActionRow(a))
						}
					}
				}
				out := map[string]any{"key": in.Key, "window": w.String(), "events_by_kind": kinds, "buckets": buckets,
					"incidents": nonNil(incs), "actions": nonNil(acts)}
				total := 0
				for _, n := range kinds {
					total += n
				}
				return toolResult{Content: llmsafe.Untrusted(out), Summary: fmt.Sprintf("%d events, %d incidents", total, len(incs))}, nil
			},
		},
		{
			ChatTool: module.ChatTool{Name: "related_keys", Description: "Who is related to a key, computed by warden from stored events (counts only): for an address, the user names it tried, other addresses that tried the same names, and other active addresses in its /24 (/48 for IPv6); for a user, the addresses that used it and the other names those addresses tried.",
				Schema: obj([]string{"key"}, map[string]any{
					"key":          str(`"src_ip:<address>", "user:<name>" or a bare address.`),
					"window_hours": num("How far back, in hours (default 24, max 168)."),
				})},
			run: func(ctx context.Context, s *Service, input json.RawMessage) (toolResult, error) {
				var in struct {
					Key         string `json:"key"`
					WindowHours int    `json:"window_hours"`
				}
				if err := decode(input, &in); err != nil {
					return toolResult{}, err
				}
				q, ip, err := keyQuery(in.Key)
				if err != nil {
					return toolResult{}, err
				}
				st := s.e.Store()
				now := s.e.Now()
				since := now.Add(-window(in.WindowHours, 24, 168))
				count := func(q module.EventQuery, field func(model.Event) string, skip string) (map[string]int, error) {
					q.Since, q.Limit = since, maxScan
					m := map[string]int{}
					err := st.ScanEvents(ctx, q, func(ev model.Event) bool {
						if v := field(ev); v != "" && v != skip && (len(m) < 1000 || m[v] > 0) {
							m[v]++
						}
						return true
					})
					return m, err
				}
				user := func(ev model.Event) string { return ev.User }
				src := func(ev model.Event) string {
					if ev.SrcIP.IsValid() {
						return ev.SrcIP.String()
					}
					return ""
				}
				out := map[string]any{"key": in.Key}
				if ip != "" {
					users, err := count(module.EventQuery{SrcIP: ip}, user, "")
					if err != nil {
						return toolResult{}, err
					}
					out["users_tried"] = topN(users, maxRelated)
					others := map[string]int{}
					for i, u := range topN(users, 5) {
						if i >= 5 {
							break
						}
						m, err := count(module.EventQuery{User: u["value"].(string)}, src, ip)
						if err != nil {
							return toolResult{}, err
						}
						for k, v := range m {
							others[k] += v
						}
					}
					out["other_sources_same_users"] = topN(others, maxRelated)
					addr, _ := netip.ParseAddr(ip)
					bits := 24
					if addr.Is6() {
						bits = 48
					}
					pfx, _ := addr.Prefix(bits)
					near := map[string]int{}
					if top, err := st.TopSources(ctx, module.EventQuery{Since: since}, 1000); err == nil {
						for _, t := range top {
							if a, err := netip.ParseAddr(t.SrcIP); err == nil && pfx.Contains(a) && t.SrcIP != ip {
								near[t.SrcIP] = t.Count
							}
						}
					}
					out["same_prefix"] = map[string]any{"prefix": pfx.String(), "sources": topN(near, maxRelated)}
				} else {
					srcs, err := count(q, src, "")
					if err != nil {
						return toolResult{}, err
					}
					out["sources"] = topN(srcs, maxRelated)
					others := map[string]int{}
					for _, sv := range topN(srcs, 5) {
						m, err := count(module.EventQuery{SrcIP: sv["value"].(string)}, user, q.User)
						if err != nil {
							return toolResult{}, err
						}
						for k, v := range m {
							others[k] += v
						}
					}
					out["other_users_same_sources"] = topN(others, maxRelated)
				}
				return toolResult{Content: llmsafe.Untrusted(out), Summary: "related keys"}, nil
			},
		},
		{
			ChatTool: module.ChatTool{Name: "evidence", Description: "warden's own evidence block for an incident, the facts the analyst judges: counts, success after failures, what was probed, User-Agent classes, network owner, reputation lists, ban state. Trust it over recounting logs.",
				Schema: obj([]string{"id"}, map[string]any{"id": str("Incident id.")})},
			run: func(ctx context.Context, s *Service, input json.RawMessage) (toolResult, error) {
				var in struct {
					ID string `json:"id"`
				}
				if err := decode(input, &in); err != nil {
					return toolResult{}, err
				}
				_, ev, err := s.e.IncidentEvidence(ctx, in.ID)
				if err != nil {
					return toolResult{}, err
				}
				return toolResult{Content: ev.JSON(), Summary: "evidence " + ev.Hash[:min(8, len(ev.Hash))]}, nil
			},
		},
		{
			available: func(s *Service) bool { return s.scorer != nil },
			ChatTool: module.ChatTool{Name: "scores", Description: "The scorer's typed answers for an incident, each with a probability (Jev, shadow mode). Context, not a verdict.",
				Schema: obj([]string{"id"}, map[string]any{"id": str("Incident id.")})},
			run: func(ctx context.Context, s *Service, input json.RawMessage) (toolResult, error) {
				var in struct {
					ID string `json:"id"`
				}
				if err := decode(input, &in); err != nil {
					return toolResult{}, err
				}
				out, err := s.scorer(ctx, in.ID)
				return toolResult{Content: out, Summary: "scores"}, err
			},
		},
		{
			ChatTool: module.ChatTool{Name: "rule_stats", Description: "How one rule has been doing, computed by warden: signals, distinct keys, the analyst or agent verdict mix of its incidents, and what became of the actions it proposed (applied, rejected, reverted, denied).",
				Schema: obj([]string{"rule"}, map[string]any{
					"rule":        str("Rule id, as list_rules shows it."),
					"window_days": num("How far back, in days (default 7, max 30)."),
				})},
			run: func(ctx context.Context, s *Service, input json.RawMessage) (toolResult, error) {
				var in struct {
					Rule       string `json:"rule"`
					WindowDays int    `json:"window_days"`
				}
				if err := decode(input, &in); err != nil {
					return toolResult{}, err
				}
				if in.Rule == "" {
					return toolResult{}, errors.New("rule is required")
				}
				st := s.e.Store()
				now := s.e.Now()
				since := now.Add(-time.Duration(clampInt(in.WindowDays, 7, 30)) * 24 * time.Hour)
				hits, err := st.RuleHits(ctx, since)
				if err != nil {
					return toolResult{}, err
				}
				incs, err := st.FindIncidents(ctx, store.IncidentFilter{Since: since, Limit: 1000})
				if err != nil {
					return toolResult{}, err
				}
				keys, verdicts := map[string]bool{}, map[string]int{}
				n := 0
				for _, inc := range incs {
					if !slices.ContainsFunc(inc.Signals, func(sg model.Signal) bool { return sg.RuleID == in.Rule }) {
						continue
					}
					n++
					keys[inc.Key] = true
					v := "unassessed"
					if inc.Assessment != nil {
						v = inc.Assessment.Verdict
					}
					verdicts[v]++
				}
				rows, total, err := st.ActionsBetween(ctx, since, now, 1000)
				if err != nil {
					return toolResult{}, err
				}
				byStatus := map[string]int{}
				for _, r := range rows {
					if r.Action.By == "rule:"+in.Rule {
						byStatus[string(r.Action.Status)]++
					}
				}
				out := map[string]any{"rule": in.Rule, "since": since, "signals": hits[in.Rule].Hits, "last_signal": hits[in.Rule].Last,
					"incidents": n, "distinct_keys": len(keys), "verdicts": verdicts, "actions_by_status": byStatus,
					"actions_scanned": len(rows), "actions_in_window": total}
				return toolResult{Content: plain(out), Summary: fmt.Sprintf("%s: %d signals", in.Rule, hits[in.Rule].Hits)}, nil
			},
		},
		{
			ChatTool: module.ChatTool{Name: "retro_hunt", Description: "Search the stored past for something new: incidents labelled with a CVE (kind cve), requests whose path contains a string, grouped by source and status class (kind path), or activity from addresses on a feed list (kind feed).",
				Schema: obj([]string{"kind", "value"}, map[string]any{
					"kind":        map[string]any{"type": "string", "enum": []string{"cve", "path", "feed"}},
					"value":       str("A CVE id (CVE-2024-1234), a path fragment (/wp-login.php), or a feed name."),
					"window_days": num("How far back, in days (default 7, max 30)."),
				})},
			run: func(ctx context.Context, s *Service, input json.RawMessage) (toolResult, error) {
				var in struct {
					Kind       string `json:"kind"`
					Value      string `json:"value"`
					WindowDays int    `json:"window_days"`
				}
				if err := decode(input, &in); err != nil {
					return toolResult{}, err
				}
				in.Value = strings.TrimSpace(in.Value)
				if in.Value == "" || len(in.Value) > 200 {
					return toolResult{}, errors.New("value is required (at most 200 characters)")
				}
				st := s.e.Store()
				now := s.e.Now()
				since := now.Add(-time.Duration(clampInt(in.WindowDays, 7, 30)) * 24 * time.Hour)
				switch in.Kind {
				case "cve":
					incs, err := st.FindIncidents(ctx, store.IncidentFilter{Since: since, Limit: 1000})
					if err != nil {
						return toolResult{}, err
					}
					var hits []incidentRow
					for _, inc := range incs {
						if inc.Labels != nil && slices.ContainsFunc(inc.Labels.CVE, func(c string) bool { return strings.EqualFold(c, in.Value) }) {
							hits = append(hits, toIncidentRow(inc))
						}
						if len(hits) >= 50 {
							break
						}
					}
					return toolResult{Content: llmsafe.Untrusted(map[string]any{"cve": in.Value, "incidents": nonNil(hits)}),
						Summary: fmt.Sprintf("%s: %d incidents", in.Value, len(hits))}, nil
				case "path":
					want := strings.ToLower(in.Value)
					groups := map[string]map[string]int{} // source → status class → count
					scanned := 0
					err := st.ScanEvents(ctx, module.EventQuery{Kind: model.KindHTTPRequest, Since: since, Limit: maxScan}, func(ev model.Event) bool {
						scanned++
						if !strings.Contains(strings.ToLower(ev.Fields[model.FieldPath]), want) || !ev.SrcIP.IsValid() {
							return true
						}
						src := ev.SrcIP.String()
						if groups[src] == nil {
							if len(groups) >= 200 {
								return true
							}
							groups[src] = map[string]int{}
						}
						groups[src][statusClass(ev.Fields[model.FieldStatus])]++
						return true
					})
					if err != nil {
						return toolResult{}, err
					}
					rows := []map[string]any{}
					for src, classes := range groups {
						rows = append(rows, map[string]any{"src_ip": src, "status": classes})
					}
					sort.Slice(rows, func(i, j int) bool { return rows[i]["src_ip"].(string) < rows[j]["src_ip"].(string) })
					answered := 0
					for _, c := range groups {
						answered += c["2xx"]
					}
					return toolResult{Content: llmsafe.Untrusted(map[string]any{"path": in.Value, "sources": rows, "answered_2xx": answered, "events_scanned": scanned}),
						Summary: fmt.Sprintf("%d sources, %d answered 2xx", len(groups), answered)}, nil
				case "feed":
					var hash string
					for _, f := range s.e.Feeds() {
						if f.Name == in.Value {
							hash = f.SetHash
						}
					}
					if hash == "" {
						return toolResult{}, fmt.Errorf("no feed named %q with a current set", in.Value)
					}
					prefixes, err := st.FeedSet(ctx, in.Value, hash)
					if err != nil {
						return toolResult{}, err
					}
					var set []netip.Prefix
					for _, p := range prefixes {
						if pf, err := netip.ParsePrefix(p); err == nil {
							set = append(set, pf)
						}
					}
					top, err := st.TopSources(ctx, module.EventQuery{Since: since}, 1000)
					if err != nil {
						return toolResult{}, err
					}
					hits := map[string]int{}
					for _, t := range top {
						a, err := netip.ParseAddr(t.SrcIP)
						if err != nil {
							continue
						}
						if slices.ContainsFunc(set, func(p netip.Prefix) bool { return p.Contains(a) }) {
							hits[t.SrcIP] = t.Count
						}
					}
					return toolResult{Content: plain(map[string]any{"feed": in.Value, "sources": topN(hits, 50)}),
						Summary: fmt.Sprintf("%s: %d sources", in.Value, len(hits))}, nil
				}
				return toolResult{}, errors.New("kind must be cve, path or feed")
			},
		},
		{
			available: func(s *Service) bool { _, ok := s.drafts.(RuleSimulator); return ok },
			ChatTool: module.ChatTool{Name: "simulate_rule", Description: "Replay stored events through a candidate rule and report how often it would have fired, for which keys, and what policy would have decided, without saving anything. Iterate with it before draft_rule.\n\n" + ruleFormat,
				Schema: obj([]string{"yaml"}, map[string]any{
					"yaml":          str("The rule, as YAML."),
					"lookback_days": num("How far back to replay, in days (default 7, max 30)."),
				})},
			run: func(ctx context.Context, s *Service, input json.RawMessage) (toolResult, error) {
				var in struct {
					YAML         string `json:"yaml"`
					LookbackDays int    `json:"lookback_days"`
				}
				if err := decode(input, &in); err != nil {
					return toolResult{}, err
				}
				sim, ok := s.drafts.(RuleSimulator)
				if !ok {
					return toolResult{}, errors.New("rule simulation is not available on this daemon")
				}
				res, err := sim.Simulate(ctx, in.YAML, time.Duration(clampInt(in.LookbackDays, 7, 30))*24*time.Hour)
				if err != nil {
					return toolResult{}, err
				}
				return toolResult{Content: plain(map[string]any{"simulation": res, "saved": false}), Summary: "simulated"}, nil
			},
		},
	}
}

func nonNil[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}
