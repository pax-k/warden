package chat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/module"
)

// RuleDrafter queues a proposed detection rule for the operator's review.
type RuleDrafter interface {
	Create(ctx context.Context, yaml, rationale, by string) (store.RuleDraft, error)
}

// WatchCreator creates a dashboard watch.
type WatchCreator interface {
	CreateWatch(ctx context.Context, w store.Watch) (store.Watch, error)
}

// SetDrafts enables the draft_rule tool.
func (s *Service) SetDrafts(d RuleDrafter) { s.drafts = d }

// SetWatches enables the create_watch tool.
func (s *Service) SetWatches(w WatchCreator) { s.watches = w }

const ruleFormat = `A rule is YAML with these fields:
  id: lowercase-with-dashes, unique
  description: one sentence
  match: {field: glob, ...}      # all must match; globs: * matches anything (also /), ? one char; "a|b" matches either; fields: kind, src_ip, user, source, plus parser fields such as status, path, method, ua, ua_class (scanner|tool|bot|browser|empty|other), service, and when GeoIP is on geo.country, geo.asn, geo.org, geo.hosting ("true") (see raw events)
  when: 'user != "git"'            # optional expr-lang condition over the same fields; dotted names as fields["geo.country"]
  group_by: src_ip               # count per value of this field, or a list such as [src_ip, user]
  distinct: user                 # optional: count distinct values of this field instead of events
  count: 10                      # fire when the count reaches this within the window
  window: 5m                     # also accepted as timespan
  severity: low | medium | high | critical
  labels: {confidence: 2, spoofable: 0, attack: [T1110.001]}   # optional: confidence 0-3 that a match is malicious, spoofable 0-3 how easily the source could be forged, MITRE ATT&CK technique ids
  propose: {kind: block_ip, ttl: 1h}   # optional; omit to alert only. ttl 0 lets policy escalation choose.
  then: {match: {field: glob}}   # optional: sequence rule. Fires only when an event matching then.match arrives for a key that already has count matching events within the window (e.g. kind: auth.ok after auth.fail). The then event is not counted.`

// yaraFormat is the YARA draft form (I8c).
const yaraFormat = `To draft a YARA rule for files (warden scan) instead, send:
  yara:
    author: who wrote the rule
    license: its licence, e.g. MIT
    source: |
      rule name_in_snake_case { meta: description = "..." severity = "high" strings: $a = "..." condition: $a }
One rule, within yargo's YARA subset (no modules such as pe, elf, math or hash). Its rule id is its name with - for _. warden never reads files itself: there is no simulation over events; the scan job runs a clean scan over scan.roots on its next nightly run and the draft then shows how many files the rule matches. On a clean site every match is a false positive, so keep strings specific. Only the operator approves it, and it starts in monitor.`

// extraTools are the rule-draft and watch tools. Like propose_block they only
// create records for the operator; they never change what warden does.
func extraTools() []tool {
	return []tool{
		{
			write:     true,
			available: func(s *Service) bool { return s.drafts != nil },
			ChatTool: module.ChatTool{Name: "draft_rule", Description: "Draft one new detection rule for the operator to review. warden validates it, replays the stored events through it, and puts the draft with that simulation in the review queue on the Rules page. Nothing is loaded until the operator approves it. The result includes the simulation (how often it would have fired, for which keys, and how many addresses policy would have blocked, asked about or refused), so check it: a rule that would have fired for many distinct sources, or for never_touch addresses, is probably too broad and should be tightened in a new draft. Look at real events with query_events first so the match fields and thresholds fit what the logs actually contain. Once approved, a rule's proposals are treated like any other rule's and may block automatically under the policy, so prefer narrow matches and conservative thresholds.\n\n" + ruleFormat + "\n\n" + yaraFormat,
				Schema: obj([]string{"yaml", "rationale"}, map[string]any{
					"yaml":      str("The rule as YAML: a single rule mapping, or a yara: draft (see the description)."),
					"rationale": str("Two or three sentences for the operator: what this detects, the evidence that motivated it, and the risk of false positives."),
				})},
			run: func(ctx context.Context, s *Service, input json.RawMessage) (toolResult, error) {
				var in struct {
					YAML      string `json:"yaml"`
					Rationale string `json:"rationale"`
				}
				if err := decode(input, &in); err != nil {
					return toolResult{}, err
				}
				if s.drafts == nil {
					return toolResult{}, errors.New("rule drafts are not available on this daemon")
				}
				if in.Rationale == "" {
					return toolResult{}, errors.New("rationale is required")
				}
				d, err := s.drafts.Create(ctx, in.YAML, in.Rationale, s.actor(ctx))
				if err != nil {
					return toolResult{}, err
				}
				out := map[string]any{"draft_id": d.ID, "rule_id": d.RuleID, "status": d.Status, "simulation": d.Result,
					"next": "Waiting for the operator to review it on the Rules page. The rule is not active."}
				return toolResult{Content: plain(out), Summary: fmt.Sprintf("%s: awaiting review", d.RuleID), Card: &Card{Type: "rule_draft", ID: d.ID}}, nil
			},
		},
		watchTool(),
	}
}
