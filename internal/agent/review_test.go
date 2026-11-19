package agent_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/agent"
	"github.com/pax-k/warden/internal/chat"
	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

// The A3a proof: unbanning an address a rule banned gives a narrower rule draft
// with its simulation under Suggestions. The recorded model first answers
// with an allowlist, which is refused; it then submits the narrower rule.
func TestReviewAfterReject(t *testing.T) {
	srv := fixtureServer(t, "review_1_draft.sse", "review_2_allowlist.sse", "review_3_submit.sse")
	p := provider(t, srv.URL)
	withEngine(t, func(e *core.Engine) {
		ctx := context.Background()
		svc := chat.NewWith(e, p, "chat.anthropic", config.Chat{MaxTurns: 6, Timeout: time.Minute}, nil)
		a := agent.New(ctx, e, agentCfg(), svc, "", nil)
		applied, _ := e.Store().FindActions(ctx, store.ActionFilter{Status: model.ActionApplied, Limit: 100})
		var act model.Action
		for _, r := range applied {
			if strings.HasPrefix(r.Action.By, "rule:") && r.Action.Kind == model.ActBlockIP {
				act = r.Action
				break
			}
		}
		if act.ID == "" {
			t.Fatalf("no rule ban in the replay: %+v", applied)
		}
		// The operator unbans it: a false positive.
		if n, err := e.Unban(ctx, act.Target); err != nil || n == 0 {
			t.Fatalf("unban: %d %v", n, err)
		}
		r, err := a.RunNowTrigger(ctx, agent.JobReview, act.ID, "feedback")
		if err != nil {
			t.Fatalf("review: %v (%+v)", err, r)
		}
		var refused bool
		for _, s := range r.Trace {
			refused = refused || (s.Tool == "submit_review" && !s.OK && strings.Contains(s.Summary, "never an allowlist"))
		}
		if !refused {
			t.Fatalf("the allowlist answer was not refused: %+v", r.Trace)
		}
		if e.Metrics.Get("warden_agent_review_refused_total") != 1 {
			t.Fatal("refusal not counted")
		}
		items, _ := e.Store().Items(ctx, store.ItemOpen, 10)
		var sug store.AgentItem
		for _, it := range items {
			if it.Kind == store.ItemSuggestion {
				sug = it
			}
		}
		if sug.ID == "" || !strings.Contains(sug.Title, "review-narrow-probe") || !strings.Contains(sug.Body, "Simulation (warden") {
			t.Fatalf("suggestion %+v (items %+v)", sug, items)
		}
		d, err := e.Store().GetDraft(ctx, sug.Ref)
		if err != nil || d.By != "agent:review" || d.Status != store.DraftPending || len(d.Result) == 0 {
			t.Fatalf("draft %+v %v", d, err)
		}
		if strings.Contains(strings.ToLower(sug.Body), "allowlist") || strings.Contains(sug.Body, "never_touch") {
			t.Fatalf("the suggestion mentions an allowlist: %s", sug.Body)
		}
	})
}

// No tool the review can call reduces protection.
func TestReviewToolsAreSafe(t *testing.T) {
	for _, name := range agent.ReviewTools() {
		for _, bad := range []string{"unban", "allow", "never_touch", "config", "policy", "delete", "promote", "enable", "disable"} {
			if strings.Contains(name, bad) {
				t.Errorf("review tool %q", name)
			}
		}
	}
}
