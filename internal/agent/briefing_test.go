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
	"github.com/pax-k/warden/modules/chat/offline"
	"github.com/pax-k/warden/pkg/model"
)

func offlineAgent(t *testing.T, e *core.Engine) *agent.Agent {
	t.Helper()
	cfg := agentCfg()
	cfg.Module = "chat.offline"
	svc := chat.NewWith(e, &offline.Chat{}, "chat.offline", config.Chat{MaxTurns: 6, Timeout: time.Minute}, nil)
	return agent.New(context.Background(), e, cfg, svc, "", nil)
}

// The briefing replaces the digest: the model's text first, warden's own
// counts after it, and a briefing item in the inbox.
func TestBriefing(t *testing.T) {
	withEngine(t, func(e *core.Engine) {
		ctx := context.Background()
		a := offlineAgent(t, e)
		now := e.Now()
		digest := &model.Report{Kind: model.ReportDigest, Severity: model.SevHigh, Body: "Since …: 3 incidents, 2 actions\n  high: 3\n"}
		rep, err := a.Briefer(ctx, digest, now.Add(-24*time.Hour), now)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Kind != model.ReportDigest || rep.Severity != model.SevHigh || !strings.Contains(rep.Title, "briefing") ||
			!strings.HasPrefix(rep.Body, "Offline briefing") || !strings.Contains(rep.Body, "Counted by warden:\nSince …: 3 incidents") {
			t.Fatalf("report %+v", rep)
		}
		items, _ := e.Store().Items(ctx, store.ItemOpen, 10)
		if len(items) != 1 || items[0].Kind != store.ItemBriefing || items[0].Job != agent.JobBriefing {
			t.Fatalf("items %+v", items)
		}
	})
}

// Dismissing a case as "wrong" labels its assessment reject; "not relevant"
// only closes it.
func TestDismissLabels(t *testing.T) {
	withEngine(t, func(e *core.Engine) {
		ctx := context.Background()
		a := offlineAgent(t, e)
		inc := incidentFor(t, e, "198.51.100.23")
		if _, err := a.RunNow(ctx, agent.JobInvestigate, inc.ID); err != nil {
			t.Fatal(err)
		}
		item, err := e.Store().ItemFor(ctx, agent.JobInvestigate, inc.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.Dismiss(ctx, item.ID, agent.ReasonWrong); err != nil {
			t.Fatal(err)
		}
		ds, _ := e.Store().FindDecisions(ctx, store.DecisionFilter{IncidentID: inc.ID})
		if len(ds) == 0 || len(ds[0].Labels) != 1 || ds[0].Labels[0].Label != "reject" || !strings.Contains(ds[0].Labels[0].Note, "wrong") {
			t.Fatalf("decision labels %+v", ds)
		}
		other := incidentFor(t, e, "198.51.100.77")
		if _, err := a.RunNow(ctx, agent.JobInvestigate, other.ID); err != nil {
			t.Fatal(err)
		}
		it2, _ := e.Store().ItemFor(ctx, agent.JobInvestigate, other.ID)
		if err := a.Dismiss(ctx, it2.ID, agent.ReasonNotRelevant); err != nil {
			t.Fatal(err)
		}
		if ds, _ := e.Store().FindDecisions(ctx, store.DecisionFilter{IncidentID: other.ID}); len(ds) == 0 || len(ds[0].Labels) != 0 {
			t.Fatalf("not relevant labelled: %+v", ds)
		}
	})
}
