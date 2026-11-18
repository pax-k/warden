package report

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

type plainN struct {
	mu  sync.Mutex
	got []model.ReportKind
}

func (p *plainN) Provision(context.Context, module.Deps, module.Config) error { return nil }
func (p *plainN) Notify(_ context.Context, r model.Report) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.got = append(p.got, r.Kind)
	return nil
}

type filterN struct{ plainN }

func (f *filterN) Wants(k model.ReportKind) bool {
	return k == model.ReportIncident || model.FeedbackReport(k)
}

// TestFilteredDelivery: a report below the alert threshold reaches only
// notifiers that filter for themselves; operator feedback too; everything
// else reaches plain notifiers as before.
func TestFilteredDelivery(t *testing.T) {
	plain, filt := &plainN{}, &filterN{}
	r := New([]Named{{Name: "plain", N: plain}, {Name: "filter", N: filt}}, slog.Default())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	r.SendFiltered(model.Report{Kind: model.ReportIncident}) // below the alert threshold
	r.Send(model.Report{Kind: model.ReportIncident})         // an alert
	r.Send(model.Report{Kind: model.ReportRejected})         // operator feedback
	r.Send(model.Report{Kind: model.ReportDigest})           // the filter does not want digests
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done
	if len(plain.got) != 2 || plain.got[0] != model.ReportIncident || plain.got[1] != model.ReportDigest {
		t.Fatalf("plain notifier: %v (want the alert and the digest only)", plain.got)
	}
	if len(filt.got) != 3 {
		t.Fatalf("filtering notifier: %v (want both incidents and the feedback)", filt.got)
	}
}
