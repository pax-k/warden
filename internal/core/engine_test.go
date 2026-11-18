package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/enforcer"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/modules/actuator/dryrun"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"

	_ "github.com/pax-k/warden/modules/detector/threshold"
	_ "github.com/pax-k/warden/modules/parser/sshd"
)

const cfgYAML = `
host: test
parsers: [{module: parser.sshd}]
detectors:
  - module: detector.threshold
    config:
      rules:
        - id: ssh-bruteforce
          match: {kind: auth.fail}
          group_by: src_ip
          count: 3
          window: 10m
          severity: high
          propose: {kind: block_ip}
policy:
  mode: enforce
  default: ask
enforcer:
  actuators: [{module: actuator.dryrun}]
`

func newTestEngine(t *testing.T, yaml string) (*Engine, *store.Store, *dryrun.Actuator) {
	t.Helper()
	ctx := context.Background()
	cfg, err := config.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "w.db"), store.Options{Lossless: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	act := dryrun.New()
	_ = act.Provision(ctx, module.Deps{Log: slog.Default(), Clock: clock.Real{}}, module.EmptyConfig{})
	enf, _ := enforcer.NewLocal([]module.Actuator{act}, cfg.NeverTouch(), 0, clock.Real{}, slog.Default())
	e, err := New(ctx, cfg, Options{Store: st, Enforcer: enf, Sources: []NamedSource{}})
	if err != nil {
		t.Fatal(err)
	}
	return e, st, act
}

func bruteforce(ctx context.Context, e *Engine, ip string, n int) {
	for i := range n {
		e.process(ctx, model.RawRecord{Tag: "sshd", Line: fmt.Sprintf("Nov 18 10:00:0%d h sshd[1]: Failed password for root from %s port 1 ssh2", i, ip)})
	}
}

func TestApproveAndUnban(t *testing.T) {
	ctx := context.Background()
	e, st, act := newTestEngine(t, cfgYAML)

	bruteforce(ctx, e, "198.51.100.7", 4)
	pending, _ := st.ListActions(ctx, model.ActionPending, 10)
	if len(pending) != 1 {
		t.Fatalf("want 1 pending action (default: ask), got %d", len(pending))
	}
	if len(act.Active()) != 0 {
		t.Fatal("nothing should be applied before approval")
	}
	a, err := e.Approve(ctx, pending[0].ID)
	if err != nil || a.Status != model.ActionApplied {
		t.Fatalf("approve: %v %+v", err, a)
	}
	if _, ok := act.Active()["198.51.100.7"]; !ok {
		t.Fatal("approved action not applied")
	}
	if _, err := e.Approve(ctx, pending[0].ID); err != ErrNotPending {
		t.Fatalf("double approve should fail, got %v", err)
	}
	if n, err := e.Unban(ctx, "198.51.100.7"); err != nil || n != 1 {
		t.Fatalf("unban: %d %v", n, err)
	}
	if len(act.Active()) != 0 {
		t.Fatal("unban did not revert")
	}
	if s, err := e.Status(ctx); err != nil || s.Counts["actions_pending"] != 0 {
		t.Fatalf("status: %+v %v", s, err)
	}
}

func TestDigest(t *testing.T) {
	ctx := context.Background()
	e, st, _ := newTestEngine(t, cfgYAML)
	before := time.Now().Add(-time.Minute)
	if rep, err := e.buildDigest(ctx, before, time.Now()); err != nil || rep != nil {
		t.Fatalf("empty period should produce no digest: %v %v", rep, err)
	}
	bruteforce(ctx, e, "198.51.100.8", 4)
	st.Flush()
	// Incidents are timestamped from the log line (Nov 18), so cover that.
	since := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	rep, err := e.buildDigest(ctx, since, time.Now().Add(time.Minute))
	if err != nil || rep == nil {
		t.Fatalf("digest: %v %v", rep, err)
	}
	if rep.Kind != model.ReportDigest || len(rep.Actions) != 1 || !strings.Contains(rep.Body, "1 incidents, 1 actions") || !strings.Contains(rep.Body, "high: 1") {
		t.Fatalf("unexpected digest: %+v\n%s", rep, rep.Body)
	}
}

// A busy day: the digest counts every action but lists only the newest.
func TestDigestCapsListedActions(t *testing.T) {
	ctx := context.Background()
	e, st, _ := newTestEngine(t, cfgYAML)
	now := time.Now()
	n := digestMaxActions + 5
	for i := range n {
		at := now.Add(time.Duration(i-n) * time.Second)
		a := model.Action{ID: model.NewID(at), Kind: model.ActBlockIP, Target: fmt.Sprintf("198.51.100.%d", i%250), TTL: time.Hour, Status: model.ActionDryRun, Created: at}
		if err := st.SaveAction(ctx, a, "", nil); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := e.buildDigest(ctx, now.Add(-time.Hour), now)
	if err != nil || rep == nil {
		t.Fatalf("digest: %v %v", rep, err)
	}
	if len(rep.Actions) != digestMaxActions || !strings.Contains(rep.Title, fmt.Sprintf("%d actions", n)) || !strings.Contains(rep.Body, "and 5 more") {
		t.Fatalf("unexpected digest (%d listed): %s\n%s", len(rep.Actions), rep.Title, rep.Body)
	}
}

// Unban finds a target's ban however many other bans are active.
func TestUnbanFindsOldBan(t *testing.T) {
	ctx := context.Background()
	e, st, act := newTestEngine(t, cfgYAML)
	bruteforce(ctx, e, "198.51.100.7", 4)
	pending, _ := st.ListActions(ctx, model.ActionPending, 10)
	if _, err := e.Approve(ctx, pending[0].ID); err != nil {
		t.Fatal(err)
	}
	// Newer applied bans on other targets would have pushed it out of a
	// newest-N window.
	now := time.Now()
	for i := range 50 {
		at := now.Add(time.Duration(i+1) * time.Second)
		a := model.Action{ID: model.NewID(at), Kind: model.ActBlockIP, Target: fmt.Sprintf("203.0.113.%d", i), TTL: time.Hour, Status: model.ActionApplied, Created: at}
		if err := st.SaveAction(ctx, a, "", &model.Receipt{ActionID: a.ID, Kind: a.Kind, Target: a.Target, Applied: at, Expires: at.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := e.Unban(ctx, "198.51.100.7"); err != nil || n != 1 {
		t.Fatalf("unban: %d %v", n, err)
	}
	if _, ok := act.Active()["198.51.100.7"]; ok {
		t.Fatal("unban did not revert")
	}
}

// fakeAuditor returns whatever findings the test sets.
type fakeAuditor struct{}

var fakeFindings []model.Finding

func (fakeAuditor) Provision(context.Context, module.Deps, module.Config) error { return nil }
func (fakeAuditor) Audit(context.Context) ([]model.Finding, error)              { return fakeFindings, nil }

type failingAuditor struct{}

func (failingAuditor) Provision(context.Context, module.Deps, module.Config) error { return nil }
func (failingAuditor) Audit(context.Context) ([]model.Finding, error) {
	return nil, errors.New("permission denied")
}

func init() {
	module.Register("auditor.fake", func() module.Module { return fakeAuditor{} })
	module.Register("auditor.failing", func() module.Module { return failingAuditor{} })
}

func TestAuditDiff(t *testing.T) {
	ctx := context.Background()
	e, _, _ := newTestEngine(t, cfgYAML+"auditors: [{module: auditor.fake, name: fake}, {module: auditor.failing}]\n")
	a := model.Finding{CheckID: "a", Severity: model.SevHigh, Title: "A"}
	b := model.Finding{CheckID: "b", Severity: model.SevLow, Title: "B"}
	c := model.Finding{CheckID: "c", Severity: model.SevMedium, Title: "C"}

	fakeFindings = []model.Finding{a, b}
	r1, err := e.RunAudit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// First run: everything is new, including the failing auditor's finding.
	if len(r1.Findings) != 3 || len(r1.Added) != 3 || len(r1.Resolved) != 0 {
		t.Fatalf("run 1: %+v", r1)
	}
	if r1.Findings[0].CheckID != "a" || r1.Findings[0].Auditor != "fake" {
		t.Fatalf("findings should be sorted by severity and attributed: %+v", r1.Findings[0])
	}

	fakeFindings = []model.Finding{a, c}
	r2, err := e.RunAudit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(r2.Added) != 1 || r2.Added[0].CheckID != "c" || len(r2.Resolved) != 1 || r2.Resolved[0].CheckID != "b" {
		t.Fatalf("run 2 diff: added=%+v resolved=%+v", r2.Added, r2.Resolved)
	}
	if !strings.Contains(r2.Report.Body, "1 new, 1 resolved") {
		t.Fatalf("report body:\n%s", r2.Report.Body)
	}
}

func TestAuditSummaryKept(t *testing.T) {
	ctx := context.Background()
	e, _, _ := newTestEngine(t, cfgYAML+"auditors: [{module: auditor.fake, name: fake}]\n"+
		"analyst: {enabled: true, module: analyst.counting}\naudit: {summarize: true}\n")
	if n, err := e.LastAuditNote(ctx); err != nil || n != nil {
		t.Fatalf("before any audit: %+v %v", n, err)
	}
	fakeFindings = []model.Finding{{CheckID: "a", Severity: model.SevHigh, Title: "A"}}
	r, err := e.RunAudit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n, err := e.LastAuditNote(ctx)
	if err != nil || n == nil || n.RunID != r.RunID || n.Summary != "1 findings; fix A first" || n.By != "analyst.counting" {
		t.Fatalf("kept summary: %+v %v (run %s)", n, err, r.RunID)
	}
}

// countingAnalyst records what it was asked.
type countingAnalyst struct{}

var analystCalls []string // evidence JSON seen per call

func (countingAnalyst) Provision(context.Context, module.Deps, module.Config) error { return nil }
func (countingAnalyst) Summarize(_ context.Context, fs []model.Finding) (string, error) {
	return fmt.Sprintf("%d findings; fix %s first", len(fs), fs[0].Title), nil
}
func (countingAnalyst) Assess(ctx context.Context, inc *model.Incident, tb module.Toolbox) (*model.Assessment, error) {
	ev, err := tb.Evidence(ctx, inc)
	if err != nil {
		return nil, err
	}
	analystCalls = append(analystCalls, ev)
	return &model.Assessment{Verdict: "malicious", Confidence: 0.9, Summary: "ok"}, nil
}

func init() { module.Register("analyst.counting", func() module.Module { return countingAnalyst{} }) }

func TestAnalystSkipsUnchangedEvidence(t *testing.T) {
	ctx := context.Background()
	analystCalls = nil
	e, st, _ := newTestEngine(t, cfgYAML+"analyst: {enabled: true, module: analyst.counting, min_severity: high}\n")
	bruteforce(ctx, e, "198.51.100.70", 4)
	st.Flush()
	incs, _ := st.ListIncidents(ctx, "src_ip:198.51.100.70", time.Time{}, 1)
	if len(incs) != 1 {
		t.Fatalf("want 1 incident, got %d", len(incs))
	}
	id := incs[0].ID
	e.analyst.handle(ctx, id)
	if len(analystCalls) != 1 || !strings.Contains(analystCalls[0], `"failed_logins": "4"`) {
		t.Fatalf("first assessment should see the evidence: %v", analystCalls)
	}
	inc, _ := st.GetIncident(ctx, id)
	if inc.Assessment == nil || inc.Assessment.EvidenceHash == "" {
		t.Fatalf("assessment should record the evidence hash: %+v", inc.Assessment)
	}
	e.analyst.handle(ctx, id) // nothing new
	if len(analystCalls) != 1 {
		t.Fatalf("unchanged evidence was assessed again (%d calls)", len(analystCalls))
	}
	// New events change the evidence: assessed again.
	e.process(ctx, model.RawRecord{Tag: "sshd", Line: "Nov 18 10:00:09 h sshd[1]: Accepted password for root from 198.51.100.70 port 1 ssh2"})
	st.Flush()
	e.analyst.handle(ctx, id)
	if len(analystCalls) != 2 || !strings.Contains(analystCalls[1], `"success_after_failures": true`) {
		t.Fatalf("changed evidence should be assessed: %v", analystCalls)
	}
}

// Regression: the analyst must see the event that triggered the incident,
// even though events are written to the store asynchronously in batches.
func TestEvidenceIncludesTriggeringEvent(t *testing.T) {
	ctx := context.Background()
	analystCalls = nil
	e, st, _ := newTestEngine(t, cfgYAML+"analyst: {enabled: true, module: analyst.counting, min_severity: high}\n")
	bruteforce(ctx, e, "198.51.100.71", 3)
	e.process(ctx, model.RawRecord{Tag: "sshd", Line: "Nov 18 10:00:09 h sshd[1]: Accepted password for root from 198.51.100.71 port 1 ssh2"})
	// No st.Flush() here on purpose.
	incs, _ := st.ListIncidents(ctx, "src_ip:198.51.100.71", time.Time{}, 1)
	if len(incs) != 1 {
		t.Fatalf("want 1 incident, got %d", len(incs))
	}
	e.analyst.handle(ctx, incs[0].ID)
	if len(analystCalls) != 1 || !strings.Contains(analystCalls[0], `"success_after_failures": true`) {
		t.Fatalf("evidence missed the triggering event: %v", analystCalls)
	}
}
