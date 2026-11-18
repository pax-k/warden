package drafts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/modules/detector/threshold"
	"github.com/pax-k/warden/pkg/model"
)

const (
	maxYAML        = 8000
	maxPending     = 50
	detectorPrefix = "approved:"
)

// ErrInput marks a draft the caller can fix (HTTP 400).
var ErrInput = errors.New("invalid rule draft")

var ruleIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$`)

// Service manages rule drafts for one engine.
type Service struct {
	e   *core.Engine
	log *slog.Logger
	// dir is where approved rules are kept so they survive a restart. Empty
	// means approvals last only for the life of the process (replay).
	dir string
	mu  sync.Mutex // serializes approve/reject/remove
}

// New builds the service. Call Load to re-attach previously approved rules.
func New(e *core.Engine, dir string, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	return &Service{e: e, dir: dir, log: log}
}

// parse validates a draft: exactly one well-formed rule with a safe id that
// does not collide with a loaded rule.
func (s *Service) parse(text string) (threshold.Rule, error) {
	var zero threshold.Rule
	if len(text) > maxYAML {
		return zero, fmt.Errorf("%w: longer than %d characters", ErrInput, maxYAML)
	}
	rules, err := threshold.ParseRules([]byte(text))
	if err != nil {
		return zero, fmt.Errorf("%w: %v", ErrInput, err)
	}
	if len(rules) != 1 {
		return zero, fmt.Errorf("%w: a draft holds exactly one rule, found %d", ErrInput, len(rules))
	}
	r := rules[0]
	if !ruleIDRE.MatchString(r.ID) {
		return zero, fmt.Errorf("%w: id %q must be 3-50 lowercase letters, digits or dashes", ErrInput, r.ID)
	}
	if len(r.Match) == 0 {
		return zero, fmt.Errorf("%w: match is required (a rule that matches every event is almost always a mistake)", ErrInput)
	}
	if r.Propose != nil && r.Propose.Kind != model.ActBlockIP {
		return zero, fmt.Errorf("%w: propose.kind must be block_ip", ErrInput)
	}
	// Drafts are often model-written. Labels (confidence, spoofable) steer
	// policy, so a draft must not choose its own; and a ban must target the
	// event's source, not a field the attacker writes (a user name, a
	// header) that happens to hold someone else's address.
	if r.Labels != nil {
		return zero, fmt.Errorf("%w: labels are set by the operator after review, not in a draft", ErrInput)
	}
	if r.Propose != nil {
		if r.Propose.Target != "" && r.Propose.Target != "src_ip" {
			return zero, fmt.Errorf("%w: propose.target must be src_ip", ErrInput)
		}
		if r.Propose.Target == "" && (len(r.GroupBy) == 0 || r.GroupBy[0] != "src_ip") {
			return zero, fmt.Errorf("%w: a draft that proposes a ban must group by src_ip first (or set propose.target: src_ip)", ErrInput)
		}
	}
	for _, info := range s.e.RuleInfos() {
		if info.ID == r.ID {
			return zero, fmt.Errorf("%w: a rule with id %q is already loaded", ErrInput, r.ID)
		}
	}
	return r, nil
}

// window is the span of stored events a simulation covers.
func (s *Service) window(lookback time.Duration) (since, until time.Time) {
	until = s.e.Now().Add(time.Nanosecond)
	retention := s.e.Config().Pipeline.Retention
	if lookback <= 0 || lookback > retention {
		lookback = retention
	}
	return until.Add(-lookback), until
}

// Simulate validates a draft and replays stored events through it, without saving anything.
func (s *Service) Simulate(ctx context.Context, text string, lookback time.Duration) (*Result, error) {
	r, err := s.parse(text)
	if err != nil {
		return nil, err
	}
	since, until := s.window(lookback)
	return Simulate(ctx, s.e.Store(), s.e.Policy(), []threshold.Rule{r}, since, until)
}

// Create validates, simulates and stores a draft for the operator to review.
func (s *Service) Create(ctx context.Context, text, rationale, by string) (store.RuleDraft, error) {
	var zero store.RuleDraft
	r, err := s.parse(text)
	if err != nil {
		return zero, err
	}
	st := s.e.Store()
	pending, err := st.ListDrafts(ctx, store.DraftPending, maxPending+1)
	if err != nil {
		return zero, err
	}
	if len(pending) >= maxPending {
		return zero, fmt.Errorf("%w: %d drafts are already waiting for review", ErrInput, len(pending))
	}
	for _, p := range pending {
		if p.RuleID == r.ID {
			return zero, fmt.Errorf("%w: a draft with id %q is already waiting for review", ErrInput, r.ID)
		}
	}
	since, until := s.window(0)
	res, err := Simulate(ctx, st, s.e.Policy(), []threshold.Rule{r}, since, until)
	if err != nil {
		return zero, err
	}
	// Store the canonical form, not the submitted text: what the operator
	// reviews is exactly what would be loaded.
	canon, err := yaml.Marshal(r)
	if err != nil {
		return zero, err
	}
	rb, _ := json.Marshal(res)
	now := time.Now().UTC()
	d := store.RuleDraft{ID: model.NewID(now), RuleID: r.ID, YAML: string(canon), Rationale: truncate(rationale, 1000), By: by,
		Status: store.DraftPending, Result: rb, Created: now}
	if err := st.SaveDraft(ctx, d); err != nil {
		return zero, err
	}
	s.e.NotifyRulesChanged()
	return d, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func (s *Service) file(ruleID string) string { return filepath.Join(s.dir, ruleID+".yaml") }

// attach loads one rule into the running pipeline.
func (s *Service) attach(ctx context.Context, r threshold.Rule) error {
	d, err := newDetector(ctx, []threshold.Rule{r})
	if err != nil {
		return err
	}
	return s.e.AddDetector(detectorPrefix+r.ID, d)
}

// Approve attaches a pending draft to the running pipeline and, when a rules
// directory is configured, writes it there so it survives a restart. Its
// proposals are attributed to "rule:<id>", and it starts in monitor mode:
// policy decides as usual but nothing executes until the operator promotes
// it (Promote).
func (s *Service) Approve(ctx context.Context, id string) (store.RuleDraft, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.e.Store()
	d, err := st.GetDraft(ctx, id)
	if err != nil {
		return d, err
	}
	if d.Status != store.DraftPending {
		return d, fmt.Errorf("%w: draft is %s", core.ErrConflict, d.Status)
	}
	// Re-validate: the rule set may have changed since the draft was written.
	r, err := s.parse(d.YAML)
	if err != nil {
		return d, err
	}
	if s.dir != "" {
		if err := os.MkdirAll(s.dir, 0o750); err != nil {
			return d, err
		}
		if err := os.WriteFile(s.file(r.ID), []byte("# Approved rule draft "+d.ID+" (written by warden).\n"+d.YAML), 0o640); err != nil {
			return d, err
		}
	}
	// The mode is set before the detector is attached, so its first signal
	// already decides in monitor.
	mode := d.Mode
	if mode == "" {
		mode = store.ModeMonitor
	}
	s.e.SetDraftMode(r.ID, mode)
	if err := s.attach(ctx, r); err != nil {
		s.e.ClearDraftMode(r.ID)
		if s.dir != "" {
			_ = os.Remove(s.file(r.ID))
		}
		return d, err
	}
	if err := st.SetDraftStatus(ctx, id, store.DraftPending, store.DraftApproved, time.Now().UTC()); err != nil {
		return d, err
	}
	s.log.Info("rule draft approved in monitor mode", "rule", r.ID, "draft", id, "by", d.By, "mode", mode)
	s.e.NotifyRulesChanged()
	return st.GetDraft(ctx, id)
}

// Reject discards a pending draft.
func (s *Service) Reject(ctx context.Context, id string) (store.RuleDraft, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.e.Store()
	if err := st.SetDraftStatus(ctx, id, store.DraftPending, store.DraftRejected, time.Now().UTC()); err != nil {
		if d, gerr := st.GetDraft(ctx, id); gerr == nil {
			return d, fmt.Errorf("%w: draft is %s", core.ErrConflict, d.Status)
		}
		return store.RuleDraft{}, err
	}
	s.e.NotifyRulesChanged()
	return st.GetDraft(ctx, id)
}

// Promote moves an approved draft from monitor to enforce (or back, with
// mode "monitor"). Only the operator calls it; the chat agent has no tool
// for it.
func (s *Service) Promote(ctx context.Context, id, mode string) (store.RuleDraft, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.e.Store()
	d, err := st.GetDraft(ctx, id)
	if err != nil {
		return d, err
	}
	if d.Status != store.DraftApproved {
		return d, fmt.Errorf("%w: draft is %s", core.ErrConflict, d.Status)
	}
	if err := st.SetDraftMode(ctx, id, mode); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return d, err
		}
		return d, fmt.Errorf("%w: %v", ErrInput, err)
	}
	s.e.SetDraftMode(d.RuleID, mode)
	s.log.Info("approved rule mode changed", "rule", d.RuleID, "draft", id, "mode", mode)
	s.e.NotifyRulesChanged()
	return st.GetDraft(ctx, id)
}

// Retire detaches an approved rule and removes its file.
func (s *Service) Retire(ctx context.Context, id string) (store.RuleDraft, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.e.Store()
	d, err := st.GetDraft(ctx, id)
	if err != nil {
		return d, err
	}
	if d.Status != store.DraftApproved {
		return d, fmt.Errorf("%w: draft is %s", core.ErrConflict, d.Status)
	}
	s.e.RemoveDetector(detectorPrefix + d.RuleID)
	s.e.ClearDraftMode(d.RuleID)
	if s.dir != "" {
		if err := os.Remove(s.file(d.RuleID)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return d, err
		}
	}
	if err := st.SetDraftStatus(ctx, id, store.DraftApproved, store.DraftRetired, time.Now().UTC()); err != nil {
		return d, err
	}
	s.log.Info("approved rule retired", "rule", d.RuleID, "draft", id)
	s.e.NotifyRulesChanged()
	return st.GetDraft(ctx, id)
}

// Load re-attaches the approved rules found in the rules directory. A file
// that no longer parses is skipped and logged, never fatal.
func (s *Service) Load(ctx context.Context) {
	if s.dir == "" {
		return
	}
	files, _ := filepath.Glob(filepath.Join(s.dir, "*.yaml"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			s.log.Error("approved rule unreadable", "file", f, "err", err)
			continue
		}
		r, err := s.parse(string(b))
		if err == nil && r.ID != strings.TrimSuffix(filepath.Base(f), ".yaml") {
			err = fmt.Errorf("rule id %q does not match the file name", r.ID)
		}
		// A file with no approved draft behind it (written by hand, or by
		// something else that can write the directory) runs in monitor.
		mode := store.ModeMonitor
		if err == nil {
			if m, ok, merr := s.e.Store().ApprovedDraftMode(ctx, r.ID); merr == nil && ok {
				mode = m
			}
			s.e.SetDraftMode(r.ID, mode)
			if err = s.attach(ctx, r); err != nil {
				s.e.ClearDraftMode(r.ID)
			}
		}
		if err != nil {
			s.log.Error("approved rule skipped", "file", f, "err", err)
			continue
		}
		s.log.Info("approved rule loaded", "rule", r.ID, "mode", mode)
	}
}
