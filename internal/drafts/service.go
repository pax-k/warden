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
	"slices"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/store"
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

// parse validates a draft: exactly one well-formed entry with a safe id
// that does not collide with a loaded rule.
func (s *Service) parse(text string) (*draft, error) {
	if len(text) > maxYAML {
		return nil, fmt.Errorf("%w: longer than %d characters", ErrInput, maxYAML)
	}
	d, err := parseDraft(text)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInput, err)
	}
	if !ruleIDRE.MatchString(d.id) {
		return nil, fmt.Errorf("%w: id %q must be 3-50 lowercase letters, digits or dashes", ErrInput, d.id)
	}
	for _, info := range s.e.RuleInfos() {
		if info.ID == d.id {
			return nil, fmt.Errorf("%w: a rule with id %q is already loaded", ErrInput, d.id)
		}
	}
	// Data sections' rules (yara) run in no detector, so RuleInfos does not
	// list them; and a data draft becomes a pack named after its rule.
	for _, p := range s.e.Packs() {
		if (d.data && p.ID == d.id) || slices.Contains(p.Rules, d.id) {
			return nil, fmt.Errorf("%w: pack %s already has a pack or rule with id %q", ErrInput, p.ID, d.id)
		}
	}
	return d, nil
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
	d, err := s.parse(text)
	if err != nil {
		return nil, err
	}
	since, until := s.window(lookback)
	return d.simulate(ctx, s.e.Store(), s.e.Policy(), since, until)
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
		if p.RuleID == r.id {
			return zero, fmt.Errorf("%w: a draft with id %q is already waiting for review", ErrInput, r.id)
		}
	}
	since, until := s.window(0)
	res, err := r.simulate(ctx, st, s.e.Policy(), since, until)
	if err != nil {
		return zero, err
	}
	// Store the canonical form, not the submitted text: what the operator
	// reviews is exactly what would be loaded.
	canon := r.canon
	rb, _ := json.Marshal(res)
	now := time.Now().UTC()
	d := store.RuleDraft{ID: model.NewID(now), RuleID: r.id, YAML: string(canon), Rationale: truncate(rationale, 1000), By: by,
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

// packsDir is where approved data drafts become packs: packs.d next to the
// rules directory (config.PacksDir), which the pack loader reads.
func (s *Service) packsDir() string { return filepath.Join(filepath.Dir(s.dir), "packs.d") }

func (s *Service) packFile(ruleID string) string { return filepath.Join(s.packsDir(), ruleID+".yaml") }

// writePack writes an approved data draft as a pack of its own, in
// monitor, named after its rule. The pack loader watches the directory and
// reloads.
func (s *Service) writePack(d store.RuleDraft, r *draft) error {
	if s.dir == "" {
		return fmt.Errorf("%w: approving a %s draft needs a data directory", ErrInput, r.section)
	}
	if err := os.MkdirAll(s.packsDir(), 0o750); err != nil {
		return err
	}
	body, err := yaml.Marshal(map[string]*yaml.Node{r.section: r.body})
	if err != nil {
		return err
	}
	head := fmt.Sprintf("# Approved rule draft %s by %s (written by warden).\npack:\n  id: %s\n  version: 1\n  mode: monitor\n  description: %q\n",
		d.ID, oneLine(d.By), r.id, "Approved draft "+d.ID)
	tmp := s.packFile(r.id) + ".tmp"
	if err := os.WriteFile(tmp, append([]byte(head), body...), 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, s.packFile(r.id))
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// attach loads one draft into the running pipeline, through its section.
func (s *Service) attach(r *draft) error {
	d, err := r.unit.Build()
	if err != nil {
		return err
	}
	return s.e.AddDetector(detectorPrefix+r.id, d)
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
	if r.data {
		// A data draft (yara) becomes a pack in monitor; its module reads it.
		mode := d.Mode
		if mode == "" {
			mode = store.ModeMonitor
		}
		s.e.SetDraftMode(r.id, mode)
		if err := s.writePack(d, r); err != nil {
			s.e.ClearDraftMode(r.id)
			return d, err
		}
		if err := st.SetDraftStatus(ctx, id, store.DraftPending, store.DraftApproved, time.Now().UTC()); err != nil {
			return d, err
		}
		s.log.Info("rule draft approved as a pack in monitor mode", "rule", r.id, "draft", id, "by", d.By)
		s.e.NotifyRulesChanged()
		return st.GetDraft(ctx, id)
	}
	if s.dir != "" {
		if err := os.MkdirAll(s.dir, 0o750); err != nil {
			return d, err
		}
		if err := os.WriteFile(s.file(r.id), []byte("# Approved rule draft "+d.ID+" (written by warden).\n"+d.YAML), 0o640); err != nil {
			return d, err
		}
	}
	// The mode is set before the detector is attached, so its first signal
	// already decides in monitor.
	mode := d.Mode
	if mode == "" {
		mode = store.ModeMonitor
	}
	s.e.SetDraftMode(r.id, mode)
	if err := s.attach(r); err != nil {
		s.e.ClearDraftMode(r.id)
		if s.dir != "" {
			_ = os.Remove(s.file(r.id))
		}
		return d, err
	}
	if err := st.SetDraftStatus(ctx, id, store.DraftPending, store.DraftApproved, time.Now().UTC()); err != nil {
		return d, err
	}
	s.log.Info("rule draft approved in monitor mode", "rule", r.id, "draft", id, "by", d.By, "mode", mode)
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
		// An approved data draft's pack (yara).
		if err := os.Remove(s.packFile(d.RuleID)); err != nil && !errors.Is(err, os.ErrNotExist) {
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
	// Approved data drafts are packs (packs.d) the pack loader reads; only
	// their modes (an operator's promotion) are restored here.
	packs, _ := filepath.Glob(filepath.Join(s.packsDir(), "*.yaml"))
	for _, f := range packs {
		id := strings.TrimSuffix(filepath.Base(f), ".yaml")
		if m, ok, err := s.e.Store().ApprovedDraftMode(ctx, id); err == nil && ok {
			s.e.SetDraftMode(id, m)
		}
	}
	files, _ := filepath.Glob(filepath.Join(s.dir, "*.yaml"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			s.log.Error("approved rule unreadable", "file", f, "err", err)
			continue
		}
		r, err := s.parse(string(b))
		if err == nil && r.id != strings.TrimSuffix(filepath.Base(f), ".yaml") {
			err = fmt.Errorf("rule id %q does not match the file name", r.id)
		}
		// A file with no approved draft behind it (written by hand, or by
		// something else that can write the directory) runs in monitor.
		mode := store.ModeMonitor
		if err == nil {
			if m, ok, merr := s.e.Store().ApprovedDraftMode(ctx, r.id); merr == nil && ok {
				mode = m
			}
			s.e.SetDraftMode(r.id, mode)
			if err = s.attach(r); err != nil {
				s.e.ClearDraftMode(r.id)
			}
		}
		if err != nil {
			s.log.Error("approved rule skipped", "file", f, "err", err)
			continue
		}
		s.log.Info("approved rule loaded", "rule", r.id, "mode", mode)
	}
}
