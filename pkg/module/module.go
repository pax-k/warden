// Package module defines the plugin interfaces and the compile-time registry.
// It is part of warden's public, stable API.
package module

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
)

// Config is a module's raw configuration block. *yaml.Node satisfies it.
type Config interface {
	Decode(v any) error
}

// EmptyConfig is used when a module has no configuration block.
type EmptyConfig struct{}

func (EmptyConfig) Decode(any) error { return nil }

// Deps are what the core hands to every module.
type Deps struct {
	Name  string // instance name from config
	Log   *slog.Logger
	Clock clock.Clock
	Host  string
	State StateStore // small persistent key/value (cursors, offsets); may be nil
	// Count adds n to a counter exported on /metrics; the name may carry
	// labels (`warden_x_total{source="auth"}`). May be nil; use Add.
	Count func(name string, n uint64)
}

// Add counts through d.Count when the core provided one. Every new failure
// path in a module (a dropped line, a shed key) is counted this way.
func (d Deps) Add(name string, n uint64) {
	if d.Count != nil {
		d.Count(name, n)
	}
}

// StateStore lets modules persist small bits of state (e.g. a file offset).
type StateStore interface {
	GetState(ctx context.Context, key string) (string, bool, error)
	SetState(ctx context.Context, key, value string) error
}

// Module is implemented by every plugin.
type Module interface {
	// Provision configures the module. It must not start goroutines.
	Provision(ctx context.Context, deps Deps, cfg Config) error
}

// Source produces raw records until ctx is cancelled.
type Source interface {
	Module
	// Run blocks. emit returns false if the record was dropped (backpressure);
	// sources must never block on emit.
	Run(ctx context.Context, emit func(model.RawRecord) bool) error
}

// Parser turns raw records into events.
type Parser interface {
	Module
	Accepts(r *model.RawRecord) bool
	Parse(r *model.RawRecord) ([]model.Event, error)
}

// KindEmitter is optionally implemented by parsers (and other modules that
// make events) to declare the event kinds they emit. Every kind must be
// declared in model.Kinds (model.KnownKind).
type KindEmitter interface {
	Emits() []string
}

// Enricher adds facts to events between parsing and detection (e.g.
// geo.country). It runs on the hot path: Enrich must be fast and must not do
// I/O. It may add or set Fields entries but must not change other fields.
type Enricher interface {
	Module
	Enrich(e *model.Event)
}

// Runner is implemented by modules with background work, such as reloading
// a data file. The engine calls Run once after provisioning, in its own
// goroutine, and cancels ctx on shutdown.
type Runner interface {
	Run(ctx context.Context) error
}

// Detector observes events and emits signals. Observe is called from a single
// goroutine, so detectors may keep unsynchronized state, but must be fast.
type Detector interface {
	Module
	Observe(e *model.Event) []model.Signal
}

// Actuator executes actions. It runs inside the privileged enforcer.
type Actuator interface {
	Module
	Kinds() []model.ActionKind
	Apply(ctx context.Context, a model.Action) (model.Receipt, error)
	Revert(ctx context.Context, r model.Receipt) error
	// Reconcile makes the live state match the given active receipts
	// (e.g. after a reboot flushed nftables).
	Reconcile(ctx context.Context, active []model.Receipt) error
}

// Toolbox is the read-only view the analyst may query. There are deliberately
// no mutating methods.
type Toolbox interface {
	QueryEvents(ctx context.Context, q EventQuery) ([]model.Event, error)
	ActiveBans(ctx context.Context) ([]model.Receipt, error)
	PastIncidents(ctx context.Context, key string, limit int) ([]model.Incident, error)
	HostFacts(ctx context.Context) (map[string]string, error)
	// CVEInfo returns CISA KEV and FIRST EPSS facts for CVE ids (empty
	// without enricher.cve data).
	CVEInfo(ctx context.Context, ids []string) ([]model.CVEFact, error)
	// Evidence returns warden's own, code-computed facts about the incident
	// (counts, success after failures, path and User-Agent classes, network
	// owner, ban state) as indented JSON. Models should judge these facts
	// rather than recount raw log lines.
	Evidence(ctx context.Context, inc *model.Incident) (string, error)
}

// EventQuery filters stored events.
type EventQuery struct {
	SrcIP string
	User  string
	Kind  string
	Since time.Time
	Limit int
	// Until, if set, is an exclusive upper time bound.
	Until time.Time
	// Source filters by source instance name.
	Source string
	// Text is a case-insensitive substring match on the raw line.
	Text string
	// Container filters by the container field (R7).
	Container string
	// Cursor continues a previous query: pass the Cursor of its last row to
	// get the next (older) page.
	Cursor string
}

// RuleInfo describes one detection rule for display.
type RuleInfo struct {
	ID          string         `json:"id"`
	Detector    string         `json:"detector,omitempty"`
	Description string         `json:"description,omitempty"`
	Severity    model.Severity `json:"severity"`
	// Summary is a one-line human description of the condition.
	Summary string `json:"summary"`
	// Proposes is the action kind the rule suggests when it fires, if any.
	Proposes model.ActionKind `json:"proposes,omitempty"`
	// YAML is the rule definition, when the detector has one.
	YAML string `json:"yaml,omitempty"`
	// Pack, PackVersion and Source identify the rule pack the rule comes from
	// (empty for rules from detector config, rule_files or approved drafts).
	Pack        string `json:"pack,omitempty"`
	PackVersion int    `json:"pack_version,omitempty"`
	Source      string `json:"source,omitempty"`
	// Mode is "monitor" (decides but never executes) or "enforce"; empty
	// means enforce.
	Mode string `json:"mode,omitempty"`
}

// RuleLister is optionally implemented by detectors that can describe their rules.
type RuleLister interface {
	Rules() []RuleInfo
}

// Analyst assesses incidents (typically via an LLM).
type Analyst interface {
	Module
	Assess(ctx context.Context, inc *model.Incident, tb Toolbox) (*model.Assessment, error)
	// Summarize writes a short human summary of audit findings.
	Summarize(ctx context.Context, findings []model.Finding) (string, error)
}

// Scorer answers a fixed, versioned set of typed questions about an
// incident's evidence (J1, scorer.jev). It sees only the scorer state the
// engine builds (no addresses, user names, paths or raw lines) and never
// proposes actions.
type Scorer interface {
	Module
	Score(ctx context.Context, st ScorerState) (*model.Scores, error)
}

// ScorerState is what a scorer may send: the JSON object and its hash.
type ScorerState struct {
	State json.RawMessage
	Hash  string
}

// Auditor inspects the host. It must be read-only.
type Auditor interface {
	Module
	Audit(ctx context.Context) ([]model.Finding, error)
}

// RuntimeReporter is implemented by auditors that also take an inventory of
// the programs that run (auditor.runtime). The engine stores the inventory
// of each audit run, after Audit returns.
type RuntimeReporter interface {
	Runtimes() []model.Runtime
}

// Exporter ships OCSF records to a SIEM or log pipeline (ADR 0008 §5). The
// engine reads them from the store past a persisted cursor and moves the
// cursor only after Export returns nil, so delivery is at least once; an
// exporter never slows the pipeline.
type Exporter interface {
	Module
	// Export delivers one batch, all or nothing. Records carry a stable id
	// for deduplication.
	Export(ctx context.Context, batch []ExportRecord) error
}

// ExportRecord is one OCSF event.
type ExportRecord struct {
	ID   string         `json:"id"`
	Time time.Time      `json:"time"`
	OCSF map[string]any `json:"ocsf"`
}

// ReportFilter is implemented by notifiers that choose which report kinds
// they receive. Notifiers without it get every kind except operator
// feedback (model.FeedbackReport).
type ReportFilter interface {
	Wants(kind model.ReportKind) bool
}

// Notifier delivers reports.
type Notifier interface {
	Module
	Notify(ctx context.Context, r model.Report) error
}

// Factory creates a fresh module instance.
type Factory func() Module

var (
	regMu    sync.RWMutex
	registry = map[string]Factory{}
)

// Register adds a module factory. Call it from init(). Panics on duplicates.
func Register(id string, f Factory) {
	regMu.Lock()
	defer regMu.Unlock()
	if _, dup := registry[id]; dup {
		panic("module: duplicate registration of " + id)
	}
	registry[id] = f
}

// New instantiates a registered module.
func New(id string) (Module, error) {
	regMu.RLock()
	f, ok := registry[id]
	regMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("module %q is not registered (built without it?)", id)
	}
	return f(), nil
}

// IDs lists registered modules, sorted.
func IDs() []string {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]string, 0, len(registry))
	for id := range registry {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
