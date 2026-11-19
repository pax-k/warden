package store

import (
	"context"
	"encoding/json"
	"net/netip"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// Role interfaces: what each part of warden needs from the store. Code
// takes the roles it uses instead of *Store, so a second backend (G9) or a
// test double implements only those. A new table goes behind its own role
// here (the decision log, agent runs in A1) rather than becoming more
// methods that callers reach through *Store.

// Events is the event log: appends from the pipeline and reads for queries,
// charts, simulations and evidence.
type Events interface {
	AppendEvent(e model.Event)
	Flush()
	Dropped() uint64
	QueryEvents(ctx context.Context, q module.EventQuery) ([]model.Event, error)
	ScanEvents(ctx context.Context, q module.EventQuery, fn func(model.Event) bool) error
	CountEvents(ctx context.Context, q module.EventQuery) (int, error)
	EventHistogram(ctx context.Context, q module.EventQuery, bucket time.Duration) ([]Bucket, error)
	TopSources(ctx context.Context, q module.EventQuery, limit int) ([]SourceStat, error)
	KindCounts(ctx context.Context, q module.EventQuery) (map[string]int, error)
	SourceCounts(ctx context.Context, since time.Time) (map[netip.Addr]int, error)
}

// Incidents stores incidents (with their assessment) and rule hit counts.
type Incidents interface {
	SaveIncident(ctx context.Context, inc *model.Incident) error
	GetIncident(ctx context.Context, id string) (*model.Incident, error)
	ListIncidents(ctx context.Context, key string, since time.Time, limit int) ([]model.Incident, error)
	PastIncidents(ctx context.Context, key string, limit int) ([]model.Incident, error)
	CountPastIncidents(ctx context.Context, key, exclude string, limit int) (int, error)
	FindIncidents(ctx context.Context, f IncidentFilter) ([]model.Incident, error)
	IncidentSeverities(ctx context.Context, since time.Time) (map[model.Severity]int, error)
	RuleHits(ctx context.Context, since time.Time) (map[string]RuleHit, error)
}

// Actions stores proposed, applied and reverted actions with their receipts.
type Actions interface {
	SaveAction(ctx context.Context, a model.Action, decisionReason string, r *model.Receipt) error
	GetAction(ctx context.Context, id string) (model.Action, *model.Receipt, error)
	GetActionRow(ctx context.Context, id string) (ActionRow, error)
	ListActions(ctx context.Context, status model.ActionStatus, limit int) ([]ActionRow, error)
	ActionsSince(ctx context.Context, status model.ActionStatus, since time.Time) ([]ActionRow, error)
	ActionsFor(ctx context.Context, kind model.ActionKind, target string, status model.ActionStatus) ([]ActionRow, error)
	ActionsBetween(ctx context.Context, since, until time.Time, limit int) ([]ActionRow, int, error)
	FindActions(ctx context.Context, f ActionFilter) ([]ActionRow, error)
	ActiveReceipts(ctx context.Context, now time.Time) ([]model.Receipt, error)
	ActiveBans(ctx context.Context) ([]model.Receipt, error)
	ExpireActions(ctx context.Context, now time.Time) (int64, error)
	Offenses(ctx context.Context, kind model.ActionKind, target string, includeDryRun bool) (int, error)
	RecentAutoActions(ctx context.Context, since time.Time) (int, error)
}

// Findings stores audit runs.
type Findings interface {
	SaveFindings(ctx context.Context, runID string, at time.Time, fs []model.Finding) error
	LatestFindings(ctx context.Context, skipRun string) (string, []model.Finding, error)
}

// Runtimes is the latest runtime inventory (auditor.runtime, E1a), replaced
// by each audit run.
type Runtimes interface {
	SaveRuntimes(ctx context.Context, at time.Time, rs []model.Runtime) error
	LatestRuntimes(ctx context.Context) (time.Time, []model.Runtime, error)
}

// State is the key-value table behind module.StateStore, also used for
// pack modes, backtests and exporter cursors.
type State interface {
	module.StateStore
}

// FeedSets keeps the prefixes of each feed list version applied as a set.
type FeedSets interface {
	SaveFeedSet(ctx context.Context, list, hash string, prefixes []string, now time.Time) error
	FeedSet(ctx context.Context, list, hash string) ([]string, error)
	PruneFeedSets(ctx context.Context, before time.Time, keep map[string]map[string]bool) (int, error)
}

// Outbox is the export queue that exporters follow with a cursor.
type Outbox interface {
	// AppendOutbox replaces earlier rows of the same kind and ref when ref
	// is set (an incident id); "" appends a row that is never replaced.
	AppendOutbox(ctx context.Context, kind, ref string, at time.Time, data []byte) error
	OutboxAfter(ctx context.Context, seq int64, limit int) ([]OutboxRow, error)
	PruneOutbox(ctx context.Context, seq int64, before time.Time) (lost int64, err error)
}

// Keys stores scoped integration keys.
type Keys interface {
	CreateKey(ctx context.Context, name, hash string, scopes []string, now time.Time) error
	ListKeys(ctx context.Context) ([]APIKey, error)
	KeyByHash(ctx context.Context, hash string) (APIKey, error)
	TouchKey(ctx context.Context, name string, now time.Time) error
	RevokeKey(ctx context.Context, name string, now time.Time) error
}

// Drafts stores rule drafts waiting for review.
type Drafts interface {
	SaveDraft(ctx context.Context, d RuleDraft) error
	GetDraft(ctx context.Context, id string) (RuleDraft, error)
	ListDrafts(ctx context.Context, status string, limit int) ([]RuleDraft, error)
	SetDraftStatus(ctx context.Context, id, from, to string, at time.Time) error
	SetDraftMode(ctx context.Context, id, mode string) error
	SetDraftResult(ctx context.Context, id string, result json.RawMessage) error
	ApprovedDraftMode(ctx context.Context, ruleID string) (mode string, ok bool, err error)
	CountDrafts(ctx context.Context, status string) (int, error)
}

// RuleReloads records each rule pack reload.
type RuleReloads interface {
	SaveRuleReload(ctx context.Context, r RuleReload) error
	RuleReloads(ctx context.Context, limit int) ([]RuleReload, error)
}

// Chat stores conversations, messages and their token use.
type Chat interface {
	CreateConversation(ctx context.Context, c Conversation) error
	GetConversation(ctx context.Context, id string) (Conversation, error)
	ListConversations(ctx context.Context, limit int) ([]Conversation, error)
	DeleteConversation(ctx context.Context, id string) error
	AppendChat(ctx context.Context, convID string, m ChatRow, title string) (int, error)
	ChatMessages(ctx context.Context, convID string) ([]ChatRow, error)
	ChatTokensSince(ctx context.Context, since time.Time) (int, error)
}

// Watches stores operator and chat watches.
type Watches interface {
	SaveWatch(ctx context.Context, w Watch) error
	ListWatches(ctx context.Context) ([]Watch, error)
	GetWatch(ctx context.Context, id string) (Watch, error)
	SetWatchFlags(ctx context.Context, id string, enabled, notify bool) error
	MarkWatch(ctx context.Context, id string, count int, fired time.Time) error
	DeleteWatch(ctx context.Context, id string) error
}

// DecisionLog is the record of model decisions (P0c): each assessment with
// its model, evidence hash and answers, and operator labels on them (P0d).
type DecisionLog interface {
	SaveDecision(ctx context.Context, d DecisionRecord) error
	FindDecisions(ctx context.Context, f DecisionFilter) ([]DecisionRecord, error)
	SaveLabel(ctx context.Context, l DecisionLabel) (int64, error)
	FindLabels(ctx context.Context, f LabelFilter) ([]DecisionLabel, error)
	DecisionTokensSince(ctx context.Context, since time.Time) (map[string]int, error)
}

// Agent stores the proactive agent's runs and the inbox items it leaves for
// the operator (A1a, ADR 0010).
type Agent interface {
	SaveRun(ctx context.Context, r AgentRun) error
	Run(ctx context.Context, id string) (AgentRun, error)
	Runs(ctx context.Context, job string, limit int) ([]AgentRun, error)
	AgentTokensSince(ctx context.Context, since time.Time) (map[string]int, error)
	SaveItem(ctx context.Context, it AgentItem) error
	Item(ctx context.Context, id string) (AgentItem, error)
	ItemFor(ctx context.Context, job, ref string) (AgentItem, error)
	Items(ctx context.Context, state string, limit int) ([]AgentItem, error)
	DismissItem(ctx context.Context, id, reason string, at time.Time) error
	SaveFollowup(ctx context.Context, f AgentFollowup) error
	CountFollowups(ctx context.Context, ref string) (int, error)
	DueFollowups(ctx context.Context, now time.Time, limit int) ([]AgentFollowup, error)
	MarkFollowupDone(ctx context.Context, id string) error
}

// Maintenance is retention, row counts, health and shutdown.
type Maintenance interface {
	Prune(ctx context.Context, before time.Time) (int64, error)
	PruneHistory(ctx context.Context, r Retention) (map[string]int64, error)
	// Checkpoint truncates the WAL; IncrementalVacuum returns free pages
	// to the disk (stores created with incremental auto-vacuum); Vacuum
	// rewrites the whole file and switches it to incremental auto-vacuum.
	Checkpoint(ctx context.Context) error
	IncrementalVacuum(ctx context.Context) error
	Vacuum(ctx context.Context) error
	AutoVacuum(ctx context.Context) (string, error)
	Optimize(ctx context.Context) error
	Counts(ctx context.Context, now time.Time) (map[string]int, error)
	WriteErrors() uint64
	// Size is the database and WAL bytes on disk; Dir holds them.
	Size() int64
	Dir() string
	Close() error
}

// Backend is every role. The engine holds one and hands it to the services
// built on it (chat, drafts, packs, ctl); those take only the roles they use.
type Backend interface {
	Events
	Incidents
	Actions
	Findings
	Runtimes
	State
	FeedSets
	Outbox
	Keys
	Drafts
	RuleReloads
	Chat
	Watches
	DecisionLog
	Agent
	Maintenance
}

var _ Backend = (*Store)(nil)
