// Package model defines warden's domain types. It is part of the public,
// stable API used by modules.
//
// Flow: RawRecord → Event → Signal → Incident → Proposal → Decision → Action → Receipt.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"strings"
	"time"
)

// RawRecord is one unparsed record from a Source (a log line, a journal entry).
type RawRecord struct {
	Source string            // module instance name, e.g. "auth"
	Tag    string            // parser routing hint, e.g. "sshd", "nginx"
	Time   time.Time         // zero if the source does not know; parser decides
	Line   string            // UNTRUSTED
	Meta   map[string]string // source-specific (journald fields, file path…)
}

// Event is a normalized observation. Kind is one of the kinds declared in
// kinds.go; well-known Fields names are the Field* constants there.
type Event struct {
	ID     string            `json:"id"`
	Time   time.Time         `json:"time"`
	Source string            `json:"source"`
	Kind   string            `json:"kind"`
	SrcIP  netip.Addr        `json:"src_ip,omitzero"`
	User   string            `json:"user,omitempty"`
	Fields map[string]string `json:"fields,omitempty"`
	Raw    string            `json:"raw"` // UNTRUSTED: never interpret
}

// Field returns a named attribute, including the well-known ones.
func (e *Event) Field(name string) string {
	switch name {
	case "src_ip":
		if e.SrcIP.IsValid() {
			return e.SrcIP.String()
		}
		return ""
	case "user":
		return e.User
	case "kind":
		return e.Kind
	case "source":
		return e.Source
	}
	return e.Fields[name]
}

// Signal is a detector hit.
type Signal struct {
	ID       string     `json:"id"`
	Time     time.Time  `json:"time"`
	RuleID   string     `json:"rule_id"`
	Severity Severity   `json:"severity"`
	Key      string     `json:"key"` // correlation key, e.g. "ip:1.2.3.4"
	Summary  string     `json:"summary"`
	EventIDs []string   `json:"event_ids,omitempty"`
	Proposes []Proposal `json:"proposes,omitempty"`
	Labels   *Labels    `json:"labels,omitempty"`
	// Entities are concrete things the signal is about besides its key,
	// which warden derived itself: a file the scanner flagged and a
	// detector tied to the key, or a process id the kernel recorded. The
	// correlator joins a signal to an open incident with another key when
	// they share one (see internal/correlate). Never parsed from a key.
	Entities []Entity `json:"entities,omitempty"`
}

// Entity kinds. An incident holds file, dir, pid and ppid entities (a ppid
// is held as a pid); a new signal finds an incident through its cwd, exe or
// crashed entities.
const (
	EntityFile    = "file"    // a flagged file tied to the key (detector.filetraffic)
	EntityDir     = "dir"     // its folder, unless that is a webroot (detector.filetraffic)
	EntityPID     = "pid"     // a process the signal's exec started
	EntityPPID    = "ppid"    // the process that ran the signal's exec
	EntityCwd     = "cwd"     // the exec's working directory: finds the folder of a held file
	EntityExe     = "exe"     // the exec's program: finds a held file
	EntityCrashed = "crashed" // a process that crashed: finds a held pid
)

// Entity is one thing a signal is about. Value is compared whole, never
// split or parsed.
type Entity struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	// At dates the entity. For a file or dir: the upload that tied the
	// file to the key (the requester's last upload POST before it was
	// written); zero for a tie through a later request for the file. The
	// newest upload tie holds the file and its folder. For crashed: when the
	// process started, from the fault's own uptime; zero when the log has
	// none, and then the crash links nothing.
	At time.Time `json:"at,omitzero"`
	// Until is when a crashed process ended.
	Until time.Time `json:"until,omitzero"`
	// Hash is a flagged file's SHA-256 (file and dir).
	Hash string `json:"hash,omitempty"`
}

// Link records why a signal with another key joined an incident: the
// entity it shares with a signal already there.
type Link struct {
	Time   time.Time `json:"time"`
	Signal string    `json:"signal"` // the joining signal's id
	Rule   string    `json:"rule"`
	Key    string    `json:"key"` // the joining signal's own key
	Via    string    `json:"via"` // file, dir or pid
	Value  string    `json:"value"`
	// Anchor is the rule of the incident's signal that held the entity.
	Anchor string `json:"anchor"`
	// Reason says why the entity points at this incident: the requester
	// tie it follows, or the process lifetime that places a crashed pid
	// with the exec that held it.
	Reason string `json:"reason,omitempty"`
}

// MaxIncidentLinks bounds Incident.Links.
const MaxIncidentLinks = 50

// Labels describe how much a rule's signal can be trusted and what it is
// about. They travel from rule to signal, proposal, incident and evidence,
// and policy rules can match them.
type Labels struct {
	// Confidence that a fire is a real attack: 1 low, 2 medium, 3 high
	// (0: not stated, treated as low).
	Confidence int `json:"confidence,omitempty" yaml:"confidence"`
	// Spoofable is how easily the key can be forged or framed: 0 not at all
	// (e.g. a completed TCP handshake), up to 3 (e.g. a forged header).
	Spoofable int `json:"spoofable,omitempty" yaml:"spoofable"`
	// Attack lists MITRE ATT&CK technique IDs, e.g. T1110.001.
	Attack []string `json:"attack,omitempty" yaml:"attack"`
	// AttackVersion is the ATT&CK release the IDs refer to, e.g. "v19".
	AttackVersion string `json:"attack_version,omitempty" yaml:"attack_version"`
	// CVE lists the vulnerabilities the matched request probed for, e.g.
	// CVE-2021-41773 (path-probe patterns generated from Nuclei templates).
	CVE []string `json:"cve,omitempty" yaml:"cve"`
}

// Merge combines labels for an incident: the highest confidence and
// spoofability, and the union of techniques. Either side may be nil.
func (l *Labels) Merge(o *Labels) *Labels {
	if o == nil {
		return l
	}
	if l == nil {
		c := *o
		c.Attack = append([]string(nil), o.Attack...)
		c.CVE = append([]string(nil), o.CVE...)
		return &c
	}
	out := *l
	out.Confidence = max(l.Confidence, o.Confidence)
	out.Spoofable = max(l.Spoofable, o.Spoofable)
	seen := map[string]bool{}
	out.Attack = nil
	for _, a := range append(append([]string(nil), l.Attack...), o.Attack...) {
		if !seen[a] {
			seen[a] = true
			out.Attack = append(out.Attack, a)
		}
	}
	if out.AttackVersion == "" {
		out.AttackVersion = o.AttackVersion
	}
	out.CVE = union(l.CVE, o.CVE)
	return &out
}

func union(a, b []string) []string {
	if len(a)+len(b) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, x := range append(append([]string(nil), a...), b...) {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

// IncidentState is the lifecycle of an incident. The tstype tag on
// Incident.State lists these values for the dashboard's generated types; keep
// it in step when adding one.
type IncidentState string

const (
	IncidentOpen     IncidentState = "open"
	IncidentActioned IncidentState = "actioned"
	IncidentClosed   IncidentState = "closed"
)

// Incident groups related signals.
type Incident struct {
	ID         string        `json:"id"`
	Key        string        `json:"key"`
	Opened     time.Time     `json:"opened"`
	Updated    time.Time     `json:"updated"`
	Severity   Severity      `json:"severity"`
	State      IncidentState `json:"state" tstype:"'open' | 'actioned' | 'closed'"`
	Signals    []Signal      `json:"signals"`
	Assessment *Assessment   `json:"assessment,omitempty"`
	// Scores are the scorer's latest answers (J1, shadow only).
	Scores *Scores `json:"scores,omitempty"`
	// Labels merged from the incident's signals.
	Labels *Labels `json:"labels,omitempty"`
	// Containers whose logs the incident's signals came from (R7), at most
	// MaxIncidentContainers.
	Containers []string `json:"containers,omitempty"`
	// Links say why signals with other keys joined, at most
	// MaxIncidentLinks of them.
	Links []Link `json:"links,omitempty"`
}

// MaxIncidentContainers bounds Incident.Containers.
const MaxIncidentContainers = 8

// ActionKind names something an actuator can do.
type ActionKind string

const (
	ActBlockIP ActionKind = "block_ip"
	ActNotify  ActionKind = "notify"
	// ActBlockSet drops a whole feed (ADR 0007): Target is the feed's name and
	// Set carries its prefixes. Only promoted feeds propose it.
	ActBlockSet ActionKind = "block_set"
)

// SetSpec is the content of a block_set: the prefixes left after never_touch
// and benign ranges were cut out, and their hash. Stored actions and receipts
// keep the hash only; the prefixes live once per hash in the store.
type SetSpec struct {
	Hash     string   `json:"hash"`
	Prefixes []string `json:"prefixes,omitempty"`
	Count    int      `json:"count"`
}

// CVEFact is what warden knows about one CVE's exploitation: whether CISA
// lists it as known exploited (KEV) and FIRST's EPSS probability.
type CVEFact struct {
	ID         string  `json:"id"`
	KEV        bool    `json:"kev"`
	KEVAdded   string  `json:"kev_added,omitempty"`  // YYYY-MM-DD
	Ransomware bool    `json:"ransomware,omitempty"` // known use in ransomware campaigns
	EPSS       float64 `json:"epss,omitempty"`       // probability of exploitation in the next 30 days
	Percentile float64 `json:"percentile,omitempty"`
	EPSSDate   string  `json:"epss_date,omitempty"`
}

// Proposal is a suggested action. It has no effect until the policy engine decides.
type Proposal struct {
	Kind   ActionKind    `json:"kind"`
	Target string        `json:"target"`
	TTL    time.Duration `json:"ttl"`
	Reason string        `json:"reason"`
	By     string        `json:"by"` // "rule:<id>" or "analyst:<module>"
	// Labels of the rule that proposed it, for policy rules to match.
	Labels *Labels `json:"labels,omitempty"`
	// Set is the content of a block_set proposal.
	Set *SetSpec `json:"set,omitempty"`
}

// Verdict is the policy outcome for a proposal.
type Verdict string

const (
	VerdictAuto   Verdict = "auto"
	VerdictAsk    Verdict = "ask"
	VerdictDeny   Verdict = "deny"
	VerdictDryRun Verdict = "dryrun"
)

// Decision is the policy engine's answer for one proposal.
type Decision struct {
	Verdict  Verdict       `json:"verdict"`
	TTL      time.Duration `json:"ttl"` // possibly escalated
	Reason   string        `json:"reason"`
	Proposal Proposal      `json:"proposal"`
}

// ActionStatus tracks an action through its life. The tstype tag on
// Action.Status lists these values for the dashboard's generated types; keep it
// in step when adding one.
type ActionStatus string

const (
	ActionPending  ActionStatus = "pending" // waiting for approval
	ActionQueued   ActionStatus = "queued"  // enforcer unreachable; retried until it answers or the queue times out
	ActionApplied  ActionStatus = "applied"
	ActionDryRun   ActionStatus = "dryrun"
	ActionDenied   ActionStatus = "denied"
	ActionRejected ActionStatus = "rejected"
	ActionReverted ActionStatus = "reverted"
	ActionExpired  ActionStatus = "expired"
	ActionFailed   ActionStatus = "failed"
)

// Action is what gets sent to the enforcer.
type Action struct {
	ID         string        `json:"id"`
	IncidentID string        `json:"incident_id,omitempty"`
	Kind       ActionKind    `json:"kind"`
	Target     string        `json:"target"`
	TTL        time.Duration `json:"ttl"`
	Reason     string        `json:"reason"`
	By         string        `json:"by"`
	Status     ActionStatus  `json:"status" tstype:"'pending' | 'queued' | 'applied' | 'dryrun' | 'denied' | 'rejected' | 'reverted' | 'expired' | 'failed'"`
	Created    time.Time     `json:"created"`
	Set        *SetSpec      `json:"set,omitempty"`
	// ApprovedBy and ApprovedAt say who approved a pending action and when
	// (P0d's actor). They travel with the published action to exporters,
	// so a hub sees which bans an operator approved.
	ApprovedBy string     `json:"approved_by,omitempty"`
	ApprovedAt *time.Time `json:"approved_at,omitempty"`
}

// Receipt records an applied action and how to undo it.
type Receipt struct {
	ActionID string          `json:"action_id"`
	Kind     ActionKind      `json:"kind"`
	Target   string          `json:"target"`
	Applied  time.Time       `json:"applied"`
	Expires  time.Time       `json:"expires"`
	Undo     json.RawMessage `json:"undo,omitempty"`
	Set      *SetSpec        `json:"set,omitempty"`
}

// Assessment is the analyst's view of an incident.
type Assessment struct {
	By         string     `json:"by"`
	Time       time.Time  `json:"time"`
	Verdict    string     `json:"verdict"` // malicious | suspicious | benign | unknown
	Confidence float64    `json:"confidence"`
	Summary    string     `json:"summary"`
	Proposals  []Proposal `json:"proposals,omitempty"`
	// EvidenceHash identifies the evidence the assessment was made on; the
	// analyst skips an incident whose evidence has not changed since.
	EvidenceHash string `json:"evidence_hash,omitempty"`
	// Model is the model id the analyst asked for (from its config) and
	// ModelVersion the one the provider says served the answer, which may
	// be a dated snapshot of it. Both go into the decision log.
	Model        string `json:"model,omitempty"`
	ModelVersion string `json:"model_version,omitempty"`
	// Answers are the typed questions the model answered, each with a
	// probability. Today the only question is the verdict.
	Answers []Answer `json:"answers,omitempty"`
	// TokensIn and TokensOut are what the assessment cost, summed over every
	// model call it took. They are charged to the daily token ledger.
	TokensIn  int `json:"tokens_in,omitempty"`
	TokensOut int `json:"tokens_out,omitempty"`
	// LatencyMS is how long the assessment took, model calls and tools.
	LatencyMS int64 `json:"latency_ms,omitempty"`
}

// Answer is a model's answer to one typed question about an incident.
type Answer struct {
	Question    string  `json:"question"` // "verdict", "intent", ...
	Answer      string  `json:"answer"`
	Probability float64 `json:"probability"` // 0-1: of Answer
	// Kind is the question type for scorer answers: choice (Answer is the
	// option), score (Value is the expected level) or noul (Value is P(yes)
	// and Answer "yes" or "no"). Empty for the analyst's verdict.
	Kind  string  `json:"kind,omitempty" tstype:"'' | 'choice' | 'score' | 'noul'"`
	Value float64 `json:"value,omitempty"`
	// Probabilities is the full distribution the model returned: per option
	// (choice) or per level ("0", "1", ...: score).
	Probabilities map[string]float64 `json:"probabilities,omitempty"`
	// Confidence is the model's own confidence in the answer (0-1); noul
	// answers have none.
	Confidence *float64 `json:"confidence,omitempty"`
}

// Scores are a scorer's typed answers about an incident's evidence (J1,
// scorer.jev). In shadow mode they are recorded and shown, and change
// nothing: no decision, notification or analyst call depends on them.
type Scores struct {
	By               string    `json:"by"` // scorer:<name>
	Time             time.Time `json:"time"`
	Model            string    `json:"model"`         // the model id asked for (pinned)
	ModelVersion     string    `json:"model_version"` // the one the provider says answered
	QuestionsVersion int       `json:"questions_version"`
	// StateHash identifies exactly what was sent; the same state gets the
	// same answers from the cache.
	StateHash string `json:"state_hash"`
	// Verdict and Confidence are combined in code from the answers
	// (malicious | suspicious | benign | unknown), comparable with the
	// analyst's in the decision log.
	Verdict    string   `json:"verdict"`
	Confidence float64  `json:"confidence"`
	Summary    string   `json:"summary"` // a template over the answers, not model text
	Answers    []Answer `json:"answers"`
	Shadow     bool     `json:"shadow"`
	TokensIn   int      `json:"tokens_in,omitempty"`
	TokensOut  int      `json:"tokens_out,omitempty"`
}

// Finding is one audit result.
type Finding struct {
	Auditor     string   `json:"auditor"`
	CheckID     string   `json:"check_id"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	Detail      string   `json:"detail,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	// Fix is the machine-readable change that resolves the finding, when
	// there is one setting to change (harden plan, F1). Auditors only
	// describe it; `warden harden apply` (F2) is the only thing that writes.
	Fix *Fix `json:"fix,omitempty"`
}

// Fix kinds.
const (
	FixSSHD   = "sshd"   // an sshd_config keyword in warden's drop-in
	FixSysctl = "sysctl" // a kernel setting in warden's sysctl.d file
)

// HardenSum is the checksum warden writes into its own sshd and sysctl
// files (after HardenSumPrefix), over their setting lines. The auditors
// use it to tell a file edited by hand.
func HardenSum(lines []string) string {
	h := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(h[:8])
}

// HardenSumPrefix starts the checksum line.
const HardenSumPrefix = "# warden-sum: "

// HardenLines reads a file warden harden wrote: its setting lines, and
// whether they still match the checksum. ok is false for a file without
// a checksum line (not written by warden harden apply).
func HardenLines(content []byte) (lines []string, edited, ok bool) {
	var sum string
	for _, l := range strings.Split(string(content), "\n") {
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(t, HardenSumPrefix):
			sum, ok = strings.TrimSpace(strings.TrimPrefix(t, HardenSumPrefix)), true
		case t == "" || t[0] == '#':
		default:
			lines = append(lines, t)
		}
	}
	return lines, ok && sum != HardenSum(lines), ok
}

// Fix is one setting to change.
type Fix struct {
	Kind  string `json:"kind" tstype:"'sshd' | 'sysctl'"`
	Key   string `json:"key"`
	Value string `json:"value"`
	// Risk says why applying it needs care (a lockout, a change only a
	// reboot undoes); empty for a safe fix. Risky fixes are applied only
	// when named.
	Risk string `json:"risk,omitempty"`
}

// Runtime is one long-running program an auditor found (auditor.runtime,
// E1a): what it is, where its code came from, and whether it still runs code
// its package has since replaced.
type Runtime struct {
	Kind      string    `json:"kind"`           // nginx, php-fpm, jvm, node, python, …
	Unit      string    `json:"unit,omitempty"` // systemd unit, when there is one
	PID       int       `json:"pid"`
	Exe       string    `json:"exe,omitempty"`
	Package   string    `json:"package,omitempty"` // owning package, "" when bundled or unknown
	Version   string    `json:"version,omitempty"` // the package's installed version, or a bundled runtime's
	Bundled   bool      `json:"bundled,omitempty"` // shipped inside an application; package updates never reach it
	Started   time.Time `json:"started"`
	Installed time.Time `json:"installed,omitzero"` // when the package was last installed or upgraded
	Stale     bool      `json:"stale,omitempty"`    // started before that: runs replaced code until restarted
}

// ReportKind distinguishes reports.
type ReportKind string

const (
	ReportIncident ReportKind = "incident"
	ReportApproval ReportKind = "approval"
	ReportAudit    ReportKind = "audit"
	ReportDigest   ReportKind = "digest"
	ReportWatch    ReportKind = "watch"
	// Operator feedback: a proposal rejected, a ban lifted. Delivered only
	// to notifiers that ask for them (module.ReportFilter), e.g. sightings.
	ReportRejected ReportKind = "rejected"
	ReportUnbanned ReportKind = "unbanned"
)

// FeedbackReport reports whether a kind is operator feedback.
func FeedbackReport(k ReportKind) bool { return k == ReportRejected || k == ReportUnbanned }

// Report is what notifiers receive.
type Report struct {
	Kind     ReportKind `json:"kind"`
	Time     time.Time  `json:"time"`
	Host     string     `json:"host"`
	Severity Severity   `json:"severity"`
	Title    string     `json:"title"`
	Body     string     `json:"body"` // plain text / markdown
	Incident *Incident  `json:"incident,omitempty"`
	Actions  []Action   `json:"actions,omitempty"`
	Findings []Finding  `json:"findings,omitempty"`
}

// KeyField returns a field's value from a signal or incident key:
// "src_ip:1.2.3.4", or "src_ip:1.2.3.4|user:root" for rules grouped by
// several fields.
func KeyField(key, field string) (string, bool) {
	for part := range strings.SplitSeq(key, "|") {
		if v, ok := strings.CutPrefix(part, field+":"); ok {
			return v, true
		}
	}
	return "", false
}
