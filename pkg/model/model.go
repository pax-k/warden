// Package model defines warden's domain types. It is part of the public,
// stable API used by modules.
//
// Flow: RawRecord → Event → Signal → Incident → Proposal → Decision → Action → Receipt.
package model

import (
	"encoding/json"
	"fmt"
	"net/netip"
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

// Event kinds produced by built-in parsers.
const (
	KindAuthFail    = "auth.fail"
	KindAuthOK      = "auth.ok"
	KindAuthInvalid = "auth.invalid_user"
	KindAuthPreauth = "auth.preauth_disconnect"
	KindHTTPRequest = "http.req"
)

// Event is a normalized observation.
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

// Severity of a signal, incident or finding.
type Severity int

const (
	SevInfo Severity = iota
	SevLow
	SevMedium
	SevHigh
	SevCritical
)

var sevNames = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(sevNames) {
		return "unknown"
	}
	return sevNames[s]
}

// ParseSeverity accepts the names returned by String.
func ParseSeverity(s string) (Severity, bool) {
	for i, n := range sevNames {
		if n == s {
			return Severity(i), true
		}
	}
	return 0, false
}

func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }
func (s *Severity) UnmarshalText(b []byte) error {
	v, ok := ParseSeverity(string(b))
	if !ok {
		return fmt.Errorf("unknown severity %q", b)
	}
	*s = v
	return nil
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
}

// IncidentState is the lifecycle of an incident.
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
	State      IncidentState `json:"state"`
	Signals    []Signal      `json:"signals"`
	Assessment *Assessment   `json:"assessment,omitempty"`
}

// ActionKind names something an actuator can do.
type ActionKind string

const (
	ActBlockIP ActionKind = "block_ip"
	ActNotify  ActionKind = "notify"
)

// Proposal is a suggested action. It has no effect until the policy engine decides.
type Proposal struct {
	Kind   ActionKind    `json:"kind"`
	Target string        `json:"target"`
	TTL    time.Duration `json:"ttl"`
	Reason string        `json:"reason"`
	By     string        `json:"by"` // "rule:<id>" or "analyst:<module>"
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

// ActionStatus tracks an action through its life.
type ActionStatus string

const (
	ActionPending  ActionStatus = "pending" // waiting for approval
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
	Status     ActionStatus  `json:"status"`
	Created    time.Time     `json:"created"`
}

// Receipt records an applied action and how to undo it.
type Receipt struct {
	ActionID string          `json:"action_id"`
	Kind     ActionKind      `json:"kind"`
	Target   string          `json:"target"`
	Applied  time.Time       `json:"applied"`
	Expires  time.Time       `json:"expires"`
	Undo     json.RawMessage `json:"undo,omitempty"`
}

// Assessment is the analyst's view of an incident.
type Assessment struct {
	By         string     `json:"by"`
	Time       time.Time  `json:"time"`
	Verdict    string     `json:"verdict"` // malicious | suspicious | benign | unknown
	Confidence float64    `json:"confidence"`
	Summary    string     `json:"summary"`
	Proposals  []Proposal `json:"proposals,omitempty"`
}

// Finding is one audit result.
type Finding struct {
	Auditor     string   `json:"auditor"`
	CheckID     string   `json:"check_id"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	Detail      string   `json:"detail,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
}

// ReportKind distinguishes reports.
type ReportKind string

const (
	ReportIncident ReportKind = "incident"
	ReportApproval ReportKind = "approval"
	ReportAudit    ReportKind = "audit"
	ReportDigest   ReportKind = "digest"
	ReportWatch    ReportKind = "watch"
)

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
