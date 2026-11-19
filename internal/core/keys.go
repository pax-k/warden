package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

// Integration key scopes (ADR 0008). No scope can approve, unban, allowlist,
// edit config or touch rules: those stay with the operator token.
const (
	ScopeDecisionsRead  = "decisions:read"
	ScopeProposalsWrite = "proposals:write"
	ScopeFindingsWrite  = "findings:write"
)

// Scopes lists every scope.
var Scopes = []string{ScopeDecisionsRead, ScopeProposalsWrite, ScopeFindingsWrite}

// KindIntegrationFinding is the event kind of findings submitted by
// integrations, declared in the model's event schema.
const KindIntegrationFinding = model.KindIntegrationFinding

// integrationTag routes injected integration records in process.
const integrationTag = "warden.integration"

var keyNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,40}$`)

func hashKey(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// CreateKey makes a new integration key and returns its secret, which is
// shown once and never stored.
func (e *Engine) CreateKey(ctx context.Context, name string, scopes []string) (string, store.APIKey, error) {
	if !keyNameRE.MatchString(name) {
		return "", store.APIKey{}, fmt.Errorf("%w: key name must be lowercase letters, digits, - and _", ErrInvalid)
	}
	if len(scopes) == 0 {
		return "", store.APIKey{}, fmt.Errorf("%w: a key needs at least one scope (%s)", ErrInvalid, strings.Join(Scopes, ", "))
	}
	for _, s := range scopes {
		if !slices.Contains(Scopes, s) {
			return "", store.APIKey{}, fmt.Errorf("%w: unknown scope %q (%s)", ErrInvalid, s, strings.Join(Scopes, ", "))
		}
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", store.APIKey{}, err
	}
	secret := "wk_" + base64.RawURLEncoding.EncodeToString(b)
	now := e.clock.Now()
	slices.Sort(scopes)
	scopes = slices.Compact(scopes)
	if err := e.store.CreateKey(ctx, name, hashKey(secret), scopes, now); err != nil {
		if err == store.ErrKeyExists {
			return "", store.APIKey{}, fmt.Errorf("%w: %v", ErrConflict, err)
		}
		return "", store.APIKey{}, err
	}
	e.log.Info("integration key created", "key", name, "scopes", scopes)
	return secret, store.APIKey{Name: name, Scopes: scopes, Created: now}, nil
}

// RevokeKey revokes a key at once.
func (e *Engine) RevokeKey(ctx context.Context, name string) error {
	if err := e.store.RevokeKey(ctx, name, e.clock.Now()); err != nil {
		return err
	}
	e.log.Info("integration key revoked", "key", name)
	return nil
}

// ListKeys lists the integration keys (never their secrets).
func (e *Engine) ListKeys(ctx context.Context) ([]store.APIKey, error) { return e.store.ListKeys(ctx) }

// Authenticate resolves a presented secret to its active key and records the
// use. It returns store.ErrNotFound for an unknown or revoked key.
func (e *Engine) Authenticate(ctx context.Context, secret string) (store.APIKey, error) {
	if !strings.HasPrefix(secret, "wk_") {
		return store.APIKey{}, store.ErrNotFound
	}
	k, err := e.store.KeyByHash(ctx, hashKey(secret))
	if err != nil {
		return k, err
	}
	if err := e.store.TouchKey(ctx, k.Name, e.clock.Now()); err != nil {
		e.log.Error("record key use", "key", k.Name, "err", err)
	}
	return k, nil
}

// IntegrationProposal is what a proposals:write key may submit.
type IntegrationProposal struct {
	Kind   model.ActionKind `json:"kind"`   // block_ip only
	Target string           `json:"target"` // an IP address
	TTL    string           `json:"ttl"`    // Go duration, e.g. "24h"
	Reason string           `json:"reason"`
}

// ProposeFromKey submits a SOAR / script proposal attributed to soar:<key>.
// It takes the same path as every proposal (policy, never_touch, caps); a
// soar: proposal is decided auto only when a policy rule names it.
func (e *Engine) ProposeFromKey(ctx context.Context, key string, in IntegrationProposal) (store.ActionRow, error) {
	if in.Kind != model.ActBlockIP {
		return store.ActionRow{}, fmt.Errorf("%w: integrations may propose block_ip only", ErrInvalid)
	}
	if _, err := netip.ParseAddr(in.Target); err != nil {
		return store.ActionRow{}, fmt.Errorf("%w: target must be an IP address", ErrInvalid)
	}
	ttl, err := time.ParseDuration(in.TTL)
	if err != nil || ttl <= 0 {
		return store.ActionRow{}, fmt.Errorf("%w: ttl must be a duration such as 24h", ErrInvalid)
	}
	reason := strings.TrimSpace(in.Reason)
	if len(reason) > 500 {
		reason = reason[:500]
	}
	return e.Propose(ctx, model.Proposal{Kind: in.Kind, Target: in.Target, TTL: ttl, By: "soar:" + key, Reason: "[" + key + "] " + reason}, "")
}

// IntegrationFinding is what a findings:write key may submit (an EDR or SIEM
// alert). It becomes an event, stored and seen by detectors, never a verdict.
type IntegrationFinding struct {
	Title    string `json:"title"`
	Severity string `json:"severity"` // info|low|medium|high|critical
	SrcIP    string `json:"src_ip,omitempty"`
	User     string `json:"user,omitempty"`
	Host     string `json:"host,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Ref      string `json:"ref,omitempty"` // the sender's id or URL
}

// injector lets integrations add records to the pipeline's raw queue
// without blocking, and refuses once the queue is closed.
type injector struct {
	mu     sync.RWMutex
	emit   func(model.RawRecord) bool
	closed bool
}

func (in *injector) send(r model.RawRecord) bool {
	in.mu.RLock()
	defer in.mu.RUnlock()
	if in.emit == nil || in.closed {
		return false
	}
	return in.emit(r)
}

// SubmitFinding queues an integration finding; ErrUnavailable when the
// pipeline is not running or its queue is full (dropped and counted).
func (e *Engine) SubmitFinding(key string, f IntegrationFinding) error {
	f.Title = strings.TrimSpace(f.Title)
	if f.Title == "" || len(f.Title) > 300 || len(f.Detail) > 4000 {
		return fmt.Errorf("%w: title is required (max 300 characters), detail max 4000", ErrInvalid)
	}
	if _, ok := model.ParseSeverity(f.Severity); !ok {
		return fmt.Errorf("%w: severity must be info, low, medium, high or critical", ErrInvalid)
	}
	if f.SrcIP != "" {
		if _, err := netip.ParseAddr(f.SrcIP); err != nil {
			return fmt.Errorf("%w: src_ip must be an IP address", ErrInvalid)
		}
	}
	// The queue stamps its own source name, so the key travels in the record.
	b, _ := json.Marshal(injected{Key: key, Finding: f})
	if !e.inject.send(model.RawRecord{Tag: integrationTag, Line: string(b)}) {
		return fmt.Errorf("%w: event queue is full or the pipeline is not running", ErrUnavailable)
	}
	return nil
}

// integrationEvent decodes an injected record (process runs it on the
// pipeline goroutine, like any parsed line).
type injected struct {
	Key     string             `json:"key"`
	Finding IntegrationFinding `json:"finding"`
}

func integrationEvent(r model.RawRecord, now time.Time) (model.Event, bool) {
	var in injected
	if json.Unmarshal([]byte(r.Line), &in) != nil || in.Key == "" {
		return model.Event{}, false
	}
	f := in.Finding
	raw, _ := json.Marshal(f)
	ev := model.Event{ID: model.NewID(now), Time: now, Source: "integration:" + in.Key, Kind: KindIntegrationFinding, User: f.User, Raw: string(raw),
		Fields: map[string]string{"severity": f.Severity, "title": f.Title, "integration": in.Key}}
	if f.Host != "" {
		ev.Fields["host"] = f.Host
	}
	if f.Ref != "" {
		ev.Fields["ref"] = f.Ref
	}
	if a, err := netip.ParseAddr(f.SrcIP); err == nil {
		ev.SrcIP = a.Unmap()
	}
	return ev, true
}
