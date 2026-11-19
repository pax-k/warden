// Package hubclient is the pull side of warden-hub (W2, ADR 0013): it asks
// the hub for the bans other hosts' operators approved and offers each one
// here as a block_ip proposal by hub:<origin>. Policy always asks for those,
// never_touch and the enforcer's checks apply as to any ban, and an unban
// or expiry at the origin withdraws one still pending. The pull sends only
// this host's key.
package hubclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/hub"
	"github.com/pax-k/warden/internal/metrics"
	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
)

// Limits kept here, not in config.
const (
	// MaxPending is how many hub: proposals may wait at once; past it, new
	// ones are dropped and counted, so a busy fleet can't flood the queue.
	MaxPending = 100
	// WarnAfter is how long pulls may fail before health warns.
	WarnAfter = 10 * time.Minute
	// maxRounds bounds the immediate re-pulls while the hub says More.
	maxRounds = 10
	// maxAnswer bounds one answer's body (2 × 500 short entries).
	maxAnswer = 4 << 20
)

// withdrawn starts the decision reason of a withdrawn hub proposal; such
// an offer may be made again (a new ban at the origin).
const withdrawn = "withdrawn"

// Engine is what the client needs from the daemon.
type Engine interface {
	Propose(ctx context.Context, p model.Proposal, incidentID string) (store.ActionRow, error)
	Withdraw(ctx context.Context, id, why string) (model.Action, error)
	Protected(addr netip.Addr) bool
}

// Client pulls one hub.
type Client struct {
	cfg   config.Hub
	key   string
	eng   Engine
	acts  store.Actions
	m     *metrics.Registry
	clock clock.Clock
	log   *slog.Logger
	http  *http.Client

	mu        sync.Mutex
	started   bool      // a pull has succeeded since the daemon started
	firstFail time.Time // first failed pull since the last good one
	lastErr   string
}

// New builds a client; key is this host's hub key (bans:read).
func New(cfg config.Hub, key string, eng Engine, acts store.Actions, m *metrics.Registry, c clock.Clock, log *slog.Logger) (*Client, error) {
	if key == "" {
		return nil, fmt.Errorf("hub: no %s in the environment", cfg.TokenEnv)
	}
	hc := &http.Client{Timeout: 30 * time.Second}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("hub: ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("hub: ca_file %s holds no PEM certificate", cfg.CAFile)
		}
		hc.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	}
	if c == nil {
		c = clock.Real{}
	}
	return &Client{cfg: cfg, key: key, eng: eng, acts: acts, m: m, clock: c, log: log, http: hc}, nil
}

// Run pulls every pull_every until ctx ends.
func (c *Client) Run(ctx context.Context) {
	t := time.NewTicker(c.cfg.PullEvery)
	defer t.Stop()
	for {
		if err := c.Pull(ctx); err != nil && ctx.Err() == nil {
			c.log.Warn("hub pull failed", "url", c.cfg.URL, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Pull asks the hub once (and again at once while it has more). The first
// good pull after start asks for a snapshot.
func (c *Client) Pull(ctx context.Context) error {
	for round := range maxRounds {
		c.mu.Lock()
		startup := !c.started
		c.mu.Unlock()
		ans, err := c.fetch(ctx, startup)
		c.mu.Lock()
		if err != nil {
			if c.firstFail.IsZero() {
				c.firstFail = c.clock.Now()
			}
			c.lastErr = err.Error()
			c.mu.Unlock()
			c.m.Inc(`warden_hub_pulls_total{ok="false"}`)
			return err
		}
		c.started, c.firstFail, c.lastErr = true, time.Time{}, ""
		c.mu.Unlock()
		c.m.Inc(`warden_hub_pulls_total{ok="true"}`)
		if ans.Snapshot && !startup {
			c.log.Info("hub sent a snapshot: it had no position for this host", "url", c.cfg.URL)
		}
		c.apply(ctx, ans)
		if !ans.More {
			var shared map[string]bool
			if ans.Snapshot && round == 0 {
				shared = map[string]bool{}
				for _, sh := range ans.New {
					if a, err := netip.ParseAddr(sh.Target); err == nil {
						shared[sh.Origin+"/"+a.String()] = true
					}
				}
			}
			c.sweep(ctx, shared)
			return nil
		}
	}
	c.sweep(ctx, nil)
	return nil
}

func (c *Client) fetch(ctx context.Context, startup bool) (hub.StreamAnswer, error) {
	u := strings.TrimRight(c.cfg.URL, "/") + "/hub/v1/bans/stream"
	if startup {
		u += "?startup=true"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return hub.StreamAnswer{}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	resp, err := c.http.Do(req)
	if err != nil {
		return hub.StreamAnswer{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return hub.StreamAnswer{}, err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct{ Error string }
		_ = json.Unmarshal(body, &e)
		return hub.StreamAnswer{}, fmt.Errorf("%s: %s", resp.Status, e.Error)
	}
	if len(body) > maxAnswer {
		return hub.StreamAnswer{}, fmt.Errorf("answer over %d bytes", maxAnswer)
	}
	var ans hub.StreamAnswer
	if err := json.Unmarshal(body, &ans); err != nil {
		return hub.StreamAnswer{}, fmt.Errorf("answer: %w", err)
	}
	return ans, nil
}

func (c *Client) refuse(reason string, sh hub.Shared, detail string) {
	c.m.Inc(`warden_hub_bans_refused_total{reason="` + reason + `"}`)
	c.log.Info("hub ban refused", "origin", sh.Origin, "target", sh.Target, "reason", reason, "detail", detail)
}

func (c *Client) apply(ctx context.Context, ans hub.StreamAnswer) {
	// Withdrawals first, so they free their places under MaxPending.
	for _, sh := range ans.Deleted {
		c.withdraw(ctx, sh)
	}
	pending, err := c.pendingHub(ctx)
	if err != nil {
		c.log.Error("hub: list pending actions", "err", err)
		return
	}
	now := c.clock.Now()
	for _, sh := range ans.New {
		c.m.Inc("warden_hub_bans_received_total")
		addr, err := netip.ParseAddr(sh.Target)
		if err == nil {
			err = policy.CheckBanAddr(addr)
		}
		if err != nil || !validOrigin(sh.Origin) {
			c.refuse("invalid", sh, fmt.Sprint(err))
			continue
		}
		ttl := sh.Expires.Sub(now).Truncate(time.Second)
		if ttl < time.Second {
			c.refuse("expired", sh, sh.Expires.String())
			continue
		}
		if c.eng.Protected(addr) {
			c.refuse("never_touch", sh, "")
			continue
		}
		dup, err := c.handled(ctx, addr.String(), sh.Origin, now)
		if err != nil {
			c.m.Inc(`warden_hub_bans_refused_total{reason="error"}`)
			c.log.Error("hub ban not proposed: store error", "origin", sh.Origin, "target", sh.Target, "err", err)
			continue
		}
		if dup {
			c.refuse("duplicate", sh, "")
			continue
		}
		if pending >= MaxPending {
			c.m.Inc("warden_hub_asks_dropped_total")
			c.log.Warn("hub ban dropped: too many pending hub proposals", "origin", sh.Origin, "target", sh.Target, "pending", pending)
			continue
		}
		// The policy caps the TTL at its max_ttl.
		row, err := c.eng.Propose(ctx, model.Proposal{Kind: model.ActBlockIP, Target: addr.String(), TTL: ttl,
			By: "hub:" + sh.Origin, Reason: "approved on " + sh.Origin + " by " + clean(sh.ApprovedBy)}, "")
		switch {
		case errors.Is(err, core.ErrDuplicate):
			c.refuse("duplicate", sh, "")
		case err != nil:
			c.refuse("invalid", sh, err.Error())
		case row.Status == model.ActionPending:
			pending++
		default: // denied by this host's policy
			c.log.Info("hub ban decided", "origin", sh.Origin, "target", sh.Target, "status", row.Status)
		}
	}
}

// withdraw rejects this origin's pending proposal for the target, if any.
// One already approved here stays until its own TTL.
func (c *Client) withdraw(ctx context.Context, sh hub.Shared) {
	addr, err := netip.ParseAddr(sh.Target)
	if err != nil {
		return // never proposed
	}
	rows, err := c.acts.ActionsFor(ctx, model.ActBlockIP, addr.String(), model.ActionPending)
	if err != nil {
		c.log.Error("hub: withdraw", "target", sh.Target, "err", err)
		return
	}
	for _, r := range rows {
		if r.By == "hub:"+sh.Origin {
			c.withdrawOne(ctx, r.Action, withdrawn+" at "+sh.Origin)
		}
	}
}

func (c *Client) withdrawOne(ctx context.Context, a model.Action, why string) {
	if _, err := c.eng.Withdraw(ctx, a.ID, why); err != nil {
		if !errors.Is(err, core.ErrNotPending) {
			c.log.Error("hub: withdraw", "action", a.ID, "err", err)
		}
		return
	}
	c.m.Inc("warden_hub_bans_withdrawn_total")
	c.log.Info("hub ban withdrawn", "by", a.By, "target", a.Target, "action", a.ID, "why", why)
}

// sweep withdraws the pending hub proposals that no longer stand, so a lost
// delete can't leave one waiting for ever (pending actions don't expire):
// one whose time at the origin has run out, one whose target this host has
// banned itself since, and, after a complete snapshot, one the hub no
// longer shares. shared is nil unless that snapshot came in one answer.
func (c *Client) sweep(ctx context.Context, shared map[string]bool) {
	rows, err := c.acts.ListActions(ctx, model.ActionPending, 10000)
	if err != nil {
		c.log.Error("hub: list pending actions", "err", err)
		return
	}
	now := c.clock.Now()
	for _, r := range rows {
		origin, ok := strings.CutPrefix(r.By, "hub:")
		if !ok {
			continue
		}
		why := ""
		switch {
		case !r.Created.Add(r.TTL).After(now):
			why = withdrawn + ": ran out at " + origin
		case shared != nil && !shared[origin+"/"+r.Target]:
			why = withdrawn + ": no longer shared by " + origin
		default:
			applied, err := c.acts.ActionsFor(ctx, model.ActBlockIP, r.Target, model.ActionApplied)
			if err != nil {
				c.log.Error("hub: sweep", "target", r.Target, "err", err)
				continue
			}
			if len(applied) > 0 {
				why = withdrawn + ": already banned here"
			}
		}
		if why != "" {
			c.withdrawOne(ctx, r.Action, why)
		}
	}
}

// handled reports whether the target already has a pending or applied ban
// here, or whether this host's operator or policy already turned this
// origin's offer down while it lasts: a snapshot (after a restart here, or
// a restored hub) re-sends what this host has already seen. A withdrawn
// offer doesn't count, so a ban the origin makes again is offered again.
func (c *Client) handled(ctx context.Context, target, origin string, now time.Time) (bool, error) {
	for _, st := range []model.ActionStatus{model.ActionPending, model.ActionApplied} {
		rows, err := c.acts.ActionsFor(ctx, model.ActBlockIP, target, st)
		if err != nil || len(rows) > 0 {
			return true, err
		}
	}
	for _, st := range []model.ActionStatus{model.ActionRejected, model.ActionDenied} {
		rows, err := c.acts.ActionsFor(ctx, model.ActBlockIP, target, st)
		if err != nil {
			return true, err
		}
		for _, r := range rows {
			if r.By == "hub:"+origin && r.Created.Add(r.TTL).After(now) && !strings.HasPrefix(r.Decision, withdrawn) {
				return true, nil
			}
		}
	}
	return false, nil
}

func (c *Client) pendingHub(ctx context.Context) (int, error) {
	rows, err := c.acts.ListActions(ctx, model.ActionPending, 10000)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rows {
		if strings.HasPrefix(r.By, "hub:") {
			n++
		}
	}
	return n, nil
}

// Health is the hub item: ok, or warn after WarnAfter of failed pulls.
func (c *Client) Health() core.HealthItem {
	c.mu.Lock()
	defer c.mu.Unlock()
	it := core.HealthItem{Component: "hub", Status: core.HealthOK, Reason: "pulling shared bans from " + c.cfg.URL}
	if !c.firstFail.IsZero() && c.clock.Now().Sub(c.firstFail) >= WarnAfter {
		since := c.firstFail
		it.Status, it.Since = core.HealthWarn, &since
		it.Reason = fmt.Sprintf("pulls from %s failing since %s: %s", c.cfg.URL, since.Format(time.RFC3339), c.lastErr)
	}
	return it
}

// validOrigin is a hub host name (hub.AddKey's rule).
func validOrigin(s string) bool {
	return s != "" && len(s) <= 128 && !strings.ContainsAny(s, " \t\n/")
}

// clean keeps the approver, which another host wrote, to an actor's
// characters (ctl:alice, web:bob@example.com) and 100 bytes, since it ends
// up in a reason the operator, the dashboard and the chat agent read.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune(":._@-+", r):
			return r
		}
		return -1
	}, s)
	if len(s) > 100 {
		s = s[:100]
	}
	if s == "" {
		return "an operator"
	}
	return s
}
