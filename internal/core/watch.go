package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

const (
	maxWatches = 20
	// Agent watches expire (A2b): 7 days unless asked for less, 30 at most.
	defaultAgentWatchTTL = 7 * 24 * time.Hour
	maxAgentWatchTTL     = 30 * 24 * time.Hour
	minWatchCooldown     = 10 * time.Minute
)

// ErrInvalid marks a request the caller can correct.
var ErrInvalid = errors.New("invalid")

// WatchStatus is a watch plus how many events match right now.
type WatchStatus struct {
	store.Watch `tstype:",extends"`
	Current     int `json:"current"`
}

func watchQuery(w store.Watch, now time.Time) module.EventQuery {
	return module.EventQuery{Kind: w.Query.Kind, SrcIP: w.Query.SrcIP, User: w.Query.User, Text: w.Query.Text, Since: now.Add(-w.Window)}
}

// CreateWatch validates and stores a watch. A new watch only shows on the
// dashboard; routing it to the notifiers is a separate operator decision
// (SetWatchFlags), so whoever creates it cannot make warden send messages.
func (e *Engine) CreateWatch(ctx context.Context, w store.Watch) (store.Watch, error) {
	w.Name = oneLine(w.Name)
	switch {
	case w.Name == "" || len(w.Name) > 80:
		return w, fmt.Errorf("%w: name must be 1-80 characters", ErrInvalid)
	case w.Window < time.Minute || w.Window > 24*time.Hour:
		return w, fmt.Errorf("%w: window must be between 1 minute and 24 hours", ErrInvalid)
	case w.Threshold < 1:
		return w, fmt.Errorf("%w: threshold must be at least 1", ErrInvalid)
	case w.Query == (store.WatchQuery{}):
		return w, fmt.Errorf("%w: give at least one of kind, src_ip, user or text", ErrInvalid)
	case len(w.Query.Text) > 200 || len(w.Query.Kind) > 64 || len(w.Query.User) > 64:
		return w, fmt.Errorf("%w: a filter is too long", ErrInvalid)
	}
	if w.Query.SrcIP != "" {
		a, err := netip.ParseAddr(w.Query.SrcIP)
		if err != nil {
			return w, fmt.Errorf("%w: src_ip is not an IP address", ErrInvalid)
		}
		w.Query.SrcIP = a.Unmap().String()
	}
	if w.Severity < model.SevInfo || w.Severity > model.SevCritical {
		w.Severity = model.SevMedium
	}
	existing, err := e.store.ListWatches(ctx)
	if err != nil {
		return w, err
	}
	if len(existing) >= maxWatches {
		return w, fmt.Errorf("%w: there are already %d watches; delete one first", ErrInvalid, len(existing))
	}
	now := time.Now().UTC()
	if strings.HasPrefix(w.By, "agent:") {
		// The agent's watches are tagged, capped and expire (A2b).
		w.Tag = "agent"
		open := 0
		for _, x := range existing {
			if x.Tag == "agent" && x.Enabled && (x.Expires == nil || x.Expires.After(now)) {
				open++
			}
		}
		if open >= e.cfg.Agent.MaxWatches {
			e.Metrics.Inc("warden_agent_watches_refused_total")
			return w, fmt.Errorf("%w: the agent already has %d open watches (agent.max_watches)", ErrInvalid, open)
		}
		if w.Expires == nil || w.Expires.After(now.Add(maxAgentWatchTTL)) || !w.Expires.After(now) {
			exp := now.Add(defaultAgentWatchTTL)
			if w.Expires != nil && w.Expires.After(now) {
				exp = now.Add(maxAgentWatchTTL)
			}
			w.Expires = &exp
		}
	}
	w.ID, w.Created, w.Enabled, w.Notify, w.LastFired, w.LastCount = model.NewID(now), now, true, false, nil, 0
	if w.By == "" {
		w.By = "operator"
	}
	if err := e.store.SaveWatch(ctx, w); err != nil {
		return w, err
	}
	e.publish(UpdateWatch, w)
	return w, nil
}

// Watches lists watches with their current matching-event counts.
func (e *Engine) Watches(ctx context.Context) ([]WatchStatus, error) {
	ws, err := e.store.ListWatches(ctx)
	if err != nil {
		return nil, err
	}
	now := e.clock.Now()
	out := make([]WatchStatus, 0, len(ws))
	for _, w := range ws {
		n, err := e.store.CountEvents(ctx, watchQuery(w, now))
		if err != nil {
			return nil, err
		}
		out = append(out, WatchStatus{Watch: w, Current: n})
	}
	return out, nil
}

// SetWatchFlags changes a watch's operator-controlled switches.
func (e *Engine) SetWatchFlags(ctx context.Context, id string, enabled, notify bool) (store.Watch, error) {
	if err := e.store.SetWatchFlags(ctx, id, enabled, notify); err != nil {
		return store.Watch{}, err
	}
	w, err := e.store.GetWatch(ctx, id)
	if err == nil {
		e.publish(UpdateWatch, w)
	}
	return w, err
}

// DeleteWatch removes a watch.
func (e *Engine) DeleteWatch(ctx context.Context, id string) error {
	if err := e.store.DeleteWatch(ctx, id); err != nil {
		return err
	}
	e.publish(UpdateWatch, nil)
	return nil
}

// evalWatches checks every enabled watch and fires those over threshold,
// at most once per window (and never more often than minWatchCooldown).
func (e *Engine) evalWatches(ctx context.Context, now time.Time) {
	ws, err := e.store.ListWatches(ctx)
	if err != nil {
		e.log.Error("watches", "err", err)
		return
	}
	for _, w := range ws {
		if !w.Enabled {
			continue
		}
		if w.Expires != nil && !now.Before(*w.Expires) {
			// Past its TTL: stop it, keep it listed.
			if err := e.store.SetWatchFlags(ctx, w.ID, false, w.Notify); err == nil {
				e.Metrics.Inc("warden_watches_expired_total")
				w.Enabled = false
				e.publish(UpdateWatch, w)
			}
			continue
		}
		n, err := e.store.CountEvents(ctx, watchQuery(w, now))
		if err != nil {
			e.log.Error("watch count", "watch", w.Name, "err", err)
			continue
		}
		cooldown := max(w.Window, minWatchCooldown)
		fire := n >= w.Threshold && (w.LastFired == nil || now.Sub(*w.LastFired) >= cooldown)
		var fired time.Time
		if fire {
			fired = now
		}
		if n == w.LastCount && !fire {
			continue
		}
		if err := e.store.MarkWatch(ctx, w.ID, n, fired); err != nil {
			e.log.Error("watch mark", "watch", w.Name, "err", err)
			continue
		}
		if !fire {
			continue
		}
		w.LastCount, w.LastFired = n, &fired
		e.Metrics.Inc("warden_watch_fires_total")
		e.log.Info("watch fired", "watch", w.Name, "count", n, "threshold", w.Threshold)
		e.publish(UpdateWatch, w)
		if w.Notify {
			e.rep.Send(model.Report{Kind: model.ReportWatch, Time: now, Host: e.cfg.Host, Severity: w.Severity,
				Title: "Watch fired: " + w.Name,
				Body:  fmt.Sprintf("%d matching events in the last %s (threshold %d).", n, w.Window, w.Threshold)})
		}
	}
}
