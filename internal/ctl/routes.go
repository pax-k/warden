package ctl

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// ErrBadRequest marks client errors (HTTP 400).
var ErrBadRequest = errors.New("bad request")

func writeJSON(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		code := http.StatusInternalServerError
		switch {
		case errors.Is(err, store.ErrNotFound), errors.Is(err, core.ErrNoFeed):
			code = http.StatusNotFound
		case errors.Is(err, core.ErrNotPending), errors.Is(err, core.ErrConflict), errors.Is(err, core.ErrRefusedNow):
			code = http.StatusConflict
		case errors.Is(err, core.ErrOffIncident):
			code = http.StatusBadRequest
		case errors.Is(err, ErrBadRequest), errors.Is(err, core.ErrInvalid):
			code = http.StatusBadRequest
		case errors.Is(err, core.ErrUnavailable):
			code = http.StatusServiceUnavailable
		}
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}

func badRequest(w http.ResponseWriter, err error) {
	writeJSON(w, nil, fmt.Errorf("%w: %v", ErrBadRequest, err))
}

// emptyIfNil makes nil slices encode as [] instead of null.
func emptyIfNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// parseTime accepts RFC3339 or a duration meaning "that long before now"
// ("15m", "24h", "7d"). Empty returns def.
func parseTime(s string, now, def time.Time) (time.Time, error) {
	if s == "" {
		return def, nil
	}
	if d, err := parseDuration(s); err == nil {
		return now.Add(-d), nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("bad time %q (want RFC3339 or a duration like 24h)", s)
	}
	return t, nil
}

func parseDuration(s string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.ParseFloat(n, 64)
		if err != nil || days < 0 {
			return 0, fmt.Errorf("bad duration %q", s)
		}
		return time.Duration(days * 24 * float64(time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("bad duration %q", s)
	}
	return d, nil
}

// eventQuery builds a store query from URL parameters. Without an explicit
// "since" it defaults to defSince before now.
func eventQuery(r *http.Request, now time.Time, defSince time.Duration) (module.EventQuery, error) {
	p := r.URL.Query()
	q := module.EventQuery{SrcIP: p.Get("src_ip"), User: p.Get("user"), Kind: p.Get("kind"), Source: p.Get("source"),
		Text: p.Get("q"), Cursor: p.Get("cursor"), Container: p.Get("container")}
	if q.SrcIP != "" {
		a, err := netip.ParseAddr(q.SrcIP)
		if err != nil {
			return q, fmt.Errorf("bad src_ip %q", q.SrcIP)
		}
		q.SrcIP = a.Unmap().String()
	}
	if q.Cursor != "" {
		ts, _, ok := strings.Cut(q.Cursor, ":")
		if _, err := strconv.ParseInt(ts, 10, 64); !ok || err != nil {
			return q, fmt.Errorf("bad cursor %q", q.Cursor)
		}
	}
	if len(q.Text) > 200 {
		return q, errors.New("q is too long")
	}
	q.Limit, _ = strconv.Atoi(p.Get("limit"))
	var err error
	def := time.Time{}
	if defSince > 0 {
		def = now.Add(-defSince)
	}
	if q.Since, err = parseTime(p.Get("since"), now, def); err != nil {
		return q, err
	}
	if q.Until, err = parseTime(p.Get("until"), now, time.Time{}); err != nil {
		return q, err
	}
	return q, nil
}

func registerExtra(mux *http.ServeMux, e *core.Engine) {
	st := e.Store()

	// Integration keys (ADR 0008): created, listed and revoked by the
	// operator only. The secret is returned once, at creation.
	mux.HandleFunc("GET /v1/keys", func(w http.ResponseWriter, r *http.Request) {
		v, err := e.ListKeys(r.Context())
		writeJSON(w, emptyIfNil(v), err)
	})
	mux.HandleFunc("POST /v1/keys", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Name   string   `json:"name"`
			Scopes []string `json:"scopes"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
			badRequest(w, err)
			return
		}
		secret, k, err := e.CreateKey(r.Context(), in.Name, in.Scopes)
		writeJSON(w, map[string]any{"key": k, "secret": secret, "note": "shown once: store it now"}, err)
	})
	mux.HandleFunc("DELETE /v1/keys/{name}", func(w http.ResponseWriter, r *http.Request) {
		err := e.RevokeKey(r.Context(), r.PathValue("name"))
		writeJSON(w, map[string]string{"revoked": r.PathValue("name")}, err)
	})

	// Feed sets (ADR 0007). Promotion is an operator action; the chat agent
	// has no tool for it.
	mux.HandleFunc("GET /v1/feeds", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, emptyIfNil(e.Feeds()), nil)
	})
	for _, m := range []struct{ verb, mode string }{{"promote", core.FeedEnforce}, {"demote", core.FeedMonitor}} {
		mux.HandleFunc("POST /v1/feeds/{name}/"+m.verb, func(w http.ResponseWriter, r *http.Request) {
			v, err := e.SetFeedMode(r.Context(), r.PathValue("name"), m.mode)
			writeJSON(w, v, err)
		})
	}

	// Intel lists and what they say about one address now. Read-only.
	mux.HandleFunc("GET /v1/intel/lists", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, e.IntelLists(), nil)
	})
	mux.HandleFunc("GET /v1/intel/check/{addr}", func(w http.ResponseWriter, r *http.Request) {
		a, err := netip.ParseAddr(r.PathValue("addr"))
		if err != nil {
			badRequest(w, err)
			return
		}
		writeJSON(w, e.IntelCheck(a), nil)
	})

	mux.HandleFunc("GET /v1/events", func(w http.ResponseWriter, r *http.Request) {
		q, err := eventQuery(r, e.Now(), 0)
		if err != nil {
			badRequest(w, err)
			return
		}
		evs, err := st.QueryEvents(r.Context(), q)
		if err != nil {
			writeJSON(w, nil, err)
			return
		}
		out := map[string]any{"events": emptyIfNil(evs)}
		limit := q.Limit
		if limit <= 0 || limit > 1000 {
			limit = 100
		}
		if len(evs) == limit {
			out["next_cursor"] = store.EventCursor(evs[len(evs)-1])
		}
		writeJSON(w, out, nil)
	})

	mux.HandleFunc("GET /v1/stats/histogram", func(w http.ResponseWriter, r *http.Request) {
		now := e.Now()
		q, err := eventQuery(r, now, 24*time.Hour)
		if err != nil {
			badRequest(w, err)
			return
		}
		until := q.Until
		if until.IsZero() {
			until = now.Add(time.Nanosecond)
			q.Until = until
		}
		span := until.Sub(q.Since)
		if span <= 0 {
			badRequest(w, errors.New("until must be after since"))
			return
		}
		bucket := niceBucket(span)
		if v := r.URL.Query().Get("bucket"); v != "" {
			if bucket, err = parseDuration(v); err != nil || bucket < time.Second {
				badRequest(w, fmt.Errorf("bad bucket %q", v))
				return
			}
		}
		if span/bucket > 2000 {
			badRequest(w, errors.New("too many buckets; use a larger bucket or a shorter range"))
			return
		}
		bs, err := st.EventHistogram(r.Context(), q, bucket)
		writeJSON(w, map[string]any{"since": q.Since, "until": until, "bucket_seconds": bucket.Seconds(), "buckets": emptyIfNil(bs)}, err)
	})

	mux.HandleFunc("GET /v1/stats/top", func(w http.ResponseWriter, r *http.Request) {
		q, err := eventQuery(r, e.Now(), 24*time.Hour)
		if err != nil {
			badRequest(w, err)
			return
		}
		srcs, err := st.TopSources(r.Context(), q, q.Limit)
		if err != nil {
			writeJSON(w, nil, err)
			return
		}
		kinds, err := st.KindCounts(r.Context(), q)
		writeJSON(w, map[string]any{"since": q.Since, "sources": emptyIfNil(srcs), "kinds": kinds}, err)
	})

	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, e.Health(), nil)
	})
	mux.HandleFunc("GET /v1/packs", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, emptyIfNil(e.Packs()), nil)
	})
	mux.HandleFunc("GET /v1/rules", func(w http.ResponseWriter, r *http.Request) {
		since, err := parseTime(r.URL.Query().Get("since"), e.Now(), e.Now().Add(-7*24*time.Hour))
		if err != nil {
			badRequest(w, err)
			return
		}
		v, err := e.Rules(r.Context(), since)
		writeJSON(w, emptyIfNil(v), err)
	})

	mux.HandleFunc("GET /v1/ips/{addr}", func(w http.ResponseWriter, r *http.Request) {
		a, err := netip.ParseAddr(r.PathValue("addr"))
		if err != nil {
			badRequest(w, fmt.Errorf("bad address %q", r.PathValue("addr")))
			return
		}
		ip := a.Unmap().String()
		ctx := r.Context()
		q := module.EventQuery{SrcIP: ip}
		out := map[string]any{"addr": ip, "protected": e.Protected(a.Unmap())}
		top, err := st.TopSources(ctx, q, 1)
		if err != nil {
			writeJSON(w, nil, err)
			return
		}
		if len(top) > 0 {
			out["events"] = top[0]
		}
		if out["kinds"], err = st.KindCounts(ctx, q); err != nil {
			writeJSON(w, nil, err)
			return
		}
		incs, err := st.FindIncidents(ctx, store.IncidentFilter{Key: "src_ip:" + ip, Limit: 50})
		if err != nil {
			writeJSON(w, nil, err)
			return
		}
		acts, err := st.FindActions(ctx, store.ActionFilter{Target: ip, Limit: 50})
		if err != nil {
			writeJSON(w, nil, err)
			return
		}
		out["incidents"], out["actions"] = emptyIfNil(incs), emptyIfNil(acts)
		bans, err := e.ActiveBans(ctx)
		for _, b := range bans {
			if b.Target == ip {
				out["ban"] = b
			}
		}
		writeJSON(w, out, err)
	})

	mux.HandleFunc("GET /v1/watches", func(w http.ResponseWriter, r *http.Request) {
		v, err := e.Watches(r.Context())
		writeJSON(w, emptyIfNil(v), err)
	})
	mux.HandleFunc("POST /v1/watches", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Name      string           `json:"name"`
			Query     store.WatchQuery `json:"query"`
			Window    string           `json:"window"`
			Threshold int              `json:"threshold"`
			Severity  string           `json:"severity"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			badRequest(w, err)
			return
		}
		window, err := parseDuration(in.Window)
		if err != nil {
			badRequest(w, err)
			return
		}
		sev, ok := model.ParseSeverity(in.Severity)
		if !ok {
			sev = model.SevMedium
		}
		v, err := e.CreateWatch(r.Context(), store.Watch{Name: in.Name, Query: in.Query, Window: window, Threshold: in.Threshold, Severity: sev, By: "operator"})
		writeJSON(w, v, err)
	})
	mux.HandleFunc("PATCH /v1/watches/{id}", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Enabled *bool `json:"enabled"`
			Notify  *bool `json:"notify"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			badRequest(w, err)
			return
		}
		cur, err := st.GetWatch(r.Context(), r.PathValue("id"))
		if err != nil {
			writeJSON(w, nil, err)
			return
		}
		if in.Enabled != nil {
			cur.Enabled = *in.Enabled
		}
		if in.Notify != nil {
			cur.Notify = *in.Notify
		}
		v, err := e.SetWatchFlags(r.Context(), cur.ID, cur.Enabled, cur.Notify)
		writeJSON(w, v, err)
	})
	mux.HandleFunc("DELETE /v1/watches/{id}", func(w http.ResponseWriter, r *http.Request) {
		err := e.DeleteWatch(r.Context(), r.PathValue("id"))
		writeJSON(w, map[string]bool{"deleted": err == nil}, err)
	})

	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, configView(e), nil)
	})

	mux.HandleFunc("GET /v1/stream", func(w http.ResponseWriter, r *http.Request) { serveStream(w, r, e) })
}

func niceBucket(span time.Duration) time.Duration {
	for _, b := range []time.Duration{time.Second, 5 * time.Second, 15 * time.Second, time.Minute, 5 * time.Minute, 15 * time.Minute,
		time.Hour, 3 * time.Hour, 6 * time.Hour, 24 * time.Hour} {
		if span/b <= 120 {
			return b
		}
	}
	return 24 * time.Hour
}

type moduleView struct {
	Name   string `json:"name"`
	Module string `json:"module"`
	Tag    string `json:"tag,omitempty"`
	// Sends and To are the module's declared outbound label (ADR 0011);
	// Sends is empty when the module declares none.
	Sends module.Sends `json:"sends,omitempty"`
	To    string       `json:"to,omitempty"`
}

func newModuleView(sp config.ModuleSpec) moduleView {
	v := moduleView{Name: sp.DisplayName(), Module: sp.Module, Tag: sp.Tag}
	if o, ok := module.SendsOf(sp.Module); ok {
		v.Sends, v.To = o.Sends, o.To
	}
	return v
}

func moduleViews(specs []config.ModuleSpec) []moduleView {
	out := make([]moduleView, 0, len(specs))
	for i := range specs {
		out = append(out, newModuleView(specs[i]))
	}
	return out
}

// outboundViews lists every enabled module that sends data off the host,
// as warden doctor does: the module lists, then the analyst, chat, scorer
// and the proactive agent. The hub pull is not a module and is left out.
func outboundViews(c *config.Config) []moduleView {
	var specs []config.ModuleSpec
	for _, l := range [][]config.ModuleSpec{c.Sources, c.Parsers, c.Enrichers, c.Detectors, c.Auditors, c.Notifiers, c.Exporters, c.Enforcer.Actuators} {
		specs = append(specs, l...)
	}
	if c.Analyst.Enabled {
		specs = append(specs, c.Analyst.ModuleSpec)
	}
	if c.Chat.Enabled {
		specs = append(specs, c.Chat.ModuleSpec)
	}
	if c.Scorer.Enabled {
		specs = append(specs, c.Scorer.ModuleSpec)
	}
	if c.Agent.Proactive() {
		sp := c.Agent.ModuleSpec
		if sp.Name == "" {
			sp.Name = "agent (" + sp.Module + ")"
		}
		specs = append(specs, sp)
	}
	out := []moduleView{}
	for _, sp := range specs {
		v := newModuleView(sp)
		if v.Sends != module.SendsNothing {
			out = append(out, v) // undeclared ones too: what they send is unknown
		}
	}
	return out
}

// policyRuleView is a policy rule with every matcher it has. Leaving one
// out would show the rule as matching more than it does.
type policyRuleView struct {
	Kind       string        `json:"kind,omitempty"`
	By         string        `json:"by,omitempty"`
	MaxTTL     time.Duration `json:"max_ttl,omitempty"`
	Confidence string        `json:"confidence,omitempty"`
	Spoofable  string        `json:"spoofable,omitempty"`
	Attack     string        `json:"attack,omitempty"`
	Edge       string        `json:"edge,omitempty"`
	KEV        *bool         `json:"kev,omitempty"`
	Decide     model.Verdict `json:"decide"`
}

func policyRuleViews(rules []policy.Rule) []policyRuleView {
	out := make([]policyRuleView, 0, len(rules))
	for _, r := range rules {
		m := r.Match
		out = append(out, policyRuleView{Kind: m.Kind, By: m.By, MaxTTL: m.MaxTTL, Confidence: m.Confidence,
			Spoofable: m.Spoofable, Attack: m.Attack, Edge: m.Edge, KEV: m.KEV, Decide: r.Decide})
	}
	return out
}

// configView is the loaded configuration without module config bodies (which
// may reference secrets).
func configView(e *core.Engine) map[string]any {
	c := e.Config()
	pol := e.Policy()
	return map[string]any{
		"host":               c.Host,
		"data_dir":           c.DataDir,
		"layers":             emptyIfNil(c.Layers),
		"profiles":           emptyIfNil(c.Profiles),
		"outbound":           outboundViews(c),
		"pipeline":           map[string]any{"queue_size": c.Pipeline.QueueSize, "retention": c.Pipeline.Retention},
		"correlation_window": c.Correlation.Window,
		"policy": map[string]any{
			"mode": pol.Mode, "never_touch": emptyIfNil(pol.NeverTouch), "default": pol.Default,
			"rate_limit": map[string]any{"max_actions": pol.RateLimit.MaxActions, "per": pol.RateLimit.Per},
			"max_ttl":    pol.MaxTTL, "escalation": pol.Escalation, "rules": policyRuleViews(pol.Rules),
		},
		"sources":   moduleViews(c.Sources),
		"parsers":   moduleViews(c.Parsers),
		"enrichers": moduleViews(c.Enrichers),
		"detectors": moduleViews(c.Detectors),
		"auditors":  moduleViews(c.Auditors),
		"notifiers": moduleViews(c.Notifiers),
		"exporters": moduleViews(c.Exporters),
		"actuators": moduleViews(c.Enforcer.Actuators),
		"enforcer": map[string]any{"embedded": c.Enforcer.Embedded, "on_unreachable": c.Enforcer.OnUnreachable,
			"queue_size": c.Enforcer.QueueSize, "queue_timeout": c.Enforcer.QueueTimeout},
		"rules": map[string]any{"dirs": emptyIfNil(c.Rules.Dirs), "on_error": c.Rules.OnError},
		"analyst": map[string]any{"enabled": c.Analyst.Enabled, "module": c.Analyst.Module, "min_severity": c.Analyst.MinSeverity,
			"daily_budget": c.Analyst.DailyBudget},
		// The cascade (J3) runs only when the scorer is on and shadow is false.
		"scorer": map[string]any{"enabled": c.Scorer.Enabled, "module": c.Scorer.Module, "min_severity": c.Scorer.MinSeverity,
			"shadow": c.Scorer.Shadow == nil || *c.Scorer.Shadow, "thresholds": c.Scorer.Thresholds},
		"audit":     map[string]any{"every": c.Audit.Every, "summarize": c.Audit.Summarize},
		"reporting": map[string]any{"alert_min_severity": c.Reporting.AlertMinSeverity, "digest_every": c.Reporting.DigestEvery},
	}
}

// serveStream is the live update stream (Server-Sent Events).
func serveStream(w http.ResponseWriter, r *http.Request, e *core.Engine) {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	want := map[string]bool{}
	for _, t := range strings.Split(r.URL.Query().Get("types"), ",") {
		if t != "" {
			want[t] = true
		}
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, ": connected\n\n")
	if err := rc.Flush(); err != nil {
		return
	}
	ch, cancel := e.Bus().Subscribe(512)
	defer cancel()
	beat := time.NewTicker(15 * time.Second)
	defer beat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-beat.C:
			fmt.Fprint(w, ": ping\n\n")
		case u, ok := <-ch:
			if !ok {
				return
			}
			if len(want) > 0 && !want[u.Type] && u.Type != core.UpdateLagged {
				continue
			}
			b, err := json.Marshal(u)
			if err != nil {
				continue
			}
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", u.Type, b)
		}
		if err := rc.Flush(); err != nil {
			return
		}
	}
}
