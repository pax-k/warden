// Package replay runs log files through the full pipeline with a simulated
// clock and the dry-run actuator, and summarizes what warden would have done.
package replay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/enforcer"
	"github.com/pax-k/warden/internal/packs"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/modules/actuator/dryrun"
	"github.com/pax-k/warden/modules/source/replay"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// Input is one file to replay, optionally with a parser tag ("sshd", "nginx").
type Input struct {
	Path string
	Tag  string
}

// ParseInput accepts "path" or "path:tag".
func ParseInput(s string) Input {
	if i := strings.LastIndexByte(s, ':'); i > 0 && !strings.Contains(s[i:], "/") {
		return Input{Path: s[:i], Tag: s[i+1:]}
	}
	return Input{Path: s}
}

// Result is what replay produced.
type Result struct {
	Incidents []model.Incident
	Actions   []store.ActionRow
	Counters  map[string]uint64
}

// Options for Run.
type Options struct {
	Log         *slog.Logger
	WithAnalyst bool
	// Now anchors the simulated clock (syslog lines carry no year). Default: wall clock.
	Now time.Time
	// After, if set, runs once the replay has finished, while the engine and
	// its store are still open (used to serve the dashboard over the result).
	After func(ctx context.Context, e *core.Engine) error
	// Before, if set, runs once the engine exists and before any input is
	// replayed (used to attach the agent, so its triggers see the events).
	Before func(ctx context.Context, e *core.Engine) error
	// DB, if set, is the store file to use and keep, so a second replay on
	// it is a daemon restart (T4's test). Default: a temporary one.
	DB string
}

// Run replays inputs. The config's sources, enforcer and notifiers are
// replaced; parsers, detectors, correlation and policy are used as configured.
func Run(ctx context.Context, cfg *config.Config, inputs []Input, opt Options) (*Result, error) {
	log := opt.Log
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	db := opt.DB
	if db == "" {
		dir, err := os.MkdirTemp("", "warden-replay-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)
		db = filepath.Join(dir, "replay.db")
	}
	st, err := store.Open(db, store.Options{Lossless: true})
	if err != nil {
		return nil, err
	}
	defer st.Close()

	cfg.Analyst.Enabled = cfg.Analyst.Enabled && opt.WithAnalyst
	act := dryrun.New()
	// The enforcer shares the engine's simulated clock, so ban expiries are
	// measured in replayed time rather than against the wall clock.
	clk := &engineClock{}
	_ = act.Provision(ctx, module.Deps{Log: log, Clock: clk}, module.EmptyConfig{})
	enf, err := enforcer.NewLocal([]module.Actuator{act}, cfg.NeverTouch(), cfg.Policy.MaxTTL, clk, log)
	if err != nil {
		return nil, err
	}

	for _, in := range inputs {
		if _, err := os.Stat(in.Path); err != nil {
			return nil, err
		}
	}
	// One sequential source keeps output deterministic.
	srcs := []core.NamedSource{{Name: "replay", Src: &sequential{inputs: inputs}}}
	e, err := core.New(ctx, cfg, core.Options{Log: log, Store: st, Enforcer: enf, Replay: true, Sources: srcs, DisableNotifiers: true, ReplayStart: opt.Now})
	if err != nil {
		return nil, err
	}
	if pr := packs.Apply(e, cfg.Rules.Dirs, time.Now()); len(pr.Errors) > 0 {
		return nil, errors.Join(pr.Errors...)
	}
	clk.e.Store(e)
	if opt.Before != nil {
		if err := opt.Before(ctx, e); err != nil {
			return nil, err
		}
	}
	if err := e.Run(ctx); err != nil {
		return nil, err
	}
	incs, err := st.ListIncidents(ctx, "", time.Time{}, 100000)
	if err != nil {
		return nil, err
	}
	acts, err := st.ListActions(ctx, "", 100000)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(incs, func(i, j int) bool { return incs[i].Opened.Before(incs[j].Opened) })
	sort.SliceStable(acts, func(i, j int) bool { return acts[i].Created.Before(acts[j].Created) })
	if opt.After != nil {
		if err := opt.After(ctx, e); err != nil {
			return nil, err
		}
	}
	return &Result{Incidents: incs, Actions: acts, Counters: e.Metrics.Snapshot()}, nil
}

// engineClock follows the engine's clock once the engine exists.
type engineClock struct{ e atomic.Pointer[core.Engine] }

func (c *engineClock) Now() time.Time {
	if e := c.e.Load(); e != nil {
		return e.Now()
	}
	return clock.Real{}.Now()
}

// Format renders a deterministic, human-readable summary (no random IDs).
func Format(w io.Writer, r *Result) {
	events := uint64(0)
	for k, v := range r.Counters {
		if strings.HasPrefix(k, "warden_events_total") {
			events += v
		}
	}
	fmt.Fprintf(w, "events: %d  unparsed: %d  incidents: %d  actions: %d\n\n",
		events, r.Counters["warden_records_unparsed_total"], len(r.Incidents), len(r.Actions))
	fmt.Fprintln(w, "INCIDENTS")
	for _, inc := range r.Incidents {
		rules := map[string]int{}
		for _, s := range inc.Signals {
			rules[s.RuleID]++
		}
		names := make([]string, 0, len(rules))
		for k := range rules {
			names = append(names, k)
		}
		sort.Strings(names)
		fmt.Fprintf(w, "  %s  %-8s  %-28s rules=%s\n", inc.Opened.UTC().Format("2006-01-02 15:04:05"), inc.Severity, inc.Key, strings.Join(names, ","))
		if a := inc.Assessment; a != nil {
			fmt.Fprintf(w, "      analyst: %s (%.2f) %s\n", a.Verdict, a.Confidence, firstLine(a.Summary))
		}
	}
	fmt.Fprintln(w, "\nDECISIONS")
	for _, a := range r.Actions {
		fmt.Fprintf(w, "  %s  %-8s %s %-16s ttl=%-8s by=%s  (%s)\n", a.Created.UTC().Format("2006-01-02 15:04:05"), a.Status, a.Kind, a.Target, a.TTL, a.By, a.Decision)
	}
}

// sequential replays inputs one after another, tagging each record.
type sequential struct{ inputs []Input }

func (s *sequential) Provision(context.Context, module.Deps, module.Config) error { return nil }

func (s *sequential) Run(ctx context.Context, emit func(model.RawRecord) bool) error {
	for _, in := range s.inputs {
		src := replay.NewPath(in.Path)
		tag := in.Tag
		err := src.Run(ctx, func(r model.RawRecord) bool {
			r.Tag = tag
			r.Source = filepath.Base(in.Path)
			return emit(r)
		})
		if err != nil {
			return fmt.Errorf("%s: %w", in.Path, err)
		}
	}
	return nil
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	return s
}
