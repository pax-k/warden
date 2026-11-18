// Package rulestest explains what warden does with individual log lines:
// which parser handles them, the event produced, which detection rules fire,
// and what the policy would decide. It backs `warden rules test`.
package rulestest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/packs"
	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// Options for Run.
type Options struct {
	Tag    string    // parser routing tag; empty tries every parser
	Repeat int       // feed each line this many times (to reach thresholds)
	Now    time.Time // anchors year inference for syslog lines; default now
}

// Fired is a signal plus the policy's verdict on each of its proposals.
type Fired struct {
	AtRepeat  int
	Signal    model.Signal
	Decisions []model.Decision
}

// LineResult is what happened to one input line.
type LineResult struct {
	Line   string
	Parser string
	Events []model.Event
	Fired  []Fired
}

// Run feeds lines through a fresh pipeline (no store, no enforcer, nothing is
// executed). Detector state carries over between lines, like in the daemon.
func Run(ctx context.Context, cfg *config.Config, lines []string, opt Options) ([]LineResult, error) {
	if opt.Repeat < 1 {
		opt.Repeat = 1
	}
	now := opt.Now
	if now.IsZero() {
		now = time.Now()
	}
	clk := clock.NewFake(now)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	pipe, err := core.NewPipeline(ctx, cfg, module.Deps{Log: log, Clock: clk, Host: cfg.Host})
	if err != nil {
		return nil, err
	}
	taken := map[string]string{}
	for _, r := range pipe.Rules() {
		taken[r.ID] = r.Detector
	}
	pk := packs.Build(cfg.Rules.Dirs, taken, now)
	if len(pk.Errors) > 0 {
		return nil, errors.Join(pk.Errors...)
	}
	detect := func(ev *model.Event) []model.Signal {
		sigs := pipe.Detect(ev)
		for _, d := range pk.Detectors {
			sigs = append(sigs, d.Detector.Observe(ev)...)
		}
		return sigs
	}
	monitor := func(by string) bool {
		id, _ := strings.CutPrefix(by, "rule:")
		return pk.Modes[id] == packs.ModeMonitor
	}
	var out []LineResult
	for _, line := range lines {
		res := LineResult{Line: line}
		for i := 1; i <= opt.Repeat; i++ {
			r := model.RawRecord{Source: "rules-test", Tag: opt.Tag, Line: line}
			evs, parser, _ := pipe.Parse(&r)
			if i == 1 {
				res.Parser, res.Events = parser, evs
			}
			for j := range evs {
				pipe.Enrich(&evs[j])
				// Space repeats one second apart so they stay inside rule windows.
				evs[j].Time = evs[j].Time.Add(time.Duration(i-1) * time.Second)
				for _, s := range detect(&evs[j]) {
					f := Fired{AtRepeat: i, Signal: s}
					for _, p := range s.Proposes {
						f.Decisions = append(f.Decisions, cfg.Policy.Decide(p, policy.State{Monitor: monitor(p.By)}))
					}
					res.Fired = append(res.Fired, f)
				}
			}
		}
		out = append(out, res)
	}
	return out, nil
}

// Format prints results for humans.
func Format(w io.Writer, results []LineResult, repeat int) {
	for n, r := range results {
		fmt.Fprintf(w, "line %d: %s\n", n+1, truncate(r.Line, 160))
		if len(r.Events) == 0 {
			fmt.Fprintln(w, "  not parsed (no parser produced an event; check the tag / log format)")
			fmt.Fprintln(w)
			continue
		}
		for _, e := range r.Events {
			fmt.Fprintf(w, "  %s -> %s", r.Parser, e.Kind)
			if e.SrcIP.IsValid() {
				fmt.Fprintf(w, " src_ip=%s", e.SrcIP)
			}
			if e.User != "" {
				fmt.Fprintf(w, " user=%s", e.User)
			}
			keys := make([]string, 0, len(e.Fields))
			for k := range e.Fields {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if v := e.Fields[k]; v != "" {
					fmt.Fprintf(w, " %s=%q", k, truncate(v, 60))
				}
			}
			fmt.Fprintln(w)
		}
		if len(r.Fired) == 0 {
			fmt.Fprintf(w, "  no rule fired (after %d×; a rule that already fired for the same key stays quiet for its window)\n", repeat)
		}
		for _, f := range r.Fired {
			fmt.Fprintf(w, "  fired %s (%s) at repeat %d, key=%s\n", f.Signal.RuleID, f.Signal.Severity, f.AtRepeat, f.Signal.Key)
			for _, d := range f.Decisions {
				fmt.Fprintf(w, "    policy: %s %s %s ttl=%s (%s)\n", d.Verdict, d.Proposal.Kind, d.Proposal.Target, d.TTL, d.Reason)
			}
		}
		fmt.Fprintln(w)
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// SplitLines turns stdin text into non-empty lines.
func SplitLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimRight(l, "\r"); strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

// List prints the rule packs (built-in and from cfg.Rules.Dirs) and every
// rule with its pack, mode and source, without a running daemon.
func List(ctx context.Context, cfg *config.Config, w io.Writer) error {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	pipe, err := core.NewPipeline(ctx, cfg, module.Deps{Log: log, Clock: clock.Real{}, Host: cfg.Host})
	if err != nil {
		return err
	}
	taken := map[string]string{}
	rules := pipe.Rules()
	for _, r := range rules {
		taken[r.ID] = r.Detector
	}
	pk := packs.Build(cfg.Rules.Dirs, taken, time.Now())
	for _, d := range pk.Detectors {
		if rl, ok := d.Detector.(module.RuleLister); ok {
			for _, r := range rl.Rules() {
				r.Detector = d.Name
				rules = append(rules, r)
			}
		}
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PACK\tVERSION\tMODE\tSTATE\tSOURCE")
	for _, p := range pk.Info {
		state := "loaded"
		switch {
		case p.Error != "":
			state = "FAILED: " + p.Error
		case p.Inactive != "":
			state = "inactive: " + p.Inactive
		case p.UsedBy != "":
			state = "data for " + p.UsedBy
		}
		id := p.ID
		if id == "" {
			id = "?"
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\n", id, p.Version, p.Mode, state, p.Source)
	}
	fmt.Fprintln(tw)
	fmt.Fprintln(tw, "RULE\tPACK\tMODE\tSEVERITY\tCONDITION")
	for _, r := range rules {
		mode, pack := r.Mode, r.Pack
		if mode == "" {
			mode = "enforce"
		}
		if pack == "" {
			pack = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.ID, pack, mode, r.Severity, r.Summary)
	}
	return tw.Flush()
}
