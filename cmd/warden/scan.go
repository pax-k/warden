package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/ctl"
	"github.com/pax-k/warden/internal/packs"
	"github.com/pax-k/warden/internal/scan"
	"github.com/pax-k/warden/pkg/clock"
)

func scanCmd(load func() (*config.Config, error)) *cobra.Command {
	var submit, asJSON, queue bool
	cmd := &cobra.Command{
		Use:   "scan [PATH...]",
		Short: "Match files against the YARA rules of the loaded packs (warden-scan.service)",
		Long: `Walks scan.roots (or the paths given), matches every regular file up to
scan.max_file_size against the yara sections of the active rule packs, and
prints the hits. It follows no symlinks, changes no file and never acts.

With --submit (warden-scan.service), it scans scan.roots, keeps an mtime +
hash cache in scan.cache so a run reads only new and changed files, and
sends the hits to the daemon over the ctl socket. The daemon makes the
findings and file.yara events; a pack in monitor gives info findings.
With scan.roots empty it does nothing.

With --queue as well (warden-scan-queue.service), it scans only the files
source.fswatch saw written, which the daemon queued, and the daemon merges
their findings into the last full run's.`,
		Example: `  warden scan /var/www/html
  warden scan --submit   # what warden-scan.service runs`,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			roots := cfg.Scan.Roots
			if submit && len(args) > 0 {
				return errors.New("--submit scans scan.roots; give paths only without it")
			}
			if queue && !submit {
				return errors.New("--queue goes with --submit")
			}
			if len(args) > 0 {
				roots = args
			}
			if len(roots) == 0 {
				fmt.Fprintln(out, "scan.roots is empty: nothing to scan")
				return nil
			}
			ctx, cancel := signalContext()
			defer cancel()
			if submit {
				// One run at a time owns the cache. A queue run doesn't wait
				// for the nightly scan: it leaves the paths queued.
				unlock, ok, err := scan.Lock(cfg.Scan.Cache, !queue)
				if err != nil {
					return fmt.Errorf("scan cache lock: %w", err)
				}
				if !ok {
					fmt.Fprintln(out, "a full scan holds the cache; the queued files wait for the next run")
					return nil
				}
				defer unlock()
			}
			var files []string
			if queue {
				// Ask first: an empty queue (most minutes) costs no pack build.
				var q struct {
					Paths []string `json:"paths"`
				}
				if err := ctl.NewClient(cfg.CtlSocket).DoBody(ctx, "POST", "/v1/scan/queue", nil, nil, &q); err != nil {
					return fmt.Errorf("take the scan queue: %w", err)
				}
				if len(q.Paths) == 0 {
					fmt.Fprintln(out, "the scan queue is empty")
					return nil
				}
				files = q.Paths
			}
			res := packs.Build(cfg.PackDirs(), nil, time.Now())
			for _, err := range res.Errors {
				fmt.Fprintln(cmd.ErrOrStderr(), "warning: rule pack not loaded:", err)
			}
			res.InstallData()
			ps := scan.Packs()
			if submit && !queue {
				// The pending YARA drafts' clean scan runs with the nightly
				// scan (I8c); their hits are counted, never findings.
				var got struct {
					Drafts []scan.Draft `json:"drafts"`
				}
				if err := ctl.NewClient(cfg.CtlSocket).DoBody(ctx, "GET", "/v1/scan/drafts", nil, nil, &got); err != nil {
					fmt.Fprintln(cmd.ErrOrStderr(), "warning: the pending YARA drafts are not scanned this run:", err)
				}
				for _, d := range got.Drafts {
					p, err := scan.DraftPack(d)
					if err != nil {
						fmt.Fprintf(cmd.ErrOrStderr(), "warning: draft %s does not compile: %v\n", d.ID, err)
						continue
					}
					ps = append(ps, p)
				}
			}
			if len(ps) == 0 {
				fmt.Fprintln(out, "no active rule pack has a yara section (rules.dirs): nothing to match")
				return nil
			}
			opts := scan.Options{Roots: roots, Files: files, MaxFileSize: cfg.Scan.MaxFileSize, FileTimeout: cfg.Scan.FileTimeout, Budget: cfg.Scan.Budget, Clock: clock.Real{}}
			if y := cfg.Scan.YR; y.Path != "" {
				opts.YR = &scan.YR{Path: y.Path, SHA256: y.SHA256}
				if submit {
					opts.YR.Dir = filepath.Join(filepath.Dir(cfg.Scan.Cache), "yr") // the unit's StateDirectory
				}
			}
			if submit {
				opts.CachePath = cfg.Scan.Cache
				opts.CleanRoots = cfg.Scan.CleanRoots // the backtest (I7b) goes with what the daemon gets
			}
			rep, err := scan.Run(ctx, opts, ps)
			if err != nil {
				return err
			}
			for _, id := range slices.Sorted(maps.Keys(rep.NotRun)) {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: pack %s did not run: %s\n", id, rep.NotRun[id])
			}
			if len(files) > 0 {
				fmt.Fprintf(out, "%d queued files; ", len(files))
			}
			summary := fmt.Sprintf("%d files: %d read, %d unchanged, %d over the size cap, %d unreadable; %d hits", rep.Files, rep.Scanned, rep.Cached, rep.Skipped, rep.Errors, len(rep.Hits))
			if c := rep.Clean; c != nil {
				summary += fmt.Sprintf("; clean copies: %d files, %d hits (the backtest's false positives)", c.Files, len(c.Hits))
			}
			if rep.Partial {
				summary += " (scan.budget ran out; the next run continues)"
			}
			if submit {
				body, _ := json.Marshal(rep)
				var got core.ScanResult
				if err := ctl.NewClient(cfg.CtlSocket).DoBody(ctx, "POST", "/v1/scan", nil, bytes.NewReader(body), &got); err != nil {
					return fmt.Errorf("send to the daemon: %w", err)
				}
				if len(rep.Drafts) > 0 {
					summary += fmt.Sprintf("; %d pending YARA drafts scanned", len(rep.Drafts))
				}
				fmt.Fprintf(out, "%s; the daemon kept %d findings, queued %d events, refused %d hits\n", summary, got.Findings, got.Events, got.Rejected)
				return nil
			}
			if asJSON {
				return json.NewEncoder(out).Encode(rep)
			}
			for _, h := range rep.Hits {
				r, _ := scan.Lookup(h.Rule)
				fmt.Fprintf(out, "%s\t%s\t%s (by %s, %s)\n", h.Path, h.Rule, r.Description, r.Author, r.License)
			}
			fmt.Fprintln(out, summary)
			return nil
		},
	}
	cmd.Flags().BoolVar(&submit, "submit", false, "scan scan.roots with the cache and send the hits to the daemon")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the report as JSON")
	cmd.Flags().BoolVar(&queue, "queue", false, "with --submit: scan only the files the daemon queued (source.fswatch)")
	return cmd
}

// rulesCheckCmd validates pack and rule files without a daemon or a config.
func rulesCheckCmd() *cobra.Command {
	var yr string
	c := &cobra.Command{
		Use:   "check FILE...",
		Short: "Check rule packs and rule files load, including YARA rules yargo must be able to run",
		Long: `Loads each file as warden would: a pack's sections are decoded and checked,
and a yara section is parsed and compiled with yargo, so a rule that uses
a module, syntax or construct outside yargo's subset is refused here
rather than skipped on a host. A yara section with engine: yr is read for
its rules' names and meta; with --yr it is also compiled with that yr
binary.`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, files []string) error {
			var bad []string
			for _, f := range files {
				p, err := packs.LoadAny(f)
				if err != nil {
					fmt.Fprintln(cmd.OutOrStdout(), err)
					bad = append(bad, f)
					continue
				}
				note := ""
				if set, ok := p.Section("yara").(*scan.Set); ok && set.Engine == scan.EngineYR {
					if yr == "" {
						note = " (engine yr: not compiled; give --yr to compile with yr)"
					} else if err := scan.CompileYR(cmd.Context(), yr, set.Source); err != nil {
						fmt.Fprintf(cmd.OutOrStdout(), "%s: yr compile: %v\n", f, err)
						bad = append(bad, f)
						continue
					} else {
						note = " (compiled with yr)"
					}
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s: ok, %d rules%s\n", f, len(p.RuleIDs()), note)
			}
			if len(bad) > 0 {
				return fmt.Errorf("%d of %d files do not load: %s", len(bad), len(files), strings.Join(bad, ", "))
			}
			return nil
		},
	}
	c.Flags().StringVar(&yr, "yr", "", "a YARA-X yr binary to compile engine: yr sections with")
	return c
}
