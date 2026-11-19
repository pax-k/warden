package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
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
	var submit, asJSON bool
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
With scan.roots empty it does nothing.`,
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
			if len(args) > 0 {
				roots = args
			}
			if len(roots) == 0 {
				fmt.Fprintln(out, "scan.roots is empty: nothing to scan")
				return nil
			}
			res := packs.Build(cfg.Rules.Dirs, nil, time.Now())
			for _, err := range res.Errors {
				fmt.Fprintln(cmd.ErrOrStderr(), "warning: rule pack not loaded:", err)
			}
			res.InstallData()
			ps := scan.Packs()
			if len(ps) == 0 {
				fmt.Fprintln(out, "no active rule pack has a yara section (rules.dirs): nothing to match")
				return nil
			}
			opts := scan.Options{Roots: roots, MaxFileSize: cfg.Scan.MaxFileSize, FileTimeout: cfg.Scan.FileTimeout, Budget: cfg.Scan.Budget, Clock: clock.Real{}}
			if submit {
				opts.CachePath = cfg.Scan.Cache
			}
			ctx, cancel := signalContext()
			defer cancel()
			rep, err := scan.Run(ctx, opts, ps)
			if err != nil {
				return err
			}
			summary := fmt.Sprintf("%d files: %d read, %d unchanged, %d over the size cap, %d unreadable; %d hits", rep.Files, rep.Scanned, rep.Cached, rep.Skipped, rep.Errors, len(rep.Hits))
			if rep.Partial {
				summary += " (scan.budget ran out; the next run continues)"
			}
			if submit {
				body, _ := json.Marshal(rep)
				var got core.ScanResult
				if err := ctl.NewClient(cfg.CtlSocket).DoBody(ctx, "POST", "/v1/scan", nil, bytes.NewReader(body), &got); err != nil {
					return fmt.Errorf("send to the daemon: %w", err)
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
	return cmd
}

// rulesCheckCmd validates pack and rule files without a daemon or a config.
func rulesCheckCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "check FILE...",
		Short: "Check rule packs and rule files load, including YARA rules yargo must be able to run",
		Long: `Loads each file as warden would: a pack's sections are decoded and checked,
and a yara section is parsed and compiled with yargo, so a rule that uses
a module, syntax or construct outside yargo's subset is refused here
rather than skipped on a host.`,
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
				fmt.Fprintf(cmd.OutOrStdout(), "%s: ok, %d rules\n", f, len(p.RuleIDs()))
			}
			if len(bad) > 0 {
				return fmt.Errorf("%d of %d files do not load: %s", len(bad), len(files), strings.Join(bad, ", "))
			}
			return nil
		},
	}
}
