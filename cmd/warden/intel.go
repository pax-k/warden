package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/intel"
	"github.com/pax-k/warden/internal/packs"
	"github.com/pax-k/warden/internal/packs/gen/sigma"
	"github.com/pax-k/warden/modules/enricher/iplist"
	"github.com/pax-k/warden/modules/enricher/warninglist"
	"github.com/pax-k/warden/pkg/module"
)

// intelConfig returns the enricher.iplist settings from the config. found is
// false when the enricher is not configured.
func intelConfig(load func() (*config.Config, error)) (dir string, lists []intel.List, found bool, err error) {
	cfg, err := load()
	if err != nil {
		return "", nil, false, err
	}
	for _, s := range cfg.Enrichers {
		if s.Module == "enricher.iplist" {
			c, lists, err := iplist.ParseConfig(s.Cfg())
			if err != nil {
				return "", nil, true, err
			}
			return c.Dir, lists, true, nil
		}
	}
	return filepath.Join(cfg.DataDir, "intel"), nil, false, nil
}

// intelSources asks every configured module that implements intel.Provider
// for the datasets `warden intel update` keeps current. dir, when set,
// overrides where IP lists are written; allowShrink accepts lists the shrink
// guard would refuse (intel.ListSource.AllowShrink).
func intelSources(load func() (*config.Config, error), dir string, allowShrink bool) ([]intel.Source, error) {
	cfg, err := load()
	if err != nil {
		return nil, err
	}
	var out []intel.Source
	for _, s := range cfg.Enrichers {
		m, err := module.New(s.Module)
		if err != nil {
			return nil, err
		}
		p, ok := m.(intel.Provider)
		if !ok {
			continue
		}
		srcs, err := p.IntelSources(s.Cfg())
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.Module, err)
		}
		for _, src := range srcs {
			if ls, ok := src.(intel.ListSource); ok {
				if dir != "" {
					ls.Dir = dir
				}
				ls.AllowShrink = allowShrink
				src = ls
			} else if sa, ok := src.(intel.ShrinkAllower); ok && allowShrink {
				src = sa.AllowShrink()
			}
			out = append(out, src)
		}
	}
	return out, nil
}

func intelCmd(load func() (*config.Config, error)) *cobra.Command {
	var dir string
	var force, allowShrink bool
	update := &cobra.Command{
		Use:   "update",
		Short: "Download the intel data the configured enrichers use (IP lists and more)",
		Long: `Downloads every dataset the configured enrichers need (today the lists in
enricher.iplist) whose refresh interval has passed (all of them with --force).
Each is checked (it parses, stays under its size cap, is not suddenly empty,
and has not shrunk below min_ratio of the last copy) and replaces the local
copy atomically. A failed download keeps the
previous copy. A running daemon picks new copies up within a few minutes. Run
it hourly, e.g. with deploy/systemd/warden-intel.timer.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			srcs, err := intelSources(load, dir, allowShrink)
			if err != nil {
				return err
			}
			if len(srcs) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "nothing to download: add enricher.iplist with lists to the config (see `warden intel lists`)")
				return nil
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Minute)
			defer cancel()
			var errs []error
			for _, r := range intel.UpdateSources(ctx, nil, srcs, time.Now(), force) {
				switch {
				case r.Err != nil:
					errs = append(errs, r.Err)
					fmt.Fprintf(cmd.OutOrStdout(), "%-18s FAILED (kept the previous copy): %v\n", r.Name, r.Err)
				case r.Skipped != "":
					fmt.Fprintf(cmd.OutOrStdout(), "%-18s skipped: %s\n", r.Name, r.Skipped)
				default:
					fmt.Fprintf(cmd.OutOrStdout(), "%-18s updated: %d %s\n", r.Name, r.Count, r.Unit)
				}
			}
			return errors.Join(errs...)
		},
	}
	update.Flags().StringVar(&dir, "dir", "", "directory to write to (default: from config)")
	update.Flags().BoolVar(&allowShrink, "allow-shrink", false, "accept lists that shrank below their min_ratio (after checking the source really shrank)")
	update.Flags().BoolVar(&force, "force", false, "download every list, even if it is fresh")

	lists := &cobra.Command{
		Use:   "lists",
		Short: "Show the built-in and configured lists, their licences and local copies",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cdir, configured, _, err := intelConfig(load)
			if err != nil {
				return err
			}
			if dir == "" {
				dir = cdir
			}
			on := map[string]bool{}
			for _, l := range configured {
				on[l.Name] = true
			}
			all := append([]intel.List{}, configured...)
			for _, b := range intel.Builtin {
				if !on[b.Name] {
					all = append(all, b)
				}
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "LIST\tENABLED\tCONFIDENCE\tPROVIDER\tLOCAL COPY\tLICENCE")
			for _, l := range all {
				l = l.Defaults()
				local := "none"
				if m, ok := intel.ReadMeta(dir, l.Name); ok {
					local = fmt.Sprintf("%d prefixes, %s", m.Prefixes, m.Updated.Local().Format("2006-01-02 15:04"))
				}
				conf := strconv.Itoa(l.Confidence)
				if l.Anon != "" {
					conf = "label net.anon=" + l.Anon
				}
				fmt.Fprintf(tw, "%s\t%v\t%s\t%s\t%s\t%s\n", l.Name, on[l.Name], conf, l.ProviderName(), local, l.Licence)
			}
			srcs, err := intelSources(load, "", false)
			if err != nil {
				return err
			}
			other := false
			for _, s := range srcs {
				if _, ok := s.(intel.ListSource); ok {
					continue
				}
				if !other {
					fmt.Fprintf(tw, "\nOTHER SOURCE\tREFRESH\tLOCAL COPY\tLICENCE\t\n")
					other = true
				}
				local := "none (bundled snapshot in use)"
				if t, ok := s.LastUpdate(); ok {
					local = t.Local().Format("2006-01-02 15:04")
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t\n", s.Name(), s.Refresh(), local, s.Licence())
			}
			b, err := warninglist.Bundled()
			if err != nil {
				return err
			}
			fmt.Fprintf(tw, "\nWARNINGLIST (enricher.warninglist)\tCATEGORY\tCIDRS\t\t\n")
			for _, l := range b.Lists {
				fmt.Fprintf(tw, "%s\t%s\t%d\t\t\n", l.Name, l.Category, len(l.CIDRs))
			}
			fmt.Fprintf(tw, "\nwarninglists: %s at %.12s, %s\n", b.Source, b.Commit, b.Licence)
			return tw.Flush()
		},
	}
	lists.Flags().StringVar(&dir, "dir", "", "directory to read from (default: from config)")

	lookup := &cobra.Command{
		Use:   "lookup IP...",
		Short: "Show which lists and warninglists contain addresses",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cdir, configured, _, err := intelConfig(load)
			if err != nil {
				return err
			}
			if dir == "" {
				dir = cdir
			}
			if len(configured) == 0 {
				configured = intel.Builtin // look in whatever was downloaded
			}
			set, status, _ := intel.Load(dir, configured, time.Now(), nil)
			for _, st := range status {
				if st.Problem != "" && !strings.HasPrefix(st.Problem, "not downloaded") {
					fmt.Fprintf(cmd.ErrOrStderr(), "%s: %s\n", st.Name, st.Problem)
				}
			}
			wl := &warninglist.Enricher{}
			if err := wl.Provision(cmd.Context(), module.Deps{}, module.EmptyConfig{}); err != nil {
				return err
			}
			for _, a := range args {
				addr, err := netip.ParseAddr(a)
				if err != nil {
					return err
				}
				var parts []string
				if hit, ok := set.Lookup(addr); ok {
					if len(hit.Lists) > 0 {
						parts = append(parts, fmt.Sprintf("listed: %s (confidence %d, %d independent)", strings.Join(hit.Lists, ","), hit.Confidence, hit.Count))
					}
					if len(hit.Anon) > 0 {
						parts = append(parts, "anonymiser: "+strings.Join(hit.Anon, ","))
					}
				}
				if b := wl.Benign(addr); len(b) > 0 {
					parts = append(parts, "benign: "+strings.Join(b, ","))
				}
				if len(parts) == 0 {
					parts = []string{"not on any list"}
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\n", addr, strings.Join(parts, "; "))
			}
			return nil
		},
	}
	lookup.Flags().StringVar(&dir, "dir", "", "directory to read from (default: from config)")

	var pullOut, pullID string
	pull := &cobra.Command{
		Use:   "pull-rules LIST",
		Short: "Turn the Sigma indicators of a TAXII / OpenCTI collection into a draft pack",
		Long: `Reads the TAXII 2.1 collection of an enricher.iplist list with format taxii
(an OpenCTI or other TAXII server) and converts its Sigma indicators (pattern_type
sigma) with the same converter as warden rules import sigma. The result is a pack
in monitor mode for normal review, backtest and promotion; nothing is loaded.
YARA and other non-IP indicators are counted and left out.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, configured, _, err := intelConfig(load)
			if err != nil {
				return err
			}
			var l intel.List
			for _, x := range configured {
				if x.Name == args[0] {
					l = x.Defaults()
				}
			}
			if l.Name == "" || l.Format != "taxii" {
				return fmt.Errorf("no enricher.iplist list %q with format taxii", args[0])
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Minute)
			defer cancel()
			objs, err := intel.TAXIIObjects(ctx, intel.HTTPClient(2*time.Minute), l)
			if err != nil {
				return err
			}
			tmp, err := os.MkdirTemp("", "warden-pull-rules")
			if err != nil {
				return err
			}
			defer os.RemoveAll(tmp)
			counts := map[string]int{}
			now := time.Now()
			for i, raw := range objs {
				var ind intel.STIXIndicator
				if json.Unmarshal(raw, &ind) != nil || !ind.Usable(now) {
					continue
				}
				pt := ind.PatternType
				if pt == "" {
					pt = "stix"
				}
				counts[pt]++
				if pt == "sigma" {
					if err := os.WriteFile(filepath.Join(tmp, fmt.Sprintf("%05d.yml", i)), []byte(ind.Pattern), 0o600); err != nil {
						return err
					}
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%d objects; indicators by pattern type: %v\n", len(objs), counts)
			if counts["sigma"] == 0 {
				return fmt.Errorf("no Sigma indicators in %s", l.Name)
			}
			res, err := sigma.Convert(tmp, sigma.Options{PackID: pullID})
			if err != nil {
				return err
			}
			for _, sk := range res.Skipped {
				fmt.Fprintf(cmd.OutOrStdout(), "skipped  %s: %s\n", sk.Rule, sk.Reason)
			}
			if res.Pack == nil {
				return fmt.Errorf("none of the %d Sigma indicators could be converted", counts["sigma"])
			}
			if _, err := packs.Parse(res.Pack, pullOut, false); err != nil {
				return fmt.Errorf("converted pack does not validate (a converter bug): %w", err)
			}
			if err := os.WriteFile(pullOut, res.Pack, 0o644); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "converted %d, skipped %d; wrote %s (monitor mode; review and backtest it before use)\n", len(res.Converted), len(res.Skipped), pullOut)
			return nil
		},
	}
	pull.Flags().StringVar(&pullOut, "out", "pulled-rules.yaml", "pack file to write")
	pull.Flags().StringVar(&pullID, "id", "pulled-rules", "pack id")

	c := &cobra.Command{Use: "intel", Short: "IP reputation lists, indicator feeds and warninglists"}
	c.AddCommand(update, lists, lookup, pull)
	return c
}
