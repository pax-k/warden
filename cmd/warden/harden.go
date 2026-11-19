package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/harden"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// hardenAuditors are the auditors whose findings carry fixes (F1), with the
// config key that points each at the files it reads.
var hardenAuditors = []struct{ module, key, path string }{
	{"auditor.sshd", "path", "etc/ssh/sshd_config"},
	{"auditor.sysctl", "proc_root", "proc"},
}

func hardenCmd(load func() (*config.Config, error), cfgPath *string) *cobra.Command {
	c := &cobra.Command{Use: "harden", Short: "Plan fixes for sshd and sysctl findings (ADR 0012)"}
	var asJSON bool
	var out, root string
	plan := &cobra.Command{
		Use:   "plan",
		Short: "Show the lines warden would write to fix sshd and sysctl findings; changes nothing",
		Long: `Runs the sshd and sysctl auditors and shows, for each finding with a fix,
the line warden would write and whether it would take effect. warden only
ever writes two files: ` + harden.SSHDDropIn + ` and ` + harden.SysctlFile + `.
A fix is "overridden" when a file sshd or systemd-sysctl reads first (or a
Match block) sets the same key, and "risky" when it can lock you out or
cannot be undone without a reboot; those need --only on apply.

The plan reads files and writes nothing, except the plan itself with -o.
Run it as root so it can read every file; an unreadable file is listed and
the plan is marked partial. --root DIR reads a copy of a host's /etc and
/proc under DIR instead (for testing; the sshd auditor still resolves an
absolute Include against /, so use relative ones in such a copy).`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := freshPlan(load, root)
			if err != nil {
				return err
			}
			if out != "" {
				b, _ := json.MarshalIndent(p, "", "  ")
				if err := os.WriteFile(out, append(b, '\n'), 0o600); err != nil {
					return err
				}
			}
			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(p)
			}
			printPlan(cmd, p, true)
			if out != "" {
				fmt.Fprintf(cmd.OutOrStdout(), "\nPlan written to %s.\n", out)
			}
			return nil
		},
	}
	plan.Flags().BoolVar(&asJSON, "json", false, "print the plan as JSON")
	plan.Flags().StringVarP(&out, "output", "o", "", "also write the plan as JSON to `FILE`")
	plan.Flags().StringVar(&root, "root", "", "read the host's files under `DIR` instead of / (testing)")
	c.AddCommand(plan, hardenApplyCmd(load, cfgPath), hardenConfirmCmd(), hardenRollbackCmd(load), hardenStatusCmd())
	return c
}

// freshPlan runs the sshd and sysctl auditors and plans their fixes.
func freshPlan(load func() (*config.Config, error), root string) (*harden.Plan, error) {
	specs, err := hardenSpecs(load, root)
	if err != nil {
		return nil, err
	}
	ctx, cancel := signalContext()
	defer cancel()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	deps := module.Deps{Log: log, Clock: clock.Real{}}
	var findings []model.Finding
	for _, s := range specs {
		a, err := core.Provision[module.Auditor](ctx, s, deps)
		if err != nil {
			return nil, err
		}
		fs, err := a.Audit(ctx)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.DisplayName(), err)
		}
		for i := range fs {
			if fs[i].Auditor == "" {
				fs[i].Auditor = s.DisplayName()
			}
		}
		findings = append(findings, fs...)
	}
	return harden.Build(root, findings, clock.Real{}.Now())
}

// hardenSpecs takes the configured sshd and sysctl auditors (for their skip
// lists), or their defaults when none is configured or there is no config.
// With root, each is pointed at the files under it.
func hardenSpecs(load func() (*config.Config, error), root string) ([]config.ModuleSpec, error) {
	cfg, err := load()
	switch {
	case errors.Is(err, fs.ErrNotExist):
		fmt.Fprintln(os.Stderr, "warden: no config file; using the sshd and sysctl auditors' defaults")
	case err != nil:
		return nil, err
	}
	var specs []config.ModuleSpec
	for _, h := range hardenAuditors {
		var found []config.ModuleSpec
		if cfg != nil {
			for _, s := range cfg.Auditors {
				if s.Module == h.module {
					found = append(found, s)
				}
			}
		}
		if len(found) == 0 {
			found = []config.ModuleSpec{{Module: h.module}}
		}
		for _, s := range found {
			if root != "" {
				m := map[string]any{}
				if s.Config.Kind != 0 {
					if err := s.Config.Decode(&m); err != nil {
						return nil, fmt.Errorf("%s: %w", s.DisplayName(), err)
					}
				}
				m[h.key] = filepath.Join(root, h.path)
				var n yaml.Node
				if err := n.Encode(m); err != nil {
					return nil, err
				}
				s.Config = n
			}
			specs = append(specs, s)
		}
	}
	return specs, nil
}

func printPlan(cmd *cobra.Command, p *harden.Plan, footer bool) {
	w := cmd.OutOrStdout()
	if len(p.Entries) == 0 {
		fmt.Fprintln(w, "No sshd or sysctl finding has a fix: nothing to write.")
		return
	}
	files := make([]string, 0, len(p.Diffs))
	for f := range p.Diffs {
		files = append(files, f)
	}
	sort.Strings(files)
	for _, f := range files {
		fmt.Fprintf(w, "%s\n", p.Diffs[f])
	}
	if len(files) == 0 {
		fmt.Fprint(w, "Nothing to write: every fix is already in place, overridden, risky or skipped.\n\n")
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "STATUS\tCHECK\tLINE\tWHY")
	for _, e := range p.Entries {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", e.Status, e.Check, e.Line, e.Reason)
	}
	tw.Flush()
	if len(p.Partial) > 0 {
		fmt.Fprintf(w, "\nPartial plan: could not read %v. Run it as root; an override in those files would be missed.\n", p.Partial)
	}
	if footer {
		fmt.Fprintln(w, "\nNothing was changed. Apply with sudo warden harden apply; risky fixes only with --only CHECK.")
	}
}
