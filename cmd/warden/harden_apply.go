package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/ctl"
	"github.com/pax-k/warden/internal/harden"
	"github.com/pax-k/warden/internal/setup"
	"github.com/pax-k/warden/pkg/clock"
)

// The commands that change the host (F2; ADR 0012). Only an operator runs
// them, as root: no daemon, job, API or timer starts apply. The one timer,
// started by apply for its confirm window, can only run rollback.

func hardenApplyCmd(load func() (*config.Config, error), cfgPath *string) *cobra.Command {
	var only []string
	var yes bool
	var window time.Duration
	cmd := &cobra.Command{
		Use:   "apply [PLAN]",
		Short: "Write the planned sshd and sysctl fixes, with a backup and a confirm window",
		Long: `Applies a plan saved with "warden harden plan -o PLAN", or works one out now
and shows it. A saved plan is refused when a file it read has changed.

It backs up both warden files and the live sysctl values under
` + harden.BackupDir + `, writes the files, checks sshd with "sshd -t"
before reloading it and reads the result back with "sshd -T". Any failure
restores the backup.

After an sshd change a confirm window opens (--confirm, 120s): log in from a
new SSH session and run "sudo warden harden confirm". Without it, the
change rolls itself back. --confirm 0 skips the window.

Risky fixes (PasswordAuthentication no, …) are applied only when named with
--only; for PasswordAuthentication no, apply first checks that you
(SUDO_USER) have a key.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if window != 0 && window < 10*time.Second {
				return errors.New("--confirm is 0 (no window) or at least 10s")
			}
			if os.Geteuid() != 0 {
				return harden.ErrNotRoot
			}
			if err := harden.NoOpenWindow(setup.Host(), clock.Real{}.Now()); err != nil {
				return err
			}
			var p *harden.Plan
			saved := len(args) == 1
			if saved {
				b, err := os.ReadFile(args[0])
				if err != nil {
					return err
				}
				p = &harden.Plan{}
				if err := json.Unmarshal(b, p); err != nil {
					return fmt.Errorf("%s: %w", args[0], err)
				}
			} else {
				var err error
				if p, err = freshPlan(load, ""); err != nil {
					return err
				}
				printPlan(cmd, p, false)
				fmt.Fprintln(cmd.OutOrStdout())
			}
			chosen, err := harden.Choose(p, only)
			if err != nil {
				return err
			}
			if len(chosen) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "Nothing to apply.")
				return nil
			}
			fmt.Fprintln(cmd.OutOrStdout(), "warden will write:")
			for _, e := range chosen {
				fmt.Fprintf(cmd.OutOrStdout(), "  %s  %s\n", e.File, e.Line)
			}
			if !yes && !askYes(cmd, "Apply? [y/N] ") {
				return errors.New("not applied")
			}
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			ctx, cancel := signalContext()
			defer cancel()
			now := clock.Real{}.Now()
			res, err := harden.Apply(ctx, setup.Host(), p, saved, harden.ApplyOptions{Only: only, Confirm: window, Now: now,
				Rollback: []string{exe, "-c", *cfgPath}})
			w := cmd.OutOrStdout()
			if res != nil {
				for _, n := range res.Notes {
					fmt.Fprintln(w, "note:", n)
				}
			}
			if err != nil {
				backup := ""
				if res != nil {
					backup = res.Backup
				}
				hardenEvent(load, core.HardenFailed, backup, "warden harden apply failed: "+err.Error())
				return err
			}
			fmt.Fprintf(w, "Applied %d fixes (backup %s).\n", len(res.Applied), res.Backup)
			if len(res.Refused) > 0 {
				msg := "the kernel refused " + strings.Join(res.Refused, ", ") + "; the other fixes stay"
				hardenEvent(load, core.HardenFailed, res.Backup, "warden harden apply: "+msg)
				return errors.New(msg)
			}
			hardenEvent(load, core.HardenApplied, res.Backup, fmt.Sprintf("warden harden apply wrote %d fixes", len(res.Applied)))
			if res.Window != "" {
				fmt.Fprintf(w, "\nNow log in from a NEW SSH session and run:\n\n    sudo warden harden confirm\n\nbefore %s, or the sshd change rolls itself back. Keep this session open.\n", res.Until.Local().Format(time.TimeOnly))
			}
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&only, "only", nil, "apply only these checks (e.g. x11-forwarding,password-auth); risky ones need it")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "don't ask")
	cmd.Flags().DurationVar(&window, "confirm", 120*time.Second, "confirm window for sshd changes; 0 for none")
	return cmd
}

func hardenConfirmCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "confirm",
		Short: "Keep the last apply: close its confirm window",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			m, err := harden.Confirm(context.Background(), setup.Host(), clock.Real{}.Now())
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Confirmed backup %s: the fixes stay. Undo with sudo warden harden rollback.\n", m.Name)
			return nil
		},
	}
}

func hardenRollbackCmd(load func() (*config.Config, error)) *cobra.Command {
	var to string
	var expired bool
	cmd := &cobra.Command{
		Use:   "rollback",
		Short: "Restore the backup of the last apply (or --to NAME)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			m, err := harden.Rollback(context.Background(), setup.Host(), to, expired)
			if err != nil {
				return err
			}
			if expired && m.State != harden.StateRolledBack {
				return nil // confirmed in time
			}
			for _, n := range m.Notes {
				fmt.Fprintln(cmd.OutOrStdout(), "note:", n)
			}
			title := "warden harden rollback restored backup " + m.Name
			if expired {
				title = "the confirm window expired: warden restored backup " + m.Name
			}
			hardenEvent(load, core.HardenRolledBack, m.Name, title)
			fmt.Fprintf(cmd.OutOrStdout(), "Restored backup %s.\n", m.Name)
			return nil
		},
	}
	cmd.Flags().StringVar(&to, "to", "", "the backup to restore (see warden harden status)")
	cmd.Flags().BoolVar(&expired, "expired", false, "set by the confirm timer")
	_ = cmd.Flags().MarkHidden("expired")
	return cmd
}

func hardenStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "List warden harden's backups and any open confirm window",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ms, err := harden.Backups(setup.Host())
			if err != nil {
				return err
			}
			if len(ms) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "No backups: warden harden apply has not run.")
				return nil
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "BACKUP\tSTATE\tFIXES")
			for _, m := range ms {
				state := m.State
				if m.Window != "" && m.State == harden.StateApplied {
					state += ", confirm before " + m.Until.Local().Format(time.TimeOnly)
				}
				var lines []string
				for _, e := range m.Entries {
					lines = append(lines, e.Line)
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\n", m.Name, state, strings.Join(lines, "; "))
			}
			return tw.Flush()
		},
	}
}

func askYes(cmd *cobra.Command, prompt string) bool {
	fmt.Fprint(cmd.OutOrStdout(), prompt)
	line, _ := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "y" || a == "yes"
}

// hardenEvent tells a running daemon what warden harden did. It is best
// effort: without a daemon the result is still on the terminal and in the
// backup's manifest.
func hardenEvent(load func() (*config.Config, error), result, backup, title string) {
	cfg, err := load()
	if err != nil {
		return
	}
	if _, err := os.Stat(cfg.CtlSocket); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	body, _ := json.Marshal(map[string]string{"result": result, "backup": backup, "title": title})
	if err := ctl.NewClient(cfg.CtlSocket).DoBody(ctx, "POST", "/v1/harden", nil, bytes.NewReader(body), nil); err != nil {
		fmt.Fprintln(os.Stderr, "warden: could not tell the daemon:", err)
	}
}
