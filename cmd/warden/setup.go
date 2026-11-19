package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/ctl"
	"github.com/pax-k/warden/internal/setup"
)

// envDefault reads a WARDEN_* variable so packages, install.sh, cloud-init
// and Virtualizor recipes can drive init without flags.
func envDefault(k string) string { return os.Getenv(k) }

func initCmd(cfgPath *string) *cobra.Command {
	var (
		print, write bool
		force        bool
		analyst      string
		neverTouch   []string
		web          bool
		webhookURL   string
		webhookFmt   string
		target       string
	)
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Detect this host and propose a safe config (always dry-run)",
		Long: `init looks at this host and proposes /etc/warden/warden.yaml: the profiles
for the services it finds (ssh, nginx or Apache, Caddy, Traefik; from their
logs, systemd units, packages and listening ports), with the reason for
each, and a never-touch list seeded with private ranges, this host's own
addresses, its gateways and everyone logged in now, so you cannot ban
yourself.

It prints the proposal. --write writes it; an existing config is first
copied to warden.yaml.bak-<time>. The policy is always dry-run.

The Anthropic analyst is written on, and stays idle until ANTHROPIC_API_KEY
is set in /etc/warden/warden.env (ADR 0011). --analyst=off writes it off.

--target picks the deployment target from
/usr/share/warden/catalogue/targets.yaml: host, docker, kubernetes-ingress,
kubernetes-node or detect-only. auto (the default) detects the platform.
Where bans would not take effect (OpenVZ, gVisor, a container in its own
network namespace) the config gets no actuator.nftables and says why.

Every flag has an environment variable, for unattended installs:
  WARDEN_NEVER_TOUCH      comma-separated addresses or CIDRs to protect
  WARDEN_WEB=1            enable the dashboard on 127.0.0.1:9478
  WARDEN_WEBHOOK_URL      alerts to a webhook (stored in warden.env)
  WARDEN_WEBHOOK_FORMAT   slack, discord or json (default: from the URL)
  WARDEN_TARGET           deployment target (default: auto)
  WARDEN_ANALYST          anthropic (default) or off
  WARDEN_ANTHROPIC_API_KEY  the analyst's key, stored as ANTHROPIC_API_KEY in
                          warden.env (mode 0600) with --write`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sys := setup.Host()
			if webhookFmt == "" && webhookURL != "" {
				webhookFmt = guessWebhookFormat(webhookURL)
			}
			opts := setup.Options{NeverTouch: neverTouch, Web: web, Webhook: webhookFmt, Target: target, Analyst: analyst}
			facts, err := setup.Detect(sys, opts)
			if err != nil {
				return err
			}
			now := time.Now()
			out, err := setup.Render(facts, opts, now)
			if err != nil {
				return err
			}
			write = write || force // --force is the old name of --write
			if print || !write {
				if _, err := cmd.OutOrStdout().Write(out); err != nil {
					return err
				}
				if !print {
					printProposal(cmd, *cfgPath, facts)
				}
				return nil
			}
			if sys.UID != 0 {
				return errors.New("init --write writes to /etc/warden: run it as root, or leave out --write to see the proposal")
			}
			backup, err := setup.WriteConfig(sys, *cfgPath, out, true, now)
			if err != nil {
				return err
			}
			envFile := filepath.Join(filepath.Dir(*cfgPath), "warden.env")
			var token string
			if web {
				t := setup.NewToken()
				added, err := setup.SetEnv(sys, envFile, config.DefaultWebTokenEnv, t)
				if err != nil {
					return err
				}
				if added {
					token = t
				}
			}
			if webhookURL != "" {
				if _, err := setup.SetEnv(sys, envFile, "WARDEN_WEBHOOK_URL", webhookURL); err != nil {
					return err
				}
			}
			// The key comes only from the environment, never a flag, so it
			// is not in the process list (ADR 0011).
			// A new key replaces the old one (a rotated key).
			if key := os.Getenv("WARDEN_ANTHROPIC_API_KEY"); key != "" {
				if _, err := setup.UnsetEnv(sys, envFile, "ANTHROPIC_API_KEY"); err != nil {
					return err
				}
				if _, err := setup.SetEnv(sys, envFile, "ANTHROPIC_API_KEY", key); err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "stored the analyst key as ANTHROPIC_API_KEY in %s (mode 0600)\n", envFile)
			}
			printInitSummary(cmd, *cfgPath, backup, envFile, facts, token)
			return nil
		},
	}
	f := cmd.Flags()
	f.BoolVar(&write, "write", false, "write the config (an existing one is kept as a backup)")
	f.BoolVar(&print, "print", false, "print only the config, without the summary")
	f.BoolVar(&force, "force", false, "the old name of --write")
	_ = f.MarkHidden("force")
	f.StringVar(&analyst, "analyst", orDefault(envDefault("WARDEN_ANALYST"), "anthropic"), "anthropic (on, idle until ANTHROPIC_API_KEY is set) or off")
	f.StringSliceVar(&neverTouch, "never-touch", splitList(envDefault("WARDEN_NEVER_TOUCH")), "extra addresses or CIDRs to protect")
	f.BoolVar(&web, "web", envDefault("WARDEN_WEB") == "1", "enable the dashboard on 127.0.0.1:9478 and generate a login token")
	f.StringVar(&webhookURL, "webhook-url", envDefault("WARDEN_WEBHOOK_URL"), "send alerts to this webhook (stored in warden.env, not the config)")
	f.StringVar(&target, "target", orAuto(envDefault("WARDEN_TARGET")), "auto, host, docker, kubernetes-ingress, kubernetes-node or detect-only")
	f.StringVar(&webhookFmt, "webhook-format", envDefault("WARDEN_WEBHOOK_FORMAT"), "slack, discord or json (default: guessed from the URL)")
	return cmd
}

func orAuto(s string) string { return orDefault(s, "auto") }

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
}

func guessWebhookFormat(u string) string {
	switch {
	case strings.Contains(u, "hooks.slack.com"):
		return "slack"
	case strings.Contains(u, "discord.com/api/webhooks"), strings.Contains(u, "discordapp.com/api/webhooks"):
		return "discord"
	}
	return "json"
}

func printInitSummary(cmd *cobra.Command, path, backup, envFile string, f setup.Facts, token string) {
	w := cmd.OutOrStdout()
	fmt.Fprintf(w, "wrote %s (policy: dry-run, nothing is blocked)\n", path)
	if backup != "" {
		fmt.Fprintf(w, "  previous config kept as %s\n", backup)
	}
	plat := f.Platform.Kind
	if f.Platform.Detail != "" {
		plat += " (" + f.Platform.Detail + ")"
	}
	fmt.Fprintf(w, "  platform:   %s, target %s\n", plat, f.Target.Name)
	switch {
	case f.Journald:
		fmt.Fprintln(w, "  ssh logins: the journal (sshd, sshd-session)")
	case f.AuthLog != "":
		fmt.Fprintln(w, "  ssh logins:", f.AuthLog)
	}
	for _, l := range f.Logs {
		fmt.Fprintf(w, "  %-11s %s\n", l.Name+":", l.Path)
	}
	printProfiles(w, f)
	fmt.Fprintln(w, "  never touch:")
	for _, s := range f.NeverTouch {
		fmt.Fprintf(w, "    %-22s %s\n", s.Prefix, s.Why)
	}
	for _, n := range f.Notes {
		fmt.Fprintln(w, "  note:", n)
	}
	if token != "" {
		fmt.Fprintf(w, "dashboard login token (stored in %s, shown once):\n  %s\n", envFile, token)
	}
	fmt.Fprintln(w, "next: systemctl restart warden-enforcer warden && warden doctor")
}

func printProfiles(w io.Writer, f setup.Facts) {
	names := []string{"base"}
	for _, p := range f.Profiles {
		names = append(names, p.Profile)
	}
	fmt.Fprintln(w, "  profiles:  ", strings.Join(names, ", "))
	for _, p := range f.Profiles {
		for _, r := range p.Reasons {
			fmt.Fprintf(w, "    %-8s %s\n", p.Profile, r)
		}
	}
}

// printProposal explains the printed config on stderr, so stdout stays a
// config that can be redirected to a file.
func printProposal(cmd *cobra.Command, path string, f setup.Facts) {
	w := cmd.ErrOrStderr()
	fmt.Fprintln(w, "\nproposed config above (policy: dry-run, nothing is blocked)")
	printProfiles(w, f)
	for _, n := range f.Notes {
		fmt.Fprintln(w, "  note:", n)
	}
	fmt.Fprintf(w, "write it with: warden init --write (an existing %s is kept as a backup)\n", path)
}

func doctorCmd(cfgPath *string) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check the install: config, logs, never-touch, services, nftables (exit 1 on failure)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
			defer cancel()
			rs := setup.Doctor(ctx, setup.Host(), *cfgPath, daemonHealth)
			if asJSON {
				if err := json.NewEncoder(cmd.OutOrStdout()).Encode(rs); err != nil {
					return err
				}
			} else {
				printDoctor(cmd, rs)
			}
			if setup.Failed(rs) {
				cmd.SilenceErrors = true
				return errDoctor
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "JSON output")
	return cmd
}

var errDoctor = errors.New("doctor found failures")

func daemonHealth(ctx context.Context, socket string) (core.Health, error) {
	var h core.Health
	err := ctl.NewClient(socket).Do(ctx, "GET", "/v1/health", nil, &h)
	return h, err
}

func printDoctor(cmd *cobra.Command, rs []setup.Result) {
	tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	n := map[string]int{}
	for _, r := range rs {
		n[r.Status]++
		fmt.Fprintf(tw, "%s\t%s\t%s\n", r.Status, r.Check, r.Detail)
	}
	tw.Flush()
	verdict := "all good"
	if n[setup.Fail] > 0 {
		verdict = "fix the failures above"
	}
	fmt.Fprintf(cmd.OutOrStdout(), "\ndoctor: %d ok, %d warnings, %d failures: %s\n", n[setup.OK], n[setup.Warn], n[setup.Fail], verdict)
}
