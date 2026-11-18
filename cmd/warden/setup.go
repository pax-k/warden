package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
		print, force bool
		neverTouch   []string
		web          bool
		webhookURL   string
		webhookFmt   string
		target       string
	)
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Detect this host and write a safe config (always dry-run)",
		Long: `init looks at this host and writes /etc/warden/warden.yaml: which logs to
read (auth.log, secure or the journal; nginx and Apache), the rules, and a
never-touch list seeded with private ranges, this host's own addresses, its
gateways and everyone logged in now, so you cannot ban yourself.

The policy is always dry-run. init never overwrites a config without --force.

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
  WARDEN_TARGET           deployment target (default: auto)`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sys := setup.Host()
			if webhookFmt == "" && webhookURL != "" {
				webhookFmt = guessWebhookFormat(webhookURL)
			}
			opts := setup.Options{NeverTouch: neverTouch, Web: web, Webhook: webhookFmt, Target: target}
			facts, err := setup.Detect(sys, opts)
			if err != nil {
				return err
			}
			now := time.Now()
			out, err := setup.Render(facts, opts, now)
			if err != nil {
				return err
			}
			if print {
				_, err := cmd.OutOrStdout().Write(out)
				return err
			}
			if sys.UID != 0 {
				return errors.New("init writes to /etc/warden: run it as root, or use --print")
			}
			backup, err := setup.WriteConfig(sys, *cfgPath, out, force, now)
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
			printInitSummary(cmd, *cfgPath, backup, envFile, facts, token)
			return nil
		},
	}
	f := cmd.Flags()
	f.BoolVar(&print, "print", false, "print the config instead of writing it")
	f.BoolVar(&force, "force", false, "replace an existing config (the old one is kept as a backup)")
	f.StringSliceVar(&neverTouch, "never-touch", splitList(envDefault("WARDEN_NEVER_TOUCH")), "extra addresses or CIDRs to protect")
	f.BoolVar(&web, "web", envDefault("WARDEN_WEB") == "1", "enable the dashboard on 127.0.0.1:9478 and generate a login token")
	f.StringVar(&webhookURL, "webhook-url", envDefault("WARDEN_WEBHOOK_URL"), "send alerts to this webhook (stored in warden.env, not the config)")
	f.StringVar(&target, "target", orAuto(envDefault("WARDEN_TARGET")), "auto, host, docker, kubernetes-ingress, kubernetes-node or detect-only")
	f.StringVar(&webhookFmt, "webhook-format", envDefault("WARDEN_WEBHOOK_FORMAT"), "slack, discord or json (default: guessed from the URL)")
	return cmd
}

func orAuto(s string) string {
	if s == "" {
		return "auto"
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
	for _, p := range f.WebLogs {
		fmt.Fprintln(w, "  web log:   ", p)
	}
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

// usesNFTables reports whether the enforcer config bans with nftables.
func usesNFTables(cfg *config.Config) bool {
	for _, a := range cfg.Enforcer.Actuators {
		if a.Module == "actuator.nftables" {
			return true
		}
	}
	return false
}
