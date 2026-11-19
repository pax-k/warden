// Command warden is a lightweight Linux security daemon: it watches logs,
// blocks attacks with TTL'd nftables bans, audits the host, and uses an LLM
// to triage incidents. One binary, several roles:
//
//	warden daemon    unprivileged detection pipeline
//	warden enforcer  privileged executor (root, no network)
//	warden replay    run log files through the pipeline in dry-run
//	warden ctl …     talk to a running daemon
//	warden scan      one-shot YARA scan job (warden-scan.service)
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/pax-k/warden/internal/agent"
	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/ctl"
	"github.com/pax-k/warden/internal/drafts"
	"github.com/pax-k/warden/internal/enforcer"
	"github.com/pax-k/warden/internal/hostid"
	"github.com/pax-k/warden/internal/hubclient"
	"github.com/pax-k/warden/internal/integrations"
	"github.com/pax-k/warden/internal/packs"
	"github.com/pax-k/warden/internal/replay"
	"github.com/pax-k/warden/internal/rulestest"
	"github.com/pax-k/warden/internal/setup"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/internal/web"
	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

var version = "0.4.0"

func main() {
	if err := rootCmd().Execute(); err != nil {
		if !errors.Is(err, errDoctor) { // doctor already printed why
			fmt.Fprintln(os.Stderr, "error:", err)
		}
		os.Exit(1)
	}
}

func rootCmd() *cobra.Command {
	var cfgPath string
	root := &cobra.Command{
		Use:           "warden",
		Short:         "Lightweight Linux security daemon: detect, block, audit, explain",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version,
	}
	root.PersistentFlags().StringVarP(&cfgPath, "config", "c", "/etc/warden/warden.yaml", "config file")
	load := func() (*config.Config, error) { return config.Load(cfgPath) }

	root.AddCommand(daemonCmd(load), enforcerCmd(load), replayCmd(&cfgPath), rulesCmd(load), geoipCmd(load), intelCmd(load), auditCmd(load), checkCmd(load), modulesCmd(), ctlCmd(load), initCmd(&cfgPath), doctorCmd(&cfgPath), configCmd(&cfgPath), resetCmd(&cfgPath), evalCmd(&cfgPath), hubCmd(), packsCmd(), storeCmd(load), hardenCmd(load, &cfgPath), scanCmd(load))
	return root
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level))
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func provisionActuators(ctx context.Context, cfg *config.Config, log *slog.Logger) ([]module.Actuator, error) {
	var acts []module.Actuator
	deps := module.Deps{Log: log, Clock: clock.Real{}, Host: cfg.Host}
	for _, s := range cfg.Enforcer.Actuators {
		a, err := core.Provision[module.Actuator](ctx, s, deps)
		if err != nil {
			return nil, err
		}
		acts = append(acts, a)
	}
	return acts, nil
}

func daemonCmd(load func() (*config.Config, error)) *cobra.Command {
	return &cobra.Command{
		Use:   "daemon",
		Short: "Run the detection pipeline (unprivileged)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			log := newLogger(cfg.LogLevel)
			ctx, cancel := signalContext()
			defer cancel()

			if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
				return err
			}
			// Created up front so the intel and geoip units can hide it
			// (InaccessiblePaths ignores a path that does not exist yet).
			if err := os.MkdirAll(filepath.Join(cfg.DataDir, "rules.d"), 0o750); err != nil {
				return err
			}
			// A missing id is made once; a clone reset for an image makes its
			// own. A failure costs only the id, never the start.
			hostHealth := core.HealthItem{Component: "host id", Status: core.HealthOK}
			if id, created, err := hostid.Ensure(cfg.DataDir); err != nil {
				log.Warn("host id", "err", err)
				hostHealth.Status, hostHealth.Reason = core.HealthWarn, err.Error()
			} else {
				log.Info("host id", "id", id, "new", created)
				hostHealth.Reason = id
			}
			st, err := store.Open(filepath.Join(cfg.DataDir, "warden.db"), store.Options{})
			if err != nil {
				return err
			}
			defer st.Close()

			var enf enforcer.Enforcer
			if cfg.Enforcer.Embedded {
				log.Warn("enforcer embedded in daemon process: development only, no privilege separation")
				acts, err := provisionActuators(ctx, cfg, log)
				if err != nil {
					return err
				}
				local, err := enforcer.NewLocal(acts, cfg.NeverTouch(), cfg.Policy.MaxTTL, clock.Real{}, log.With("component", "enforcer"))
				if err != nil {
					return err
				}
				local.SetFeedCaps(enforcer.FeedCaps(cfg.Enforcer.Feeds))
				go local.Run(ctx)
				enf = local
			} else {
				c := &enforcer.Client{Path: cfg.Enforcer.Socket}
				if err := c.Ping(ctx); err != nil {
					log.Warn("enforcer not reachable yet; actions will fail until it is", "err", err)
				}
				enf = c
			}

			e, err := core.New(ctx, cfg, core.Options{Log: log, Store: st, Enforcer: enf, Version: version})
			if err != nil {
				return err
			}
			// Where bans would land: checked once at startup, without root.
			_, usesNFT := setup.NFTablesActuator(cfg)
			platform := setup.PlatformHealth(setup.Host(), usesNFT)
			if platform.Status != core.HealthOK {
				log.Warn("platform check", "reason", platform.Reason)
			}
			e.RegisterHealth("platform", func() core.HealthItem { return platform })
			e.RegisterHealth("host id", func() core.HealthItem { return hostHealth })
			// Rule packs: at startup each pack loads or fails on its own, so a
			// bad pack never stops the daemon (see `warden rules list`). Later
			// reloads (file change, SIGHUP, `warden ctl rules reload`) are all
			// or nothing and keep the running set on any error.
			// packs.d holds the packs warden writes (approved YARA drafts);
			// it exists before the watcher starts so new ones are seen.
			if err := os.MkdirAll(cfg.PacksDir(), 0o750); err != nil {
				log.Warn("cannot create the packs directory; approved YARA drafts will not load", "dir", cfg.PacksDir(), "err", err)
			}
			reloader := packs.NewReloader(e, cfg.PackDirs(), st, log.With("component", "packs"))
			pr := reloader.Load(ctx)
			for _, err := range pr.Errors {
				log.Error("rule pack not loaded", "err", err)
			}
			if len(pr.Errors) > 0 && cfg.Rules.OnError == "fail" {
				return fmt.Errorf("rules.on_error is fail and %d rule pack(s) failed to load: %w", len(pr.Errors), errors.Join(pr.Errors...))
			}
			log.Info("rule packs loaded", "detectors", len(pr.Detectors))
			go func() {
				if err := reloader.Watch(ctx); err != nil {
					log.Error("rule pack watcher stopped; reload with SIGHUP or `warden ctl rules reload`", "err", err)
				}
			}()

			ln, err := enforcer.Listen(cfg.CtlSocket, cfg.Enforcer.SocketGroup)
			if err != nil {
				return fmt.Errorf("ctl socket: %w", err)
			}
			// The proactive agent (ADR 0010): off unless agent.level is
			// proactive; then its Investigate job takes new incidents from
			// the analyst.
			ag := agent.Start(ctx, e, cfg, log.With("component", "agent"))
			api := apiHandler(ctx, cfg, e, log, filepath.Join(cfg.DataDir, "rules.d"), reloader.Register(st), ag.Register)
			// The scan job's user (ADR 0006) may send its results and
			// nothing else; the web token never passes through here. The
			// unit's own user is restricted too, should scan.user name
			// another.
			scanRoutes := []string{"POST /v1/scan", "POST /v1/scan/queue", "GET /v1/scan/drafts"}
			ctlAPI := ctl.Restrict(ctl.Restrict(api, "ctl:"+cfg.Scan.User, scanRoutes...), "ctl:warden-scan", scanRoutes...)
			ctlSrv := &http.Server{Handler: ctlAPI, ReadHeaderTimeout: 10 * time.Second, ConnContext: ctl.ConnContext}
			go func() { _ = ctlSrv.Serve(ln) }()
			defer ctlSrv.Close()

			if cfg.Web.Listen != "" {
				ws, err := newWebServer(cfg, api, log, os.Getenv(cfg.Web.TokenEnv))
				if err != nil {
					return err
				}
				go func() {
					if err := ws.Run(ctx); err != nil {
						log.Error("web server", "err", err)
					}
				}()
				log.Info("dashboard listening", "addr", cfg.Web.Listen, "ui", web.HasUI())
			}

			if cfg.Integrations.Listen != "" {
				is := integrations.New(e, log.With("component", "integrations"))
				go func() {
					o := integrations.Options{Listen: cfg.Integrations.Listen, TLSCert: cfg.Integrations.TLSCert, TLSKey: cfg.Integrations.TLSKey}
					if err := is.Serve(ctx, o); err != nil {
						log.Error("integrations server", "err", err)
					}
				}()
			}

			// Bans other hosts' operators approved, offered here as asks (W2).
			if cfg.Hub.URL != "" {
				hc, err := hubclient.New(cfg.Hub, os.Getenv(cfg.Hub.TokenEnv), e, st, e.Metrics, clock.Real{}, log.With("component", "hub"))
				if err != nil {
					log.Warn("hub pulls off", "err", err)
					item := core.HealthItem{Component: "hub", Status: core.HealthWarn, Reason: err.Error()}
					e.RegisterHealth("hub", func() core.HealthItem { return item })
				} else {
					e.RegisterHealth("hub", hc.Health)
					go hc.Run(ctx)
				}
			}

			if cfg.Metrics.Listen != "" {
				mux := http.NewServeMux()
				mux.Handle("/metrics", e.Metrics.Handler())
				ms := &http.Server{Addr: cfg.Metrics.Listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
				go func() {
					if err := ms.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
						log.Error("metrics server", "err", err)
					}
				}()
				defer ms.Close()
			}

			// SIGHUP reloads policy (other changes need a restart).
			hup := make(chan os.Signal, 1)
			signal.Notify(hup, syscall.SIGHUP)
			go func() {
				for range hup {
					nc, err := load()
					if err != nil {
						log.Error("reload failed; keeping current policy", "err", err)
					} else {
						e.ReloadPolicy(nc.Policy)
					}
					_, _ = reloader.Reload(ctx, packs.TriggerSignal) // logs its own errors
				}
			}()

			log.Info("warden daemon started", "version", version, "mode", cfg.Policy.Mode, "host", cfg.Host)
			err = e.Run(ctx)
			log.Info("warden daemon stopped")
			return err
		},
	}
}

func enforcerCmd(load func() (*config.Config, error)) *cobra.Command {
	return &cobra.Command{
		Use:   "enforcer",
		Short: "Run the privileged enforcer (root; listens on a unix socket)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			log := newLogger(cfg.LogLevel).With("component", "enforcer")
			ctx, cancel := signalContext()
			defer cancel()
			acts, err := provisionActuators(ctx, cfg, log)
			if err != nil {
				return err
			}
			local, err := enforcer.NewLocal(acts, cfg.NeverTouch(), cfg.Policy.MaxTTL, clock.Real{}, log)
			if err != nil {
				return err
			}
			local.SetFeedCaps(enforcer.FeedCaps(cfg.Enforcer.Feeds))
			if err := local.FlushFeeds(ctx); err != nil {
				log.Error("flush feed sets left by a previous enforcer", "err", err)
			}
			go local.Run(ctx) // expires feed sets even if the daemon is gone
			ln, err := enforcer.ListenPrivileged(cfg.Enforcer.Socket, cfg.Enforcer.SocketGroup)
			if err != nil {
				return err
			}
			uids, ok := enforcer.DefaultAllowedUIDs(cfg.Enforcer.AllowedUIDs, user.Lookup)
			switch {
			case len(cfg.Enforcer.AllowedUIDs) > 0:
				log.Info("accepting root and allowed_uids", "uids", uids)
			case ok:
				log.Info("accepting root and the daemon user", "user", enforcer.DefaultDaemonUser, "uids", uids)
			default:
				log.Warn("no allowed_uids and no daemon user; any member of the socket group can call the enforcer",
					"user", enforcer.DefaultDaemonUser, "group", cfg.Enforcer.SocketGroup)
			}
			// SIGHUP reloads never_touch and max_ttl (actuators need a restart).
			hup := make(chan os.Signal, 1)
			signal.Notify(hup, syscall.SIGHUP)
			go func() {
				for range hup {
					nc, err := load()
					if err != nil {
						log.Error("reload failed; keeping current limits", "err", err)
						continue
					}
					local.SetLimits(nc.NeverTouch(), nc.Policy.MaxTTL)
					local.SetFeedCaps(enforcer.FeedCaps(nc.Enforcer.Feeds))
				}
			}()
			log.Info("enforcer listening", "socket", cfg.Enforcer.Socket)
			return (&enforcer.Server{Local: local, Log: log, AllowedUIDs: uids}).Serve(ctx, ln)
		},
	}
}

func replayCmd(cfgPath *string) *cobra.Command {
	var withAnalyst, verbose bool
	var now, serve string
	cmd := &cobra.Command{
		Use:   "replay FILE[:TAG]...",
		Short: "Replay log files through the pipeline (simulated clock, dry-run actuator)",
		Long: `Replay feeds log files through parsers, detectors, correlation and policy exactly
as the daemon would, using event timestamps as the clock and a dry-run actuator.
TAG selects a parser (sshd, nginx); without it every parser is tried.`,
		Example: "  warden replay -c testdata/replay.yaml testdata/auth.log testdata/access.log:nginx",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(*cfgPath)
			if err != nil {
				return err
			}
			var log *slog.Logger
			if verbose {
				log = slog.New(slog.NewTextHandler(os.Stderr, nil))
			}
			var inputs []replay.Input
			for _, a := range args {
				inputs = append(inputs, replay.ParseInput(a))
			}
			ctx, cancel := signalContext()
			defer cancel()
			opt := replay.Options{Log: log, WithAnalyst: withAnalyst}
			if serve != "" {
				cfg.Web.Listen = serve
				opt.After = func(ctx context.Context, e *core.Engine) error {
					token := os.Getenv(cfg.Web.TokenEnv)
					if token == "" {
						var raw [16]byte
						_, _ = rand.Read(raw[:])
						token = hex.EncodeToString(raw[:])
					}
					wlog := slog.New(slog.NewTextHandler(os.Stderr, nil))
					ag := agent.Start(ctx, e, cfg, wlog.With("component", "agent"))
					ws, err := newWebServer(cfg, apiHandler(ctx, cfg, e, wlog, "", ag.Register), wlog, token)
					if err != nil {
						return err
					}
					fmt.Fprintf(cmd.ErrOrStderr(), "replay finished; dashboard on http://%s (login token: %s)\nCtrl-C to stop.\n", serve, token)
					return ws.Run(ctx)
				}
			}
			if now != "" {
				if opt.Now, err = time.Parse(time.RFC3339, now); err != nil {
					return fmt.Errorf("--now: %w", err)
				}
			}
			res, err := replay.Run(ctx, cfg, inputs, opt)
			if err != nil {
				return err
			}
			replay.Format(cmd.OutOrStdout(), res)
			return nil
		},
	}
	cmd.Flags().BoolVar(&withAnalyst, "analyst", false, "also run the LLM analyst if enabled in config (costs API calls)")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "log pipeline decisions to stderr")
	cmd.Flags().StringVar(&serve, "serve", "", "after replaying, serve the dashboard over the result on this address (e.g. 127.0.0.1:9478)")
	cmd.Flags().StringVar(&now, "now", "", "RFC3339 time to anchor the simulated clock (syslog lines have no year)")
	return cmd
}

// backtestPack sends a pack file to the daemon, which replays its stored
// events through it, and prints what the pack would have done.
func backtestPack(cmd *cobra.Command, cfg *config.Config, file, since string) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var out struct {
		Pack   core.PackInfo `json:"pack"`
		Result drafts.Result `json:"result"`
	}
	c := ctl.NewClient(cfg.CtlSocket)
	if err := c.DoBody(cmd.Context(), "POST", "/v1/packs/backtest", url.Values{"since": {since}}, bytes.NewReader(b), &out); err != nil {
		return err
	}
	r := out.Result
	w := cmd.OutOrStdout()
	fmt.Fprintf(w, "pack %s v%d (%s), %d rules; replayed %d events from %s to %s", out.Pack.ID, out.Pack.Version, out.Pack.Mode,
		len(out.Pack.Rules), r.Events, r.Since.Local().Format("2006-01-02 15:04"), r.Until.Local().Format("2006-01-02 15:04"))
	if r.Truncated {
		fmt.Fprint(w, " (stopped early: event or time limit)")
	}
	fmt.Fprintf(w, "\nfired %d times for %d sources; if enforcing it would have blocked %d, asked about %d, refused %d\n",
		r.Fires, r.Keys, r.WouldBlock, r.WouldAsk, r.WouldDeny)
	if r.WouldDeny > 0 {
		fmt.Fprintln(w, "  refusals usually mean never_touch addresses matched: the pack may be too broad")
	}
	for _, k := range r.TopKeys {
		fmt.Fprintf(w, "  %-30s %d\n", k.Key, k.Fires)
	}
	return nil
}

// rulesCtl is `warden ctl rules reload|reloads`.
func rulesCtl(client func() (*ctl.Client, error), printJSON func(*cobra.Command, any) error) *cobra.Command {
	reload := &cobra.Command{
		Use:   "reload",
		Short: "Reload rule packs now (all or nothing: on any error the running set is kept)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := client()
			if err != nil {
				return err
			}
			var rec map[string]any
			err = c.Do(cmd.Context(), "POST", "/v1/rules/reload", nil, &rec)
			if rec != nil {
				_ = printJSON(cmd, rec)
			}
			return err
		},
	}
	var limit int
	reloads := &cobra.Command{
		Use:   "reloads",
		Short: "Show recent rule-pack loads and reloads",
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := client()
			if err != nil {
				return err
			}
			var v any
			if err := c.Do(cmd.Context(), "GET", "/v1/rules/reloads", url.Values{"limit": {strconv.Itoa(limit)}}, &v); err != nil {
				return err
			}
			return printJSON(cmd, v)
		},
	}
	reloads.Flags().IntVar(&limit, "limit", 10, "how many")
	var demote bool
	promote := &cobra.Command{
		Use:   "promote DRAFT_ID",
		Short: "Enforce an approved rule draft (approved drafts start in monitor mode)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := client()
			if err != nil {
				return err
			}
			mode := "enforce"
			if demote {
				mode = "monitor"
			}
			var d map[string]any
			if err := c.Do(cmd.Context(), "POST", "/v1/drafts/"+url.PathEscape(args[0])+"/promote", url.Values{"mode": {mode}}, &d); err != nil {
				return err
			}
			return printJSON(cmd, d)
		},
	}
	promote.Flags().BoolVar(&demote, "monitor", false, "put the rule back in monitor mode instead")
	c := &cobra.Command{Use: "rules", Short: "Rule packs and approved drafts on a running daemon"}
	c.AddCommand(reload, reloads, promote)
	return c
}

func rulesCmd(load func() (*config.Config, error)) *cobra.Command {
	var tag, packFile, since string
	var repeat int
	var fixtures, generate bool
	test := &cobra.Command{
		Use:   "test [LINE...]",
		Short: "Show how log lines are parsed, which rules fire and what policy would decide",
		Long: `Feeds each line (arguments, or stdin when none are given) through the configured
parsers and detectors. Nothing is stored or executed. Use --repeat to send each
line several times, e.g. to see a "5 failures in 10m" rule fire.`,
		Example: `  warden rules test --repeat 5 'Nov 18 10:00:01 web1 sshd[1]: Failed password for root from 198.51.100.23 port 4 ssh2'
  tail -n 100 /var/log/nginx/access.log | warden rules test --tag nginx`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if packFile != "" && (fixtures || generate) { // offline: no config or daemon needed
				failed, err := rulestest.Fixtures(cmd.Context(), cmd.OutOrStdout(), packFile, generate)
				if err == nil && failed > 0 {
					err = fmt.Errorf("%d test(s) failed", failed)
				}
				return err
			}
			cfg, err := load()
			if err != nil {
				return err
			}
			if packFile != "" {
				return backtestPack(cmd, cfg, packFile, since)
			}
			lines := args
			if len(lines) == 0 {
				b, err := io.ReadAll(cmd.InOrStdin())
				if err != nil {
					return err
				}
				lines = rulestest.SplitLines(string(b))
			}
			if len(lines) == 0 {
				return errors.New("no input lines")
			}
			res, err := rulestest.Run(cmd.Context(), cfg, lines, rulestest.Options{Tag: tag, Repeat: repeat})
			if err != nil {
				return err
			}
			rulestest.Format(cmd.OutOrStdout(), res, max(repeat, 1))
			return nil
		},
	}
	test.Flags().StringVar(&tag, "tag", "", "parser tag (sshd, nginx); empty tries every parser")
	test.Flags().IntVar(&repeat, "repeat", 1, "feed each line N times")
	test.Flags().StringVar(&packFile, "pack", "", "backtest this rule pack file against the running daemon's stored events instead")
	test.Flags().StringVar(&since, "since", "7d", "with --pack: how far back to replay (e.g. 7d, 36h)")
	test.Flags().BoolVar(&fixtures, "fixtures", false, "with --pack: run the pack's own tests: offline (also takes a plain rule file)")
	test.Flags().BoolVar(&generate, "generate", false, "with --pack: write what the rules produce as each test's expect: block")
	rules := &cobra.Command{Use: "rules", Short: "Work with detection rules"}
	list := &cobra.Command{
		Use:   "list",
		Short: "List rule packs and rules: version, mode, source file, and why a pack did not load",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			return rulestest.List(cmd.Context(), cfg, cmd.OutOrStdout())
		},
	}
	var strict bool
	coverage := &cobra.Command{
		Use:   "coverage",
		Short: "List rules and how many pack tests make each fire",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			rows, err := rulestest.Coverage(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			if missing := rulestest.FormatCoverage(cmd.OutOrStdout(), rows); missing > 0 && strict {
				return fmt.Errorf("%d rule(s) without a test", missing)
			}
			return nil
		},
	}
	coverage.Flags().BoolVar(&strict, "strict", false, "exit non-zero when a rule has no test")
	rules.AddCommand(test, list, coverage, importCmd(), rulesCheckCmd())
	return rules
}

func auditCmd(load func() (*config.Config, error)) *cobra.Command {
	var asJSON, submit bool
	cmd := &cobra.Command{
		Use:   "audit [NAME...]",
		Short: "Run the configured auditors once and print findings (no daemon needed)",
		Long: `Runs every configured auditor, or only the named ones (by name or module,
e.g. "warden audit runtime" for auditor.runtime), and prints the findings.
With --submit (warden-runtime.service), auditors that take a runtime
inventory send it and their findings to the daemon over the ctl socket; when
none is configured, it does nothing.`,
		RunE: func(cmd *cobra.Command, names []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			ctx, cancel := signalContext()
			defer cancel()
			log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
			deps := module.Deps{Log: log, Clock: clock.Real{}, Host: cfg.Host}
			var all []model.Finding
			ran := 0
			for _, s := range cfg.Auditors {
				if !auditorNamed(s, names) {
					continue
				}
				a, err := core.Provision[module.Auditor](ctx, s, deps)
				if err != nil {
					return err
				}
				rr, inventories := a.(module.RuntimeReporter)
				if submit && !inventories {
					continue
				}
				ran++
				fs, err := a.Audit(ctx)
				if submit {
					if err != nil {
						return fmt.Errorf("%s: %w", s.DisplayName(), err)
					}
					body, _ := json.Marshal(map[string]any{"findings": fs, "runtimes": rr.Runtimes()})
					var out map[string]int
					if err := ctl.NewClient(cfg.CtlSocket).DoBody(ctx, "POST", "/v1/runtimes", nil, bytes.NewReader(body), &out); err != nil {
						return fmt.Errorf("submit to the daemon: %w", err)
					}
					fmt.Fprintf(cmd.OutOrStdout(), "%s: sent %d runtimes and %d findings to the daemon\n", s.DisplayName(), out["runtimes"], out["findings"])
					continue
				}
				if err != nil {
					fs = append(fs, model.Finding{CheckID: "error", Severity: model.SevLow, Title: "auditor failed", Detail: err.Error()})
				}
				for i := range fs {
					if fs[i].Auditor == "" {
						fs[i].Auditor = s.DisplayName()
					}
				}
				all = append(all, fs...)
			}
			if submit {
				if ran == 0 {
					fmt.Fprintln(cmd.OutOrStdout(), "no auditor that takes a runtime inventory is configured (auditor.runtime is off): nothing to send")
				}
				return nil
			}
			if len(names) > 0 && ran == 0 {
				return fmt.Errorf("no configured auditor is named %s", strings.Join(names, ", "))
			}
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(all)
			}
			printFindings(cmd, all)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "JSON output")
	cmd.Flags().BoolVar(&submit, "submit", false, "send runtime inventories to the daemon (warden-runtime.service)")
	return cmd
}

func printFindings(cmd *cobra.Command, fs []model.Finding) {
	tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SEVERITY\tCHECK\tFINDING\tFIX")
	for s := model.SevCritical; s >= model.SevInfo; s-- {
		for _, f := range fs {
			if f.Severity == s {
				fmt.Fprintf(tw, "%s\t%s/%s\t%s\t%s\n", f.Severity, f.Auditor, f.CheckID, f.Title, f.Remediation)
			}
		}
	}
	tw.Flush()
}

// auditorNamed reports whether an auditor is one of names ("runtime",
// "auditor.runtime" or its configured name); no names means all.
func auditorNamed(s config.ModuleSpec, names []string) bool {
	if len(names) == 0 {
		return true
	}
	for _, n := range names {
		if n == s.DisplayName() || n == s.Module || "auditor."+n == s.Module {
			return true
		}
	}
	return false
}

func checkCmd(load func() (*config.Config, error)) *cobra.Command {
	return &cobra.Command{
		Use:   "check",
		Short: "Validate the config file",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "config OK: mode=%s sources=%d detectors=%d auditors=%d notifiers=%d analyst=%v\n",
				cfg.Policy.Mode, len(cfg.Sources), len(cfg.Detectors), len(cfg.Auditors), len(cfg.Notifiers), cfg.Analyst.Enabled)
			return nil
		},
	}
}

func modulesCmd() *cobra.Command {
	var sends bool
	c := &cobra.Command{
		Use:   "modules",
		Short: "List modules compiled into this binary, with the licence of any data they use",
		Run: func(cmd *cobra.Command, _ []string) {
			if sends {
				fmt.Fprint(cmd.OutOrStdout(), sendsTable())
				return
			}
			for _, id := range module.IDs() {
				if note := moduleDataNotes[id]; note != "" {
					fmt.Fprintf(cmd.OutOrStdout(), "%-22s data: %s\n", id, note)
					continue
				}
				fmt.Fprintln(cmd.OutOrStdout(), id)
			}
			for _, id := range slices.Sorted(maps.Keys(moduleDataNotes)) {
				if _, err := module.New(id); err != nil { // not a module: a command
					fmt.Fprintf(cmd.OutOrStdout(), "%-22s data: %s\n", id, moduleDataNotes[id])
				}
			}
		},
	}
	c.Flags().BoolVar(&sends, "sends", false, "print what each module sends off the host, as a Markdown table")
	return c
}

func ctlCmd(load func() (*config.Config, error)) *cobra.Command {
	var socket string
	cmd := &cobra.Command{Use: "ctl", Short: "Control a running daemon"}
	cmd.PersistentFlags().StringVar(&socket, "socket", "", "ctl socket (default: ctl_socket from config)")
	client := func() (*ctl.Client, error) {
		if socket == "" {
			cfg, err := load()
			if err != nil {
				return nil, fmt.Errorf("%w (or pass --socket)", err)
			}
			socket = cfg.CtlSocket
		}
		if _, err := os.Stat(socket); err != nil {
			return nil, fmt.Errorf("ctl socket %s: %w", socket, err)
		}
		return ctl.NewClient(socket), nil
	}
	printJSON := func(cmd *cobra.Command, v any) error {
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	}
	simple := func(use, short, method, path string, q func([]string) url.Values, out func() any) *cobra.Command {
		nargs := strings.Count(use, " ")
		return &cobra.Command{
			Use: use, Short: short, Args: cobra.ExactArgs(nargs),
			RunE: func(cmd *cobra.Command, args []string) error {
				c, err := client()
				if err != nil {
					return err
				}
				p := path
				for _, a := range args {
					p = strings.Replace(p, "{}", url.PathEscape(a), 1)
				}
				var qv url.Values
				if q != nil {
					qv = q(args)
				}
				v := out()
				if err := c.Do(cmd.Context(), method, p, qv, v); err != nil {
					return err
				}
				return printJSON(cmd, v)
			},
		}
	}
	anyOut := func() any { var v any; return &v }

	var status string
	actions := simple("actions", "List actions (filter with --status pending|applied|dryrun|denied…)", "GET", "/v1/actions",
		func([]string) url.Values { return url.Values{"status": {status}} }, anyOut)
	actions.Flags().StringVar(&status, "status", "", "filter by status")

	var dlIncident, dlSince, dlLimit string
	decisionLog := simple("decision-log", "Show the decision log: each analyst assessment with its model, evidence hash, answers and labels", "GET", "/v1/decision-log",
		func([]string) url.Values {
			return url.Values{"incident": {dlIncident}, "since": {dlSince}, "limit": {dlLimit}}
		}, anyOut)
	decisionLog.Flags().StringVar(&dlIncident, "incident", "", "only this incident's assessments")
	decisionLog.Flags().StringVar(&dlLimit, "limit", "", "at most this many rows, newest first (default 100, max 1000)")
	decisionLog.Flags().StringVar(&dlSince, "since", "", "only assessments after this (RFC3339 or a duration like 24h)")

	agentCmd := &cobra.Command{Use: "agent", Short: "The proactive agent: its inbox, runs, and pause"}
	var inboxState, runsJob, agentLimit string
	inbox := simple("inbox", "List inbox items (open by default; --state done|dismissed|all)", "GET", "/v1/agent/inbox",
		func([]string) url.Values { return url.Values{"state": {inboxState}, "limit": {agentLimit}} }, anyOut)
	inbox.Flags().StringVar(&inboxState, "state", "", "open (default), done, dismissed or all")
	inbox.Flags().StringVar(&agentLimit, "limit", "", "at most this many, newest first")
	runs := simple("runs", "List agent runs, newest first, with trigger, tools and tokens", "GET", "/v1/agent/runs",
		func([]string) url.Values { return url.Values{"job": {runsJob}, "limit": {agentLimit}} }, anyOut)
	runs.Flags().StringVar(&runsJob, "job", "", "only this job")
	runs.Flags().StringVar(&agentLimit, "limit", "", "at most this many")
	post := func(use, short, path string, body func(args []string) any) *cobra.Command {
		return &cobra.Command{Use: use, Short: short, Args: cobra.ExactArgs(strings.Count(use, " ")),
			RunE: func(cmd *cobra.Command, args []string) error {
				c, err := client()
				if err != nil {
					return err
				}
				p := path
				for _, a := range args {
					p = strings.Replace(p, "{}", url.PathEscape(a), 1)
				}
				b, _ := json.Marshal(body(args))
				var v any
				if err := c.DoBody(cmd.Context(), "POST", p, nil, bytes.NewReader(b), &v); err != nil {
					return err
				}
				return printJSON(cmd, v)
			}}
	}
	agentCmd.AddCommand(
		simple("status", "Show the agent's level, pause state and tokens used today", "GET", "/v1/agent", nil, anyOut),
		inbox,
		simple("show ITEM", "Show an inbox item and the run that made it", "GET", "/v1/agent/items/{}", nil, anyOut),
		post("dismiss ITEM REASON", "Dismiss an inbox item with a reason (\"not relevant\", \"wrong\", \"already handled\")", "/v1/agent/items/{}/dismiss",
			func(args []string) any { return map[string]string{"reason": args[1]} }),
		post("run JOB REF", "Run a job now (investigate <incident-id>)", "/v1/agent/run",
			func(args []string) any { return map[string]string{"job": args[0], "ref": args[1]} }),
		runs,
		post("pause", "Stop all agent jobs (chat keeps working); kept across restarts", "/v1/agent/pause", func([]string) any { return struct{}{} }),
		post("resume", "Start agent jobs again", "/v1/agent/resume", func([]string) any { return struct{}{} }),
	)

	var markNote string
	mark := &cobra.Command{
		Use:   "mark ID benign|malicious|confirm|reject",
		Short: "Label an incident (benign, malicious) or an assessment or action (confirm, reject)",
		Long: `Stores operator feedback in the decision log, with you as the actor
(ctl:<user>, from the socket). Mark an incident benign or malicious to say what
it really was. Mark an assessment (a decision-log id) or an action confirm or
reject to say whether the analyst or the action was right. Labels are kept as
a history; the newest one counts.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := client()
			if err != nil {
				return err
			}
			var v any
			body, _ := json.Marshal(map[string]string{"id": args[0], "label": args[1], "note": markNote})
			if err := c.DoBody(cmd.Context(), "POST", "/v1/labels", nil, bytes.NewReader(body), &v); err != nil {
				return err
			}
			return printJSON(cmd, v)
		},
	}
	mark.Flags().StringVar(&markNote, "note", "", "why (one line, up to 500 characters)")

	var lbIncident, lbDecision, lbAction, lbLimit string
	labels := simple("labels", "List operator labels, newest first", "GET", "/v1/labels",
		func([]string) url.Values {
			return url.Values{"incident": {lbIncident}, "decision": {lbDecision}, "action": {lbAction}, "limit": {lbLimit}}
		}, anyOut)
	labels.Flags().StringVar(&lbIncident, "incident", "", "only labels on this incident (not on its assessments)")
	labels.Flags().StringVar(&lbDecision, "decision", "", "only labels on this assessment (a decision-log id)")
	labels.Flags().StringVar(&lbAction, "action", "", "only labels on this action")
	labels.Flags().StringVar(&lbLimit, "limit", "", "at most this many (default 100, max 1000)")

	cmd.AddCommand(
		simple("status", "Show daemon status", "GET", "/v1/status", nil, anyOut),
		simple("incidents", "List recent incidents", "GET", "/v1/incidents", nil, anyOut),
		simple("incident ID", "Show one incident", "GET", "/v1/incidents/{}", nil, anyOut),
		decisionLog,
		mark,
		labels,
		agentCmd,
		actions,
		simple("approve ID", "Approve a pending action", "POST", "/v1/actions/{}/approve", nil, anyOut),
		simple("reject ID", "Reject a pending action", "POST", "/v1/actions/{}/reject", nil, anyOut),
		simple("bans", "List active bans", "GET", "/v1/bans", nil, anyOut),
		simple("unban IP", "Remove all active bans for an IP", "DELETE", "/v1/bans/{}", nil, anyOut),
		simple("audit", "Run an audit now (via the daemon) and show the result", "POST", "/v1/audit", nil, anyOut),
		simple("findings", "Show the latest audit findings", "GET", "/v1/findings", nil, anyOut),
		simple("runtimes", "Show the runtime inventory of the last audit (auditor.runtime): nginx, PHP-FPM, JVMs, …, stale ones first", "GET", "/v1/runtimes", nil, anyOut),
		simple("health", "Show the health of each component (enforcer, events, analyst, rules)", "GET", "/v1/health", nil, anyOut),
		rulesCtl(client, printJSON),
		feedsCtl(simple, anyOut),
		keysCtl(client, printJSON),
	)
	return cmd
}

// feedsCtl is `warden ctl feeds [promote|demote NAME]`.
func feedsCtl(simple func(use, short, method, path string, q func([]string) url.Values, out func() any) *cobra.Command, anyOut func() any) *cobra.Command {
	c := simple("feeds", "List feed sets: mode, size, what they would drop (monitor) or the set in place (enforce)", "GET", "/v1/feeds", nil, anyOut)
	c.AddCommand(
		simple("promote NAME", "Start dropping a feed's addresses in the enforcer (operator decision; ADR 0007)", "POST", "/v1/feeds/{}/promote", nil, anyOut),
		simple("demote NAME", "Back to monitor: remove the feed's set, keep reporting what it would drop", "POST", "/v1/feeds/{}/demote", nil, anyOut),
	)
	return c
}

// keysCtl is `warden ctl keys [create NAME --scope S…|revoke NAME]`.
func keysCtl(client func() (*ctl.Client, error), printJSON func(*cobra.Command, any) error) *cobra.Command {
	list := &cobra.Command{
		Use:   "keys",
		Short: "List integration keys (scopes, last use; never the secrets)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := client()
			if err != nil {
				return err
			}
			var v any
			if err := c.Do(cmd.Context(), "GET", "/v1/keys", nil, &v); err != nil {
				return err
			}
			return printJSON(cmd, v)
		},
	}
	var scopes []string
	create := &cobra.Command{
		Use:   "create NAME",
		Short: "Create an integration key; the secret is printed once",
		Long: `Creates a key for another system to use the integrations listener
(integrations.listen). Scopes: decisions:read (proxy bouncers), proposals:write
(SOAR: block_ip proposals, attributed to soar:NAME, which wait for approval
unless a policy rule names them), findings:write (EDR / SIEM alerts as events).
No key can approve, unban, allowlist, change config or rules.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := client()
			if err != nil {
				return err
			}
			var v map[string]any
			body, _ := json.Marshal(map[string]any{"name": args[0], "scopes": scopes})
			if err := c.DoBody(cmd.Context(), "POST", "/v1/keys", nil, bytes.NewReader(body), &v); err != nil {
				return err
			}
			return printJSON(cmd, v)
		},
	}
	create.Flags().StringSliceVar(&scopes, "scope", nil, "decisions:read, proposals:write, findings:write (repeat or comma-separate)")
	revoke := &cobra.Command{
		Use:   "revoke NAME",
		Short: "Revoke an integration key at once (its name is not reused)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := client()
			if err != nil {
				return err
			}
			var v any
			if err := c.Do(cmd.Context(), "DELETE", "/v1/keys/"+url.PathEscape(args[0]), nil, &v); err != nil {
				return err
			}
			return printJSON(cmd, v)
		},
	}
	list.AddCommand(create, revoke)
	return list
}
