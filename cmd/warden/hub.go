package main

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/pax-k/warden/internal/hub"
	"github.com/pax-k/warden/pkg/clock"
)

// openHubStore opens hub.db, making the data dir on a first key add.
func openHubStore(cfg *hub.Config) (*hub.Store, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return nil, err
	}
	return hub.OpenStore(cfg.DBPath())
}

func hubCmd() *cobra.Command {
	var path string
	c := &cobra.Command{Use: "hub", Short: "warden-hub: one view of a customer's hosts (incidents, actions, bans)"}
	c.PersistentFlags().StringVar(&path, "hub-config", "/etc/warden/hub.yaml", "hub config")
	load := func() (*hub.Config, error) { return hub.LoadConfig(path) }
	var now string
	serve := &cobra.Command{
		Use:   "serve",
		Short: "Run the hub (warden-hub.service)",
		Long: `serve runs the hub: hosts push their incidents and actions to
POST /hub/v1/ingest with exporter.http and a host key; the fleet API
(GET /hub/v1/hosts, /incidents, /bans, /fleet) answers with the operator
token from token_env, and the same token logs in to the fleet dashboard on
the same address (a build with the UI embedded). It listens on loopback unless tls_cert and tls_key are set, and
sends nothing off its host.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			ctx, cancel := signalContext()
			defer cancel()
			var clk clock.Clock
			if now != "" {
				t, err := time.Parse(time.RFC3339, now)
				if err != nil {
					return fmt.Errorf("--now: %w", err)
				}
				clk = clock.NewFake(t)
			}
			return hub.Serve(ctx, cfg, newLogger("info"), clk)
		},
	}
	serve.Flags().StringVar(&now, "now", "", "serve as if it were this time (RFC3339), for replayed demo data")
	_ = serve.Flags().MarkHidden("now")
	c.AddCommand(serve)
	key := &cobra.Command{Use: "key", Short: "Host keys: one per host; the key decides the host"}
	var scopes []string
	add := &cobra.Command{
		Use:   "add HOST",
		Short: "Make a host's key and print it once (only its hash is kept)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			st, err := openHubStore(cfg)
			if err != nil {
				return err
			}
			defer st.Close()
			k, err := st.AddKey(cmd.Context(), args[0], scopes, time.Now())
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s\n", k)
			fmt.Fprintf(cmd.ErrOrStderr(), "key for %s (%s), shown once. On the host, put it in /etc/warden/warden.env and add:\n"+
				"exporters:\n  - module: exporter.http\n    config: { url: https://<hub>/hub/v1/ingest, token_env: WARDEN_HUB_KEY }\n", args[0], strings.Join(scopes, ","))
			if slices.Contains(scopes, hub.ScopeBansRead) {
				fmt.Fprintf(cmd.ErrOrStderr(), "and, to be offered the bans approved on other hosts:\nhub:\n  url: https://<hub>\n")
			}
			return nil
		},
	}
	add.Flags().StringSliceVar(&scopes, "scopes", []string{hub.ScopeIngest, hub.ScopeBansRead}, "ingest, bans:read")
	key.AddCommand(add, &cobra.Command{
		Use:   "list",
		Short: "List the hosts and their keys' state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			st, err := openHubStore(cfg)
			if err != nil {
				return err
			}
			defer st.Close()
			hs, err := st.Hosts(cmd.Context())
			if err != nil {
				return err
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "HOST\tSCOPES\tSTATE\tLAST SEEN\tOPEN INCIDENTS")
			for _, h := range hs {
				state, seen := "live", "never"
				if h.Revoked {
					state = "revoked"
				}
				if !h.LastSeen.IsZero() {
					seen = h.LastSeen.Format(time.RFC3339)
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\n", h.Name, strings.Join(h.Scopes, ","), state, seen, h.Incidents)
			}
			return tw.Flush()
		},
	}, &cobra.Command{
		Use:   "revoke HOST",
		Short: "Revoke a host's key; its data stays",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			st, err := openHubStore(cfg)
			if err != nil {
				return err
			}
			defer st.Close()
			return st.Revoke(cmd.Context(), args[0])
		},
	})
	c.AddCommand(key)
	return c
}
