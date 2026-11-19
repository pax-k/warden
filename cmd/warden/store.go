package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/store"
)

func storeCmd(load func() (*config.Config, error)) *cobra.Command {
	c := &cobra.Command{Use: "store", Short: "Maintain the SQLite store"}
	var path string
	vacuum := &cobra.Command{
		Use:   "vacuum",
		Short: "Rewrite the store to give freed space back to the disk",
		Long: `Rewrites warden.db so the space freed by retention goes back to the disk,
and switches the store to incremental auto-vacuum, after which the hourly
prune gives space back on its own. Stores created by v0.4 or later already
have it; run this once on older ones.

It needs free space about the size of the database and blocks writes while
it runs: stop the daemon first (systemctl stop wardend), or run it at a quiet
time. Run it as the warden user or root.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if path == "" {
				cfg, err := load()
				if err != nil {
					return err
				}
				path = filepath.Join(cfg.DataDir, "warden.db")
			}
			if _, err := os.Stat(path); err != nil {
				return fmt.Errorf("store: %w", err)
			}
			st, err := store.Open(path, store.Options{})
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			mode, err := st.AutoVacuum(ctx)
			if err != nil {
				return err
			}
			before := st.Size()
			if err := st.Vacuum(ctx); err != nil {
				return fmt.Errorf("vacuum %s: %w", path, err)
			}
			after := st.Size()
			now, _ := st.AutoVacuum(ctx)
			fmt.Fprintf(cmd.OutOrStdout(), "%s: %s → %s (auto_vacuum %s → %s)\n", path, sizeText(before), sizeText(after), mode, now)
			return nil
		},
	}
	vacuum.Flags().StringVar(&path, "db", "", "database file (default: <data_dir>/warden.db)")
	c.AddCommand(vacuum)
	return c
}

func sizeText(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	default:
		return fmt.Sprintf("%d KiB", n>>10)
	}
}
