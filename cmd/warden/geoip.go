package main

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/geo"
	geoipenricher "github.com/pax-k/warden/modules/enricher/geoip"
)

// geoipDir is where the enricher reads from: its configured dir, else the
// data dir, else the default.
func geoipDir(load func() (*config.Config, error)) string {
	cfg, err := load()
	if err != nil {
		return geoipenricher.DefaultDir
	}
	for _, s := range cfg.Enrichers {
		if s.Module == "enricher.geoip" {
			if files := geoipenricher.FilesFromConfig(s.Cfg()); len(files) > 0 {
				return filepath.Dir(files[0])
			}
		}
	}
	return filepath.Join(cfg.DataDir, "geoip")
}

// geoipFiles are the databases `geoip lookup` reads: the DB-IP files in dir
// when --dir is given, else exactly the files the configured enricher.geoip
// reads (its files: list, or the DB-IP files in its dir), else the DB-IP
// files in the default directory.
func geoipFiles(load func() (*config.Config, error), dir string) []string {
	if dir == "" {
		if cfg, err := load(); err == nil {
			for _, s := range cfg.Enrichers {
				if s.Module == "enricher.geoip" {
					return geoipenricher.FilesFromConfig(s.Cfg())
				}
			}
		}
		dir = geoipDir(load)
	}
	var files []string
	for _, f := range geo.DBIPFiles {
		files = append(files, filepath.Join(dir, f.FileName))
	}
	return files
}

func geoipCmd(load func() (*config.Config, error)) *cobra.Command {
	var dir, baseURL string
	update := &cobra.Command{
		Use:   "update",
		Short: "Download the free DB-IP Lite country and ASN databases",
		Long: `Downloads the DB-IP Lite country and ASN databases (CC BY 4.0, no account
needed) and replaces the local copies only after checking each download. A
running daemon picks the new files up within a few minutes. Run it monthly,
e.g. with deploy/systemd/warden-geoip.timer.

IP geolocation by DB-IP (https://db-ip.com).`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if dir == "" {
				dir = geoipDir(load)
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Minute)
			defer cancel()
			paths, err := geo.UpdateDBIP(ctx, nil, baseURL, dir, time.Now().UTC())
			for _, p := range paths {
				fmt.Fprintln(cmd.OutOrStdout(), "updated", p)
			}
			return err
		},
	}
	update.Flags().StringVar(&dir, "dir", "", "directory to write to (default: from config)")
	update.Flags().StringVar(&baseURL, "base-url", geo.DBIPBaseURL, "download location")

	lookup := &cobra.Command{
		Use:   "lookup IP...",
		Short: "Show what the local databases say about addresses",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			files := geoipFiles(load, dir)
			set, err := geo.OpenSet(files...)
			if err != nil {
				return err
			}
			defer set.Close()
			if set.Loaded() == 0 {
				return fmt.Errorf("none of %s could be read; run `warden geoip update`", strings.Join(files, ", "))
			}
			for _, a := range args {
				addr, err := netip.ParseAddr(a)
				if err != nil {
					return err
				}
				info, ok := set.Lookup(addr)
				if !ok {
					fmt.Fprintf(cmd.OutOrStdout(), "%s\tnot found\n", addr)
					continue
				}
				hosting := ""
				if p := geo.HostingProvider(info.ASN, info.Org); p != "" {
					hosting = "\thosting: " + p
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\tAS%d %s%s\n", addr, info.Country, info.ASN, info.Org, hosting)
			}
			if a := geo.Attribution(set.Type()); a != "" {
				fmt.Fprintln(cmd.ErrOrStderr(), a)
			}
			return nil
		},
	}
	lookup.Flags().StringVar(&dir, "dir", "", "directory to read from (default: from config)")

	c := &cobra.Command{Use: "geoip", Short: "Manage the GeoIP/ASN databases"}
	c.AddCommand(update, lookup)
	return c
}
