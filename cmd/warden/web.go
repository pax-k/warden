package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/pax-k/warden/internal/chat"
	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/ctl"
	"github.com/pax-k/warden/internal/drafts"
	"github.com/pax-k/warden/internal/geo"
	"github.com/pax-k/warden/internal/web"
	geoipenricher "github.com/pax-k/warden/modules/enricher/geoip"
)

// apiHandler is the control API plus the chat endpoints. Chat is optional: a
// provider that fails to start disables chat but not the daemon.
// rulesDir is where approved rule drafts are kept; empty keeps them in memory only.
func apiHandler(ctx context.Context, cfg *config.Config, e *core.Engine, log *slog.Logger, rulesDir string, extra ...func(*http.ServeMux)) http.Handler {
	ds := drafts.New(e, rulesDir, log.With("component", "drafts"))
	ds.Load(ctx)
	register := chat.RegisterDisabled
	if cfg.Chat.Enabled {
		svc, err := chat.New(ctx, e, cfg, log.With("component", "chat"))
		if err != nil {
			log.Error("chat disabled: provider failed to start", "err", err)
		} else {
			svc.SetDrafts(ds)
			svc.SetWatches(e)
			register = svc.Register
		}
	}
	// Dashboard lookups: web.geoip_db if set, otherwise the enricher.geoip
	// files, so the map works with just `warden geoip update`.
	files := []string{}
	if cfg.Web.GeoIPDB != "" {
		files = append(files, cfg.Web.GeoIPDB)
	} else {
		for _, s := range cfg.Enrichers {
			if s.Module == "enricher.geoip" {
				files = geoipenricher.FilesFromConfig(s.Cfg())
				break
			}
		}
	}
	var gdb geo.Lookuper
	if len(files) > 0 {
		set, err := geo.Shared(files...) // the enricher's copy, when it reads the same files
		switch {
		case err != nil && set.Loaded() == 0:
			log.Error("geoip lookups disabled", "err", err)
		case set.Loaded() == 0:
			log.Info("geoip lookups disabled until databases exist; run `warden geoip update`", "files", files)
		default:
			gdb = set
			log.Info("geoip database loaded", "type", set.Type())
			go func() { // pick up the monthly update without a restart
				t := time.NewTicker(5 * time.Minute)
				defer t.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-t.C:
						_, _ = set.Reload()
					}
				}
			}()
		}
	}
	return ctl.Handler(e, append([]func(*http.ServeMux){register, ds.Register, geo.Register(gdb)}, extra...)...)
}

// newWebServer builds the dashboard server over an API handler.
func newWebServer(cfg *config.Config, api http.Handler, log *slog.Logger, token string) (*web.Server, error) {
	if token == "" {
		return nil, fmt.Errorf("web.listen is set but $%s is empty: put a long random login token there (e.g. `openssl rand -hex 24`)", cfg.Web.TokenEnv)
	}
	return web.New(web.Options{
		Listen: cfg.Web.Listen, Token: token, TokenEnv: cfg.Web.TokenEnv, AllowRemote: cfg.Web.AllowRemote, Hosts: cfg.Web.Hosts,
		API: ctl.WithActor(api, "web"), Log: log.With("component", "web"),
	})
}
