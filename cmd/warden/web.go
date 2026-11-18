package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/pax-k/warden/internal/chat"
	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/ctl"
	"github.com/pax-k/warden/internal/drafts"
	"github.com/pax-k/warden/internal/geo"
	"github.com/pax-k/warden/internal/web"
)

// apiHandler is the control API plus the chat endpoints. Chat is optional: a
// provider that fails to start disables chat but not the daemon.
// rulesDir is where approved rule drafts are kept; empty keeps them in memory only.
func apiHandler(ctx context.Context, cfg *config.Config, e *core.Engine, log *slog.Logger, rulesDir string) http.Handler {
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
	var gdb *geo.DB
	if cfg.Web.GeoIPDB != "" {
		db, err := geo.Open(cfg.Web.GeoIPDB)
		if err != nil {
			log.Error("geoip lookups disabled", "err", err)
		} else {
			gdb = db
			log.Info("geoip database loaded", "type", db.Type())
		}
	}
	return ctl.Handler(e, register, ds.Register, geo.Register(gdb))
}

// newWebServer builds the dashboard server over an API handler.
func newWebServer(cfg *config.Config, api http.Handler, log *slog.Logger, token string) (*web.Server, error) {
	if token == "" {
		return nil, fmt.Errorf("web.listen is set but $%s is empty: put a long random login token there (e.g. `openssl rand -hex 24`)", cfg.Web.TokenEnv)
	}
	return web.New(web.Options{
		Listen: cfg.Web.Listen, Token: token, AllowRemote: cfg.Web.AllowRemote, Hosts: cfg.Web.Hosts,
		API: api, Log: log.With("component", "web"),
	})
}
