package main

import (
	"fmt"
	"log/slog"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/ctl"
	"github.com/pax-k/warden/internal/web"
)

// newWebServer builds the dashboard server over the control API.
func newWebServer(cfg *config.Config, e *core.Engine, log *slog.Logger, token string) (*web.Server, error) {
	if token == "" {
		return nil, fmt.Errorf("web.listen is set but $%s is empty: put a long random login token there (e.g. `openssl rand -hex 24`)", cfg.Web.TokenEnv)
	}
	return web.New(web.Options{
		Listen: cfg.Web.Listen, Token: token, AllowRemote: cfg.Web.AllowRemote, Hosts: cfg.Web.Hosts,
		API: ctl.Handler(e), Log: log.With("component", "web"),
	})
}
