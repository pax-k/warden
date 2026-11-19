// Package geoip adds country, network owner and a hosting-provider flag to
// events from MaxMind-format databases (by default the free DB-IP Lite
// country and ASN files that `warden geoip update` downloads).
//
// Fields set on events with a public source address:
//
//	geo.country   ISO 3166-1 alpha-2, e.g. "DE"
//	geo.asn       autonomous system number, e.g. "24940"
//	geo.org       network owner, e.g. "Hetzner Online GmbH"
//	geo.hosting   "true" when the network is a known hosting/cloud provider
//	geo.provider  that provider's name
//
// Private, loopback and link-local sources are left alone.
package geoip

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strconv"
	"time"

	"github.com/pax-k/warden/internal/geo"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("enricher.geoip", func() module.Module { return &Enricher{} })
	module.DeclareSends("enricher.geoip", module.SendsOwn, "download.db-ip.com (from warden geoip update)")
}

// DefaultDir is where `warden geoip update` writes by default.
const DefaultDir = "/var/lib/warden/geoip"

type config struct {
	// Files are the databases to read, merged in order. Default: the DB-IP
	// Lite country and ASN files in Dir.
	Files []string `yaml:"files"`
	Dir   string   `yaml:"dir"`
	// ReloadEvery is how often to check the files for changes (0 disables).
	ReloadEvery time.Duration `yaml:"reload_every"`
}

// FilesFromConfig returns the database files an enricher.geoip config block
// would read (used by the dashboard to share them when web.geoip_db is unset).
func FilesFromConfig(c module.Config) []string {
	cfg := config{Dir: DefaultDir}
	if c != nil {
		_ = c.Decode(&cfg)
	}
	if len(cfg.Files) > 0 {
		return cfg.Files
	}
	var out []string
	for _, f := range geo.DBIPFiles {
		out = append(out, filepath.Join(cfg.Dir, f.FileName))
	}
	return out
}

// Enricher implements module.Enricher and module.Runner.
type Enricher struct {
	cfg config
	set *geo.Set
	log *slog.Logger
}

func (e *Enricher) Provision(_ context.Context, d module.Deps, c module.Config) error {
	cfg := config{Dir: DefaultDir, ReloadEvery: 5 * time.Minute}
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	if len(cfg.Files) == 0 {
		for _, f := range geo.DBIPFiles {
			cfg.Files = append(cfg.Files, filepath.Join(cfg.Dir, f.FileName))
		}
	}
	e.cfg, e.log = cfg, d.Log
	if e.log == nil {
		e.log = slog.Default()
	}
	set, err := geo.OpenSet(cfg.Files...)
	if err != nil {
		// A broken file should not stop the defender; the others still load.
		e.log.Warn("geoip: some databases could not be opened", "err", err)
	}
	if set.Loaded() == 0 {
		e.log.Warn("geoip: no databases found yet; run `warden geoip update`", "files", cfg.Files)
	} else {
		e.log.Info("geoip: databases loaded", "type", set.Type())
	}
	e.set = set
	return nil
}

// Enrich implements module.Enricher.
func (e *Enricher) Enrich(ev *model.Event) {
	a := ev.SrcIP
	if !a.IsValid() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsMulticast() {
		return
	}
	info, ok := e.set.Lookup(a)
	if !ok {
		return
	}
	if ev.Fields == nil {
		ev.Fields = map[string]string{}
	}
	if info.Country != "" {
		ev.Fields["geo.country"] = info.Country
	}
	if info.ASN != 0 {
		ev.Fields["geo.asn"] = strconv.FormatUint(uint64(info.ASN), 10)
	}
	if info.Org != "" {
		ev.Fields["geo.org"] = info.Org
	}
	if p := geo.HostingProvider(info.ASN, info.Org); p != "" {
		ev.Fields["geo.hosting"] = "true"
		ev.Fields["geo.provider"] = p
	}
}

// Run implements module.Runner: it reloads databases that changed on disk
// (e.g. after the monthly update timer).
func (e *Enricher) Run(ctx context.Context) error {
	if e.cfg.ReloadEvery <= 0 {
		return nil
	}
	t := time.NewTicker(e.cfg.ReloadEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			changed, err := e.set.Reload()
			if err != nil && !errors.Is(err, context.Canceled) {
				e.log.Warn("geoip: reload", "err", err)
			}
			if changed {
				e.log.Info("geoip: databases reloaded", "type", e.set.Type())
			}
		}
	}
}

// Set exposes the loaded databases (for the dashboard's lookups).
func (e *Enricher) Set() *geo.Set { return e.set }
