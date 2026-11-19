package setup

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/geo"
	"github.com/pax-k/warden/internal/intel"
	geoipenricher "github.com/pax-k/warden/modules/enricher/geoip"
	"github.com/pax-k/warden/modules/enricher/iplist"
	"github.com/pax-k/warden/pkg/module"
)

// maxListed bounds how many file names one doctor line shows.
const maxListed = 8

// checkDataFiles reports files in the intel and geoip directories that no
// configured source owns (left from a list or enricher that was removed),
// and temp files left by an interrupted download. Both are only disk
// space: doctor reports them as info and deletes nothing.
func checkDataFiles(s System, cfg *config.Config) []Result {
	var rs []Result
	intelDirs := map[string]bool{filepath.Join(cfg.DataDir, "intel"): true}
	owned, known := map[string]bool{}, true
	for _, e := range cfg.Enrichers {
		if e.Module == "enricher.iplist" {
			if c, _, err := iplist.ParseConfig(e.Cfg()); err == nil {
				intelDirs[c.Dir] = true
			}
		}
		m, err := module.New(e.Module)
		if err != nil {
			known = false // not compiled in here: its files can't be told apart
			continue
		}
		p, ok := m.(intel.Provider)
		if !ok {
			continue
		}
		srcs, err := p.IntelSources(e.Cfg())
		if err != nil {
			known = false
			continue
		}
		for _, src := range srcs {
			owned[src.Name()] = true
		}
	}
	geoDirs, geoOwned := map[string]bool{}, map[string]bool{}
	for _, f := range geo.DBIPFiles {
		geoOwned[f.FileName] = true
	}
	geoDirs[filepath.Join(cfg.DataDir, "geoip")] = true
	for _, e := range cfg.Enrichers {
		if e.Module == "enricher.geoip" {
			for _, f := range geoipenricher.FilesFromConfig(e.Cfg()) {
				geoDirs[filepath.Dir(f)] = true
				geoOwned[filepath.Base(f)] = true
			}
		}
	}
	if cfg.Web.GeoIPDB != "" {
		geoDirs[filepath.Dir(cfg.Web.GeoIPDB)] = true
		geoOwned[filepath.Base(cfg.Web.GeoIPDB)] = true
	}

	var temps []string
	scan := func(dirs map[string]bool, isOwned func(name string) bool, what string) {
		for _, dir := range sortedKeys(dirs) {
			entries, err := os.ReadDir(s.P(dir))
			if err != nil {
				continue // not created yet
			}
			var orphans []string
			for _, ent := range entries {
				if !ent.Type().IsRegular() {
					continue
				}
				name := ent.Name()
				switch {
				case strings.HasPrefix(name, "."):
					temps = append(temps, filepath.Join(dir, name))
				case isOwned != nil && !isOwned(name):
					orphans = append(orphans, name)
				}
			}
			if len(orphans) > 0 {
				rs = append(rs, Result{Info, what + " files", fmt.Sprintf("%s: %s not used by any configured source; delete them if they are not needed", dir, listNames(orphans))})
			}
		}
	}
	var intelOwned func(string) bool
	if known {
		intelOwned = func(name string) bool { return owned[strings.SplitN(name, ".", 2)[0]] }
	}
	scan(intelDirs, intelOwned, "intel")
	scan(geoDirs, func(name string) bool { return geoOwned[name] || !strings.HasSuffix(name, ".mmdb") }, "geoip")
	if len(temps) > 0 {
		sort.Strings(temps)
		rs = append(rs, Result{Info, "temp files", listNames(temps) + " left by an interrupted download; safe to delete while no update runs"})
	}
	return rs
}

func listNames(names []string) string {
	if len(names) > maxListed {
		return strings.Join(names[:maxListed], ", ") + fmt.Sprintf(" and %d more", len(names)-maxListed)
	}
	return strings.Join(names, ", ")
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
