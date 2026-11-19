// Package warninglist marks events from addresses that belong to well-known
// benign networks: CDNs and proxies (blocking them blocks real users behind
// them), search crawlers, and research scanners. The data is a curated subset
// of the MISP warninglists (CC0), bundled in the binary; regenerate it with
// `go generate ./modules/enricher/warninglist`.
//
// Field set on events from such an address:
//
//	intel.benign  comma-separated list names, e.g. "cloudflare" or "googlebot"
//
// Policy treats a block proposal for such an address with care: unless the
// rule is confident (labels.confidence 3), it asks instead of acting.
package warninglist

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"go4.org/netipx"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

//go:generate go run gen.go

//go:embed lists.json
var listsJSON []byte

func init() {
	module.Register("enricher.warninglist", func() module.Module { return &Enricher{} })
	module.DeclareSends("enricher.warninglist", module.SendsNothing, "")
}

// List is one bundled warninglist.
type List struct {
	Name        string   `json:"name"`
	Category    string   `json:"category"` // cdn | crawler | scanner
	Description string   `json:"description"`
	CIDRs       []string `json:"cidrs"`
}

// Bundle is the embedded data.
type Bundle struct {
	Source  string `json:"source"`
	Commit  string `json:"commit"`
	Licence string `json:"licence"`
	Lists   []List `json:"lists"`
}

// Bundled returns the embedded warninglists.
func Bundled() (Bundle, error) {
	var b Bundle
	err := json.Unmarshal(listsJSON, &b)
	return b, err
}

type config struct {
	// Categories to use (default all: cdn, crawler, scanner).
	Categories []string `yaml:"categories"`
	// Exclude list names, e.g. [openai-gptbot] if you block AI crawlers.
	Exclude []string `yaml:"exclude"`
}

type set struct {
	name string
	ips  *netipx.IPSet
}

// Enricher implements module.Enricher.
type Enricher struct {
	sets []set
}

func (e *Enricher) Provision(_ context.Context, _ module.Deps, c module.Config) error {
	var cfg config
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	b, err := Bundled()
	if err != nil {
		return fmt.Errorf("warninglist: bundled data: %w", err)
	}
	known := map[string]bool{}
	for _, l := range b.Lists {
		known[l.Name], known["category:"+l.Category] = true, true
	}
	for _, c := range cfg.Categories {
		if !known["category:"+c] {
			return fmt.Errorf("warninglist: unknown category %q (cdn, crawler, scanner)", c)
		}
	}
	for _, n := range cfg.Exclude {
		if !known[n] {
			return fmt.Errorf("warninglist: unknown list %q", n)
		}
	}
	for _, l := range b.Lists {
		if (len(cfg.Categories) > 0 && !slices.Contains(cfg.Categories, l.Category)) || slices.Contains(cfg.Exclude, l.Name) {
			continue
		}
		var sb netipx.IPSetBuilder
		for _, s := range l.CIDRs {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return fmt.Errorf("warninglist %s: %w", l.Name, err)
			}
			sb.AddPrefix(p)
		}
		ips, err := sb.IPSet()
		if err != nil {
			return err
		}
		e.sets = append(e.sets, set{name: l.Name, ips: ips})
	}
	return nil
}

// Benign returns the names of the lists containing addr (the engine asks it
// about block targets).
func (e *Enricher) Benign(addr netip.Addr) []string {
	var hits []string
	addr = addr.Unmap()
	for _, s := range e.sets {
		if s.ips.Contains(addr) {
			hits = append(hits, s.name)
		}
	}
	return hits
}

// BenignPrefixes returns every range of the lists in use; feed sets (ADR 0007)
// leave them out.
func (e *Enricher) BenignPrefixes() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range e.sets {
		out = append(out, s.ips.Prefixes()...)
	}
	return out
}

// Enrich implements module.Enricher.
func (e *Enricher) Enrich(ev *model.Event) {
	if !ev.SrcIP.IsValid() {
		return
	}
	hits := e.Benign(ev.SrcIP)
	if len(hits) == 0 {
		return
	}
	if ev.Fields == nil {
		ev.Fields = map[string]string{}
	}
	ev.Fields["intel.benign"] = strings.Join(hits, ",")
}
