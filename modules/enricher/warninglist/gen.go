//go:build ignore

// gen.go regenerates lists.json from MISP warninglists (CC0) at a pinned
// commit: go generate ./modules/enricher/warninglist
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"sort"
)

const commit = "40e2b570fda2e5443a2d6fa1d1db16c37ab0a956" // 2026-10-29

// Lists to bundle, by category. Large lists (public DNS, BinaryEdge, VPNs)
// are left out to keep the binary small.
var lists = []struct{ name, category string }{
	{"cloudflare", "cdn"}, {"fastly", "cdn"}, {"akamai", "cdn"}, {"imperva", "cdn"},
	{"sucuri", "cdn"}, {"bunny-net", "cdn"}, {"cdn77", "cdn"},
	{"googlebot", "crawler"}, {"openai-gptbot", "crawler"},
	{"shodan-scanning", "scanner"}, {"censys-scanning", "scanner"}, {"shadowserver", "scanner"},
	{"leakix-scanning", "scanner"}, {"rapid7-scanning", "scanner"},
}

type out struct {
	Source  string `json:"source"`
	Commit  string `json:"commit"`
	Licence string `json:"licence"`
	Lists   []list `json:"lists"`
}

type list struct {
	Name        string   `json:"name"`
	Category    string   `json:"category"`
	Description string   `json:"description"`
	CIDRs       []string `json:"cidrs"`
}

func main() {
	o := out{Source: "https://github.com/MISP/misp-warninglists", Commit: commit, Licence: "CC0 1.0"}
	for _, l := range lists {
		url := fmt.Sprintf("https://raw.githubusercontent.com/MISP/misp-warninglists/%s/lists/%s/list.json", commit, l.name)
		resp, err := http.Get(url)
		if err != nil || resp.StatusCode != 200 {
			fail("%s: %v %v", l.name, err, resp.Status)
		}
		var in struct {
			Description string   `json:"description"`
			Type        string   `json:"type"`
			List        []string `json:"list"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&in); err != nil {
			fail("%s: %v", l.name, err)
		}
		resp.Body.Close()
		if in.Type != "cidr" {
			fail("%s: type %s, want cidr", l.name, in.Type)
		}
		var cidrs []string
		for _, s := range in.List {
			if p, err := netip.ParsePrefix(s); err == nil {
				cidrs = append(cidrs, p.Masked().String())
			} else if a, err := netip.ParseAddr(s); err == nil {
				cidrs = append(cidrs, netip.PrefixFrom(a, a.BitLen()).String())
			}
		}
		sort.Strings(cidrs)
		o.Lists = append(o.Lists, list{Name: l.name, Category: l.category, Description: in.Description, CIDRs: cidrs})
	}
	b, err := json.MarshalIndent(o, "", " ")
	if err != nil {
		fail("%v", err)
	}
	if err := os.WriteFile("lists.json", append(b, '\n'), 0o644); err != nil {
		fail("%v", err)
	}
}

func fail(f string, a ...any) {
	fmt.Fprintf(os.Stderr, f+"\n", a...)
	os.Exit(1)
}
