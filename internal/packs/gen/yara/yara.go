// Package yara vendors curated third-party YARA rules into warden packs
// with engine: yr (I7c). It is an offline generator for maintainers: it
// reads rule files from an unpacked source at a pinned commit (make
// yara-packs downloads and checks them), keeps the rules this file lists
// whose licence allows it, and writes a pack in monitor. It never runs a
// rule; yr compiles them in warden scan.
package yara

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/scan"
)

// File is a rule file in a source, or a glob of them, and the rules to
// keep from it (nil: every public rule).
type File struct {
	Path  string
	Rules []string
}

// Source is one curated rule set.
type Source struct {
	PackID      string
	Description string
	Repo        string // https://github.com/owner/name
	Author      string // for rules without meta author
	License     string // the set's licence, for rules without meta license
	LicenseURL  string
	// Licenses are the meta license values a kept rule may carry (a prefix
	// match); a rule with any other licence is dropped.
	Licenses []string
	Files    []File
	Note     string // why the selection is what it is, for the pack header
}

// DRL is the Detection Rule License 1.1.
const drlURL = "https://github.com/Neo23x0/signature-base/blob/master/LICENSE"

// Sources are the curated sets. The pinned refs and archive checksums are
// in the Makefile (yara-packs); moduleDataNotes and the integrations plan
// record them too.
var Sources = map[string]Source{
	"signature-base": {
		PackID:      "sigbase-webshells",
		Description: "Webshell and Linux cryptominer rules from Neo23x0/signature-base (Nextron Systems), DRL 1.1",
		Repo:        "https://github.com/Neo23x0/signature-base",
		Author:      "Florian Roth (Nextron Systems)",
		License:     "Detection Rule License 1.1 " + drlURL,
		LicenseURL:  drlURL,
		Licenses:    []string{"Detection Rule License 1.1", "https://github.com/SigmaHQ/Detection-Rule-License/"},
		Files: []File{
			{Path: "yara/gen_webshells.yar"},
			{Path: "yara/crime_crypto_miner.yar", Rules: []string{"SUSP_LNX_SH_CryptoMiner_Indicators_Dec20_1"}},
			{Path: "yara/pua_xmrig_monero_miner.yar", Rules: []string{"XMRIG_Monero_Miner", "XMRIG_Monero_Miner_Config", "PUA_LNX_XMRIG_CryptoMiner", "SUSP_XMRIG_String"}},
			{Path: "yara/pua_cryptocoin_miner.yar", Rules: []string{"CoinMiner_Strings", "CoinHive_Javascript_MoneroMiner", "PUA_CryptoMiner_Jan19_1", "PUA_Crypto_Mining_CommandLine_Indicators_Oct21"}},
		},
		Note: "gen_webshells.yar (Arnim Rupp) whole, and the Linux and script miner rules by Florian Roth. Left out: PUA_WIN_XMRIG_CryptoCoin_Miner_Dec20 (Windows), crime_h2miner_kinsing (Red Canary) and NK_Miner_Malware_Jan18_1 (from a third-party original), whose licence the repository does not state on the rule.",
	},
	"reversinglabs": {
		PackID:      "rl-linux",
		Description: "Linux malware rules (backdoors, trojans, ransomware, rootkits) from reversinglabs/reversinglabs-yara-rules, MIT",
		Repo:        "https://github.com/reversinglabs/reversinglabs-yara-rules",
		Author:      "ReversingLabs",
		License:     "MIT",
		LicenseURL:  "https://github.com/reversinglabs/reversinglabs-yara-rules/blob/develop/LICENSE",
		Licenses:    []string{"MIT"},
		Files:       []File{{Path: "yara/*/Linux.*.yara"}},
		Note:        "Every Linux.* rule file.",
	},
	"bartblaze": {
		PackID:      "bartblaze-webshells",
		Description: "Webshells hidden in image files, from bartblaze/Yara-rules, MIT",
		Repo:        "https://github.com/bartblaze/Yara-rules",
		Author:      "@bartblaze",
		License:     "MIT",
		LicenseURL:  "https://github.com/bartblaze/Yara-rules/blob/master/LICENSE",
		Licenses:    []string{"MIT"},
		Files:       []File{{Path: "rules/generic/Webshell_in_image.yar"}},
		Note:        "The set's only rule for a Linux web server; the rest is Windows malware and tooling.",
	},
}

// Stats say what was kept and dropped.
type Stats struct {
	Kept    []string
	Dropped map[string]string // rule -> why
}

// Generate reads the source's files under dir (the set unpacked at ref)
// and returns the pack.
func Generate(name, dir, ref string) ([]byte, Stats, error) {
	src, ok := Sources[name]
	if !ok {
		names := make([]string, 0, len(Sources))
		for n := range Sources {
			names = append(names, n)
		}
		sort.Strings(names)
		return nil, Stats{}, fmt.Errorf("unknown source %q (one of %s)", name, strings.Join(names, ", "))
	}
	if ref == "" {
		return nil, Stats{}, fmt.Errorf("the source's commit is needed (--ref)")
	}
	st := Stats{Dropped: map[string]string{}}
	imports := map[string]bool{}
	var body strings.Builder
	for _, f := range src.Files {
		paths, err := filepath.Glob(filepath.Join(dir, filepath.FromSlash(f.Path)))
		if err != nil || len(paths) == 0 {
			return nil, st, fmt.Errorf("%s: no such file in %s", f.Path, dir)
		}
		sort.Strings(paths)
		for _, p := range paths {
			b, err := os.ReadFile(p)
			if err != nil {
				return nil, st, err
			}
			want := map[string]bool{}
			for _, r := range f.Rules {
				want[r] = false
			}
			text, kept, err := scan.SelectYR(string(b), func(rule string, meta map[string]string) bool {
				if f.Rules != nil {
					if _, ok := want[rule]; !ok {
						return false
					}
					want[rule] = true
				}
				if lic := meta["license"]; lic != "" && !hasPrefix(lic, src.Licenses) {
					st.Dropped[rule] = "licence " + lic
					return false
				}
				return true
			})
			if err != nil {
				return nil, st, fmt.Errorf("%s: %w", p, err)
			}
			for r, seen := range want {
				if !seen {
					return nil, st, fmt.Errorf("%s: rule %s is not in the file", f.Path, r)
				}
			}
			rel, _ := filepath.Rel(dir, p)
			st.Kept = append(st.Kept, kept...)
			for _, line := range strings.Split(text, "\n") {
				if strings.HasPrefix(line, "import ") {
					imports[line] = true
				}
			}
			body.WriteString("\n// " + filepath.ToSlash(rel) + "\n")
			for _, line := range strings.Split(text, "\n") {
				if !strings.HasPrefix(line, "import ") {
					body.WriteString(strings.TrimRight(line, " \t\r") + "\n")
				}
			}
		}
	}
	var all []string
	for imp := range imports {
		all = append(all, imp)
	}
	sort.Strings(all)
	source := strings.TrimSpace(strings.Join(all, "\n")+"\n"+body.String()) + "\n"
	if _, err := scan.CheckYR(source, src.Author, src.License); err != nil {
		return nil, st, fmt.Errorf("the selection does not load: %w", err)
	}

	type yaraSection struct {
		Engine  string `yaml:"engine"`
		Author  string `yaml:"author"`
		License string `yaml:"license"`
		Source  string `yaml:"source"`
	}
	type meta struct {
		ID          string   `yaml:"id"`
		Version     int      `yaml:"version"`
		Description string   `yaml:"description"`
		References  []string `yaml:"references"`
		Mode        string   `yaml:"mode"`
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	err := enc.Encode(struct {
		Pack meta        `yaml:"pack"`
		Yara yaraSection `yaml:"yara"`
	}{
		Pack: meta{ID: src.PackID, Version: 1, Description: src.Description, Mode: "monitor",
			References: []string{src.Repo + "/tree/" + ref, src.LicenseURL}},
		Yara: yaraSection{Engine: scan.EngineYR, Author: src.Author, License: src.License, Source: source},
	})
	if err != nil {
		return nil, st, err
	}
	out := buf.Bytes()
	head := fmt.Sprintf(`# Generated by make yara-packs (warden packs gen yara --source %s).
# Do not edit.
#
# Rules from %s
# at commit %s, under
# %s
# (%s).
# Each rule keeps its author and licence meta, and every finding names them.
# %s
#
# engine yr: these rules need the YARA-X binary set in scan.yr (yargo cannot
# run them). The pack starts in monitor: its findings are info until an
# operator promotes it, after its backtest on a clean copy.
`, name, src.Repo, ref, src.License, src.LicenseURL, wrap(src.Note))
	return append([]byte(head), out...), st, nil
}

func hasPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// wrap breaks a note into comment lines.
func wrap(s string) string {
	var lines []string
	line := ""
	for _, w := range strings.Fields(s) {
		if len(line)+len(w) > 74 {
			lines = append(lines, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += w
	}
	return strings.Join(append(lines, line), "\n# ")
}
