package updates

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/pax-k/warden/modules/enricher/cve"
	"github.com/pax-k/warden/pkg/model"
)

// Update is one pending package upgrade.
type Update struct {
	Name, Installed, Candidate string
}

var aptInstRE = regexp.MustCompile(`^Inst (\S+) \[([^\]]+)\] \((\S+) `)

// ParseApt reads upgrades from `apt-get -s upgrade` ("Inst pkg [cur] (new …)");
// new installs (no current version) are skipped.
func ParseApt(out []byte) []Update {
	var ups []Update
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if m := aptInstRE.FindStringSubmatch(sc.Text()); m != nil {
			ups = append(ups, Update{Name: m[1], Installed: m[2], Candidate: m[3]})
		}
	}
	return ups
}

// ParseDnfCVEs reads `dnf updateinfo list --security --with-cve` lines
// ("CVE-2024-1234 Important/Sec. openssl-libs-1:3.0.7-27.el9.x86_64") into
// package name -> CVE ids.
func ParseDnfCVEs(out []byte) map[string][]string {
	res := map[string][]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || !strings.HasPrefix(f[0], "CVE-") {
			continue
		}
		name := rpmName(f[len(f)-1])
		if !contains(res[name], f[0]) {
			res[name] = append(res[name], f[0])
		}
	}
	return res
}

// rpmName strips version-release.arch from an NEVRA.
func rpmName(nevra string) string {
	if i := strings.LastIndexByte(nevra, '.'); i > 0 {
		nevra = nevra[:i]
	}
	for range 2 {
		if i := strings.LastIndexByte(nevra, '-'); i > 0 {
			nevra = nevra[:i]
		}
	}
	return nevra
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// maxCVEFindings bounds the per-package findings of one audit.
const maxCVEFindings = 30

// cveFindings turns package -> fixed CVEs into findings, marking the ones
// CISA lists as known exploited. db may be nil (no KEV / EPSS data).
func cveFindings(fixes map[string][]string, db *cve.DB, fix func(pkg string) string) []model.Finding {
	type row struct {
		pkg   string
		facts []model.CVEFact
		kev   int
	}
	var rows []row
	for pkg, ids := range fixes {
		if len(ids) == 0 {
			continue
		}
		r := row{pkg: pkg}
		for _, id := range ids {
			f, ok := db.Lookup(id)
			if !ok {
				f = model.CVEFact{ID: id}
			}
			if f.KEV {
				r.kev++
			}
			r.facts = append(r.facts, f)
		}
		sort.Slice(r.facts, func(i, j int) bool {
			if r.facts[i].KEV != r.facts[j].KEV {
				return r.facts[i].KEV
			}
			if r.facts[i].EPSS != r.facts[j].EPSS {
				return r.facts[i].EPSS > r.facts[j].EPSS
			}
			return r.facts[i].ID < r.facts[j].ID
		})
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].kev != rows[j].kev {
			return rows[i].kev > rows[j].kev
		}
		if len(rows[i].facts) != len(rows[j].facts) {
			return len(rows[i].facts) > len(rows[j].facts)
		}
		return rows[i].pkg < rows[j].pkg
	})
	if len(rows) > maxCVEFindings {
		rows = rows[:maxCVEFindings]
	}
	var out []model.Finding
	for _, r := range rows {
		f := model.Finding{CheckID: "update-fixes-cves:" + r.pkg, Severity: model.SevMedium, Remediation: fix(r.pkg)}
		f.Title = fmt.Sprintf("%s: pending update fixes %d CVE", r.pkg, len(r.facts))
		if len(r.facts) != 1 {
			f.Title += "s"
		}
		if r.kev > 0 {
			f.Severity = model.SevHigh
			f.Title += fmt.Sprintf(", %d known exploited (CISA KEV)", r.kev)
		}
		var parts []string
		for i, x := range r.facts {
			if i == 15 {
				parts = append(parts, fmt.Sprintf("and %d more", len(r.facts)-15))
				break
			}
			s := x.ID
			switch {
			case x.KEV && x.Ransomware:
				s += " (KEV since " + x.KEVAdded + ", used by ransomware)"
			case x.KEV:
				s += " (KEV since " + x.KEVAdded + ")"
			case x.EPSS > 0:
				s += fmt.Sprintf(" (EPSS %.2f)", x.EPSS)
			}
			parts = append(parts, s)
		}
		f.Detail = strings.Join(parts, "; ")
		out = append(out, f)
	}
	return out
}

// aptCVEFindings says which CVEs the pending apt upgrades in out
// (`apt-get -s upgrade`) fix, from the Debian or Ubuntu feed db holds, KEV
// ones first. Nothing without a feed.
func aptCVEFindings(out []byte, db *cve.DB) []model.Finding {
	if !db.HasFixes() {
		return nil
	}
	return cveFindings(aptFixes(ParseApt(out), db), db, func(p string) string {
		return "apt-get install --only-upgrade " + p
	})
}

// fixer says which CVEs an update fixes (cve.DB: the Debian or Ubuntu feed).
type fixer interface {
	Fixes(bin, installed, candidate string) []string
}

// aptFixes maps apt upgrades to the CVEs they fix.
func aptFixes(ups []Update, db fixer) map[string][]string {
	res := map[string][]string{}
	if db == nil {
		return res
	}
	for _, u := range ups {
		if ids := db.Fixes(u.Name, u.Installed, u.Candidate); len(ids) > 0 {
			res[u.Name] = ids
		}
	}
	return res
}
