// Package cvefind turns the CVE ids a package update fixes into the facts
// and the text auditors put in findings: known exploited (CISA KEV) first,
// then by EPSS, then by id. Shared by auditor.updates and auditor.runtime.
package cvefind

import (
	"fmt"
	"sort"
	"strings"

	"github.com/pax-k/warden/modules/enricher/cve"
	"github.com/pax-k/warden/pkg/model"
)

// MaxListed is how many CVEs Detail names before "and N more".
const MaxListed = 15

// Facts looks each id up (db may be nil: no KEV or EPSS data) and sorts
// them, KEV first. kev counts the known exploited ones.
func Facts(ids []string, db *cve.DB) (facts []model.CVEFact, kev int) {
	for _, id := range ids {
		f, ok := db.Lookup(id)
		if !ok {
			f = model.CVEFact{ID: id}
		}
		if f.KEV {
			kev++
		}
		facts = append(facts, f)
	}
	sort.Slice(facts, func(i, j int) bool {
		if facts[i].KEV != facts[j].KEV {
			return facts[i].KEV
		}
		if facts[i].EPSS != facts[j].EPSS {
			return facts[i].EPSS > facts[j].EPSS
		}
		return facts[i].ID < facts[j].ID
	})
	return facts, kev
}

// Detail names the facts in order, with KEV dates, ransomware use and EPSS.
func Detail(facts []model.CVEFact) string {
	var parts []string
	for i, x := range facts {
		if i == MaxListed {
			parts = append(parts, fmt.Sprintf("and %d more", len(facts)-MaxListed))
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
	return strings.Join(parts, "; ")
}

// Count is "1 CVE" or "n CVEs".
func Count(n int) string {
	if n == 1 {
		return "1 CVE"
	}
	return fmt.Sprintf("%d CVEs", n)
}
