// Package debsecan reads the Debian Security Tracker's compact per-release
// feed (the one the debsecan tool uses) and says which CVEs a package update
// fixes. Pure Go, no network: `warden intel update` stores the feed and the
// updates auditor reads it.
package debsecan

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// URL is the feed for a Debian release codename (bookworm, trixie, …).
func URL(release string) string {
	return "https://security-tracker.debian.org/tracker/debsecan/release/1/" + release
}

type fix struct {
	vuln     int
	unstable string   // fixed in unstable ("" = not fixed there)
	others   []string // fixed versions in released branches
}

// DB is one parsed feed.
type DB struct {
	vulns  []string         // index -> CVE id (or other tracker id)
	fixes  map[string][]fix // source package -> its vulnerabilities
	source map[string]string
	branch string // "deb12" for bookworm: fixed versions of other branches are ignored
}

// Majors maps Debian codenames to their version numbers.
var Majors = map[string]int{"buster": 10, "bullseye": 11, "bookworm": 12, "trixie": 13, "forky": 14, "duke": 15}

// SetRelease says which Debian release the host runs. The feed lists fixed
// versions of every branch together (1.1.1w-0+deb11u8 3.0.20-1~deb12u2 …);
// only this release's own, and unmarked ones, count.
func (d *DB) SetRelease(codename string) {
	if n, ok := Majors[codename]; ok {
		d.branch = fmt.Sprintf("deb%d", n)
	}
}

var branchRE = regexp.MustCompile(`[~+]deb(\d+)u`)

func (d *DB) sameBranch(v string) bool {
	m := branchRE.FindStringSubmatch(v)
	return m == nil || d.branch == "" || "deb"+m[1] == d.branch
}

// Parse reads the zlib-compressed feed: "VERSION 1", then three sections
// separated by blank lines: vulnerabilities (one per line, by index),
// "source,vuln-index,flags,unstable-version,other-versions" rows, and
// "source,binary binary …" rows.
func Parse(raw []byte) (*DB, error) {
	zr, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("debsecan: %w", err)
	}
	b, err := io.ReadAll(io.LimitReader(zr, 256<<20))
	if err != nil {
		return nil, fmt.Errorf("debsecan: %w", err)
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	if !sc.Scan() || sc.Text() != "VERSION 1" {
		return nil, fmt.Errorf("debsecan: not a VERSION 1 feed; the format changed")
	}
	db := &DB{fixes: map[string][]fix{}, source: map[string]string{}}
	section := 0
	for sc.Scan() {
		l := sc.Text()
		if l == "" {
			section++
			continue
		}
		switch section {
		case 0:
			id, _, _ := strings.Cut(l, ",")
			db.vulns = append(db.vulns, id)
		case 1:
			f := strings.SplitN(l, ",", 5)
			if len(f) < 4 {
				continue
			}
			idx, err := strconv.Atoi(f[1])
			if err != nil || idx < 0 || idx >= len(db.vulns) {
				continue
			}
			x := fix{vuln: idx, unstable: f[3]}
			if len(f) == 5 {
				x.others = strings.Fields(f[4])
			}
			db.fixes[f[0]] = append(db.fixes[f[0]], x)
		case 2:
			src, bins, _ := strings.Cut(l, ",")
			for _, bin := range strings.Fields(bins) {
				db.source[bin] = src
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("debsecan: %w", err)
	}
	if len(db.vulns) < 1000 || len(db.fixes) < 100 {
		return nil, fmt.Errorf("debsecan: %d vulnerabilities, %d packages; the format may have changed", len(db.vulns), len(db.fixes))
	}
	return db, nil
}

func (d *DB) fixedIn(x fix, v string) bool {
	if x.unstable != "" && CompareVersions(v, x.unstable) >= 0 {
		return true
	}
	for _, o := range x.others {
		if d.sameBranch(o) && CompareVersions(v, o) >= 0 {
			return true
		}
	}
	return false
}

// Fixes returns the CVE ids that upgrading binary package bin from installed
// to candidate fixes: vulnerable before, fixed after. Uncertain data only
// leads to missing entries, never to a wrong claim.
func (d *DB) Fixes(bin, installed, candidate string) []string {
	src := d.source[bin]
	if src == "" {
		src = bin
	}
	var out []string
	for _, x := range d.fixes[src] {
		if !d.fixedIn(x, installed) && d.fixedIn(x, candidate) {
			if id := d.vulns[x.vuln]; strings.HasPrefix(id, "CVE-") {
				out = append(out, id)
			}
		}
	}
	return out
}

// Vulns is how many vulnerabilities the feed lists.
func (d *DB) Vulns() int { return len(d.vulns) }
