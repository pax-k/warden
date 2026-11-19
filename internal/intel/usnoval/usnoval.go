// Package usnoval reads Canonical's per-release Ubuntu Security Notice OVAL
// file (com.ubuntu.<codename>.usn.oval.xml.bz2) and says which CVEs a
// package update fixes, like internal/intel/debsecan does for Debian. Pure
// Go, no network: `warden intel update` downloads the file, Parse keeps only
// what the updates auditor needs, and Load reads that compact copy back.
//
// Data: Canonical Ltd, CC BY-SA 4.0
// (https://security-metadata.canonical.com/oval/LICENSE).
package usnoval

import (
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/pax-k/warden/internal/intel/debsecan"
)

// URL is the USN OVAL file for an Ubuntu release codename (noble, jammy, …).
func URL(codename string) string {
	return "https://security-metadata.canonical.com/oval/com.ubuntu." + codename + ".usn.oval.xml.bz2"
}

// Bounds on what one file may make Parse allocate. The real noble file is
// 50 MB of XML with about 1,600 notices.
const (
	maxXMLBytes    = 512 << 20
	maxDefinitions = 100_000
	maxValues      = 2_000_000 // package names, versions and CVE ids in all
)

// minNotices is the fewest notices with fixes a real file has; fewer means
// the format changed or the download is not the file. Tests lower it.
var minNotices = 100

// Fix is one notice's fixed version of a binary package and the CVEs that
// version fixes.
type Fix struct {
	Version string   `json:"v"`
	CVEs    []string `json:"c"`
}

// DB is one release's fixes, by binary package name.
type DB struct {
	Fixes map[string][]Fix `json:"fixes"`
}

// CVEs is how many distinct CVEs the file names.
func (d *DB) CVEs() int {
	seen := map[string]bool{}
	for _, fs := range d.Fixes {
		for _, f := range fs {
			for _, c := range f.CVEs {
				seen[c] = true
			}
		}
	}
	return len(seen)
}

// FixesFor returns the CVE ids that upgrading binary package bin from
// installed to candidate fixes: vulnerable before (installed is older than
// the fixed version), fixed after. Data it cannot read only leads to missing
// entries, never to a wrong claim.
func (d *DB) FixesFor(bin, installed, candidate string) []string {
	if d == nil {
		return nil
	}
	var out []string
	for _, f := range d.Fixes[bin] {
		if debsecan.CompareVersions(installed, f.Version) < 0 && debsecan.CompareVersions(candidate, f.Version) >= 0 {
			out = append(out, f.CVEs...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Parse reads the bzip2-compressed OVAL file and returns its fixes. Only
// patch definitions whose tests compare a binary package's version with
// "less than" a fixed version are used; the rest (kernel name patterns,
// inventory checks) are skipped.
func Parse(raw []byte) (*DB, error) {
	lr := &io.LimitedReader{R: bzip2.NewReader(bytes.NewReader(raw)), N: maxXMLBytes + 1}
	p := parser{tests: map[string]test{}, objects: map[string]string{}, states: map[string]string{}, vars: map[string][]string{}}
	if err := p.read(xml.NewDecoder(lr)); err != nil {
		if lr.N <= 0 {
			return nil, fmt.Errorf("usn oval: more than %d MiB of XML; refusing", maxXMLBytes>>20)
		}
		return nil, fmt.Errorf("usn oval: %w", err)
	}
	if lr.N <= 0 {
		return nil, fmt.Errorf("usn oval: more than %d MiB of XML; refusing", maxXMLBytes>>20)
	}
	db := &DB{Fixes: map[string][]Fix{}}
	notices := 0
	for _, d := range p.defs {
		used := false
		for _, ref := range d.tests {
			t, ok := p.tests[ref]
			if !ok {
				continue
			}
			v := p.states[t.state]
			names := p.vars[p.objects[t.object]]
			if v == "" || len(names) == 0 {
				continue
			}
			for _, n := range names {
				db.Fixes[n] = append(db.Fixes[n], Fix{Version: v, CVEs: d.cves})
			}
			used = true
		}
		if used {
			notices++
		}
	}
	if notices < minNotices {
		return nil, fmt.Errorf("usn oval: %d notices with fixes; the format may have changed", notices)
	}
	return db, nil
}

// Store is the compact form `warden intel update` keeps (gzip JSON).
func (d *DB) Store() ([]byte, error) {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if err := json.NewEncoder(zw).Encode(d); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Load reads what Store wrote.
func Load(stored []byte) (*DB, error) {
	zr, err := gzip.NewReader(bytes.NewReader(stored))
	if err != nil {
		return nil, fmt.Errorf("usn oval copy: %w", err)
	}
	var db DB
	if err := json.NewDecoder(io.LimitReader(zr, maxXMLBytes)).Decode(&db); err != nil {
		return nil, fmt.Errorf("usn oval copy: %w", err)
	}
	if db.Fixes == nil {
		return nil, errors.New("usn oval copy: no fixes")
	}
	return &db, nil
}

type definition struct {
	cves  []string
	tests []string // test ids its criteria name
}

type test struct{ object, state string }

// parser collects the four OVAL sections it needs, by id. Definitions come
// first in the file and refer to tests, objects, states and variables
// further down, so everything is joined after the whole file is read.
type parser struct {
	defs    []definition
	tests   map[string]test
	objects map[string]string   // object id -> variable id
	states  map[string]string   // state id -> fixed version ("less than" evr only)
	vars    map[string][]string // variable id -> binary package names
	ndefs   int
	values  int
}

func attr(se xml.StartElement, name string) string {
	for _, a := range se.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func (p *parser) read(dec *xml.Decoder) error {
	var (
		def       *definition // inside a patch definition
		cve       bool        // inside <cve>
		curTest   string
		curObject string
		curState  string
		evrLess   bool
		curVar    string
		inValue   bool
		text      strings.Builder
	)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "definition":
				if p.ndefs++; p.ndefs > maxDefinitions {
					return fmt.Errorf("more than %d definitions", maxDefinitions)
				}
				if attr(t, "class") == "patch" {
					def = &definition{}
				}
			case "cve":
				cve, text = def != nil, strings.Builder{}
			case "criterion":
				if def != nil {
					if ref := attr(t, "test_ref"); ref != "" {
						def.tests = append(def.tests, ref)
					}
				}
			case "dpkginfo_test":
				curTest = attr(t, "id")
			case "object":
				if curTest != "" {
					tt := p.tests[curTest]
					tt.object = attr(t, "object_ref")
					p.tests[curTest] = tt
				}
			case "state":
				if curTest != "" {
					tt := p.tests[curTest]
					tt.state = attr(t, "state_ref")
					p.tests[curTest] = tt
				}
			case "dpkginfo_object":
				curObject = attr(t, "id")
			case "name":
				if curObject != "" {
					p.objects[curObject] = attr(t, "var_ref")
				}
			case "dpkginfo_state":
				curState = attr(t, "id")
			case "evr":
				evrLess, text = curState != "" && attr(t, "operation") == "less than", strings.Builder{}
			case "constant_variable":
				curVar = attr(t, "id")
			case "value":
				inValue, text = curVar != "", strings.Builder{}
			}
		case xml.CharData:
			if cve || evrLess || inValue {
				if text.Len()+len(t) > 256 {
					return errors.New("a value longer than 256 bytes")
				}
				text.Write(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "definition":
				if def != nil && len(def.cves) > 0 && len(def.tests) > 0 {
					p.defs = append(p.defs, *def)
				}
				def = nil
			case "cve":
				if cve {
					if id := strings.TrimSpace(text.String()); strings.HasPrefix(id, "CVE-") && !slices.Contains(def.cves, id) {
						def.cves = append(def.cves, id)
						p.values++
					}
				}
				cve = false
			case "dpkginfo_test":
				curTest = ""
			case "dpkginfo_object":
				curObject = ""
			case "dpkginfo_state":
				curState = ""
			case "evr":
				if evrLess {
					if v := strings.TrimSpace(text.String()); v != "" {
						p.states[curState] = v
						p.values++
					}
				}
				evrLess = false
			case "constant_variable":
				curVar = ""
			case "value":
				if inValue {
					if v := strings.TrimSpace(text.String()); v != "" {
						p.vars[curVar] = append(p.vars[curVar], v)
						p.values++
					}
				}
				inValue = false
			}
			if p.values > maxValues {
				return fmt.Errorf("more than %d values", maxValues)
			}
		}
	}
}
