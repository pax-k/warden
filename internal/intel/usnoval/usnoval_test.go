package usnoval

import (
	"bytes"
	"compress/bzip2"
	"encoding/xml"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
)

// fixture is testdata/noble-usn.xml.bz2: the readable .xml next to it,
// compressed with bzip2 (the standard library cannot write bzip2).
func fixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/noble-usn.xml.bz2")
	if err != nil {
		t.Fatal(err)
	}
	xmlSrc, err := os.ReadFile("testdata/noble-usn.xml")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(bzip2.NewReader(bytes.NewReader(b))); !bytes.Equal(got, xmlSrc) {
		t.Fatal("testdata/noble-usn.xml.bz2 is stale: run `bzip2 -kf testdata/noble-usn.xml`")
	}
	return b
}

func TestParse(t *testing.T) {
	defer func(n int) { minNotices = n }(minNotices)
	minNotices = 2
	db, err := Parse(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if db.CVEs() != 4 {
		t.Fatalf("CVEs = %d, want 4 (the kernel's name-pattern test and non-CVE ids are skipped)", db.CVEs())
	}
	if _, ok := db.Fixes["linux-image-generic"]; ok {
		t.Fatal("a 'greater than' state was read as a fix")
	}
	tests := []struct {
		bin, installed, candidate string
		want                      []string
	}{
		{"openssl", "3.0.13-0ubuntu3", "3.0.13-0ubuntu3.4", []string{"CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0004"}},
		{"libssl3t64", "3.0.13-0ubuntu3", "3.0.13-0ubuntu3.1", []string{"CVE-2024-0001", "CVE-2024-0002"}},
		{"libssl3t64", "3.0.13-0ubuntu3.1", "3.0.13-0ubuntu3.4", []string{"CVE-2024-0004"}},
		{"openssl", "3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.5", nil}, // already fixed
		{"openssl", "3.0.13-0ubuntu2", "3.0.13-0ubuntu3", nil},     // candidate not fixed yet
		{"curl", "8.5.0-2ubuntu10", "8.5.0-2ubuntu10.6", []string{"CVE-2024-0003"}},
		{"unknown-pkg", "1", "2", nil},
	}
	for _, tt := range tests {
		got := db.FixesFor(tt.bin, tt.installed, tt.candidate)
		if !slices.Equal(got, tt.want) {
			t.Errorf("FixesFor(%s, %s, %s) = %v, want %v", tt.bin, tt.installed, tt.candidate, got, tt.want)
		}
	}

	// The stored copy answers the same.
	st, err := db.Store()
	if err != nil {
		t.Fatal(err)
	}
	back, err := Load(st)
	if err != nil {
		t.Fatal(err)
	}
	if got := back.FixesFor("openssl", "3.0.13-0ubuntu3", "3.0.13-0ubuntu3.4"); len(got) != 3 {
		t.Fatalf("after Store/Load: %v", got)
	}
	var nilDB *DB
	if nilDB.FixesFor("openssl", "1", "2") != nil {
		t.Fatal("nil DB answered")
	}
}

func TestParseRefuses(t *testing.T) {
	good := fixture(t)
	tests := []struct {
		name string
		raw  []byte
		want string
	}{
		{"too few notices for a real file", good, "notices with fixes"},
		{"not bzip2", []byte("<html>maintenance</html>"), "usn oval"},
		{"truncated", good[:len(good)/2], "usn oval"},
		{"empty", nil, "usn oval"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Parse(tt.raw); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want one containing %q", err, tt.want)
			}
		})
	}
	if _, err := Load([]byte("not gzip")); err == nil {
		t.Fatal("Load accepted garbage")
	}
}

// Hostile XML (the download is checked, but the parser bounds itself too).
func TestReadBounds(t *testing.T) {
	long := `<definitions><definition class="patch"><metadata><advisory><cve>CVE-` + strings.Repeat("9", 300) + `</cve></advisory></metadata></definition></definitions>`
	p := parser{tests: map[string]test{}, objects: map[string]string{}, states: map[string]string{}, vars: map[string][]string{}}
	if err := p.read(xmlDecoder(long)); err == nil || !strings.Contains(err.Error(), "256 bytes") {
		t.Fatalf("long value: %v", err)
	}
	var b strings.Builder
	b.WriteString("<definitions>")
	for range maxDefinitions + 1 {
		b.WriteString(`<definition class="inventory"/>`)
	}
	b.WriteString("</definitions>")
	p = parser{tests: map[string]test{}, objects: map[string]string{}, states: map[string]string{}, vars: map[string][]string{}}
	if err := p.read(xmlDecoder(b.String())); err == nil || !strings.Contains(err.Error(), "definitions") {
		t.Fatalf("definition flood: %v", err)
	}
}

func xmlDecoder(s string) *xml.Decoder { return xml.NewDecoder(strings.NewReader(s)) }
