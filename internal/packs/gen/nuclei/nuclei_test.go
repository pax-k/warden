package nuclei

import (
	"crypto/sha1"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pax-k/warden/internal/packs"
)

func write(t *testing.T, dir string, files map[string]string, tamper string) {
	t.Helper()
	var sums strings.Builder
	for name, body := range files {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(body), 0o644)
		sum := sha1.Sum([]byte(body))
		if name == tamper {
			sum[0] ^= 1
		}
		sums.WriteString(name + ":" + hex.EncodeToString(sum[:]) + "\n")
	}
	os.WriteFile(filepath.Join(dir, "templates-checksum.txt"), []byte(sums.String()), 0o644)
}

var templates = map[string]string{
	"http/cves/2099/CVE-2099-0001.yaml": `id: CVE-2099-0001
info:
  tags: cve,cve2099,acme,kev
  classification: {cve-id: CVE-2099-0001}
http:
  - path: ["{{BaseURL}}/vendor/acme/upload.php?x={{rand}}"]
`,
	"http/cves/2099/CVE-2099-0002.yaml": `id: CVE-2099-0002
info:
  tags: [cve, acme]
  classification: {cve-id: [cve-2099-0002]}
http:
  - raw:
      - |
        POST /vendor/acme/upload.php HTTP/1.1
        Host: {{Hostname}}
`,
	"http/cves/2099/CVE-2099-0003.yaml": `id: CVE-2099-0003
info:
  classification: {cve-id: CVE-2099-0003}
http:
  - path: ["{{BaseURL}}/login", "{{BaseURL}}/index.html", "{{BaseURL}}/foo/../../etc/passwd", "{{BaseURL}}/blog/2026/hello/"]
`,
	"http/cves/2099/CVE-2099-0004.yaml": `id: CVE-2099-0004
info:
  classification: {cve-id: CVE-2099-0004}
http:
  - path: ["{{BaseURL}}/cgi-bin/acme-admin.cgi", "{{BaseURL}}/plugins/widgets/acme.jsp", "{{BaseURL}}/tools/acme/report.do", "{{BaseURL}}/tools/acme/export.do"]
`,
}

func TestGenerate(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, templates, "")
	benign := filepath.Join(dir, "benign.log")
	os.WriteFile(benign, []byte(`192.0.2.1 - - [18/Nov/2026:10:00:00 +0000] "GET /blog/2026/hello/ HTTP/1.1" 200 1 "-" "Mozilla/5.0"`+"\n"), 0o644)
	b, st, err := Generate(Options{Dir: dir, Release: "v10.5.1", Benign: []string{benign}})
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	// Two templates share the upload path: merged, kev weight 3, both CVEs.
	if !strings.Contains(out, `{ contains: "/vendor/acme/upload.php", weight: 3, cve: ["CVE-2099-0001", "CVE-2099-0002"], ref: ["CVE-2099-0001", "CVE-2099-0002"] }`) {
		t.Fatalf("merged pattern missing:\n%s", out)
	}
	for _, gone := range []string{`"/login"`, `"/index.html"`, "etc/passwd", "/blog/2026/hello/"} {
		if strings.Contains(out, "contains: "+gone) || strings.Contains(out, gone+"\"") && gone == "etc/passwd" {
			t.Errorf("%s should have been dropped", gone)
		}
	}
	if st.Templates != 4 || st.Kept != 5 || st.KEV != 1 || st.Benign != 1 || st.Payload != 1 || st.TooGeneric != 2 {
		t.Fatalf("stats: %+v", st)
	}
	p, err := packs.Parse(b, "gen", false)
	if err != nil {
		t.Fatal(err)
	}
	if p.Meta.ID != PackID || p.Meta.Version != 100501 || p.Meta.Mode != "monitor" || len(p.Tests) != 3 {
		t.Fatalf("pack: %+v tests %d", p.Meta, len(p.Tests))
	}

	// A file that does not match its checksum stops the generator.
	bad := t.TempDir()
	write(t, bad, templates, "http/cves/2099/CVE-2099-0002.yaml")
	if _, _, err := Generate(Options{Dir: bad, Release: "v10.5.1"}); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("tampered template: %v", err)
	}
	if _, err := Version("10.5"); err == nil {
		t.Fatal("bad release accepted")
	}
}
