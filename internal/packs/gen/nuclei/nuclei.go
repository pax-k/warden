// Package nuclei turns the HTTP CVE templates of a nuclei-templates release
// (ProjectDiscovery, MIT) into a warden path-probe pack with CVE labels. It
// is an offline generator for maintainers and operators, not a runtime
// engine: it reads template files and never runs them.
package nuclei

import (
	"bufio"
	"compress/gzip"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// PackID is the id of the generated pack.
const PackID = "nuclei-cves"

// Options say what to read.
type Options struct {
	Dir     string   // a nuclei-templates checkout or release archive, unpacked
	Release string   // its tag, e.g. "v10.5.1" (becomes the pack version)
	Benign  []string // access logs (.log or .log.gz) of benign traffic; matching paths are dropped
}

// Stats say what was kept and why the rest was dropped.
type Stats struct {
	Templates  int // HTTP CVE templates read
	NoPath     int // templates without a literal path
	Paths      int // distinct candidate paths
	TooGeneric int // dropped: short, one segment, or a common application path
	Payload    int // dropped: a payload many templates share (/etc/passwd, OAST hosts), not software
	Benign     int // dropped: seen in benign traffic
	Kept       int // patterns in the pack
	KEV        int // patterns from templates tagged kev (weight 3)
	CVEs       int // distinct CVE ids covered
}

type template struct {
	ID   string `yaml:"id"`
	Info struct {
		Tags           any `yaml:"tags"`
		Classification struct {
			CVE any `yaml:"cve-id"`
		} `yaml:"classification"`
	} `yaml:"info"`
	HTTP     []request `yaml:"http"`
	Requests []request `yaml:"requests"` // older templates
}

type request struct {
	Path []string `yaml:"path"`
	Raw  []string `yaml:"raw"`
}

type entry struct {
	path string
	cves map[string]bool
	refs map[string]bool
	kev  bool
}

// Version turns a release tag into a pack version: v10.5.1 -> 100501.
func Version(release string) (int, error) {
	parts := strings.Split(strings.TrimPrefix(release, "v"), ".")
	if len(parts) != 3 {
		return 0, fmt.Errorf("release %q is not vMAJOR.MINOR.PATCH", release)
	}
	v := 0
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 99 {
			return 0, fmt.Errorf("release %q is not vMAJOR.MINOR.PATCH (parts 0-99)", release)
		}
		v = v*100 + n
	}
	return v, nil
}

// checksums reads templates-checksum.txt ("path:sha1" per line).
func checksums(dir string) (map[string]string, error) {
	f, err := os.Open(filepath.Join(dir, "templates-checksum.txt"))
	if err != nil {
		return nil, fmt.Errorf("templates-checksum.txt: %w (is this a nuclei-templates release?)", err)
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if p, sum, ok := strings.Cut(sc.Text(), ":"); ok {
			out[p] = sum
		}
	}
	return out, sc.Err()
}

func list(v any) []string {
	switch t := v.(type) {
	case string:
		var out []string
		for _, s := range strings.Split(t, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []any:
		var out []string
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	}
	return nil
}

var (
	cveRE   = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	plainRE = regexp.MustCompile(`^(/[a-z][a-z0-9_-]+){2,}\.(php|jsp|do|action|cgi|aspx)$`)
)

// pathOf returns the literal path of a request line or a "{{BaseURL}}/..."
// path: lowercased, cut at the first other template variable or query.
func pathOf(s string) string {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(s, "{{BaseURL}}"):
		s = strings.TrimPrefix(s, "{{BaseURL}}")
	case strings.HasPrefix(s, "{{RootURL}}"):
		s = strings.TrimPrefix(s, "{{RootURL}}")
	default:
		return ""
	}
	for _, cut := range []string{"{{", "?", "#", " "} {
		if i := strings.Index(s, cut); i >= 0 {
			s = s[:i]
		}
	}
	return strings.ToLower(s)
}

// rawPath takes the path from the first line of a raw request.
func rawPath(raw string) string {
	line, _, _ := strings.Cut(strings.TrimLeft(raw, "\n\r\t "), "\n")
	f := strings.Fields(line)
	if len(f) < 2 || !strings.HasPrefix(f[1], "/") {
		return ""
	}
	return pathOf("{{BaseURL}}" + f[1])
}

// Paths that belong to ordinary applications: a probe for them says little.
var denylist = map[string]bool{
	"/": true, "/login": true, "/admin": true, "/api": true, "/graphql": true, "/index.php": true,
	"/wp-login.php": true, "/xmlrpc.php": true, "/wp-admin/": true, "/wp-admin/admin-ajax.php": true,
	"/wp-admin/admin-post.php": true, "/wp-json/": true, "/wp-json/wp/v2/": true, "/wp-content/": true,
	"/wp-content/plugins/": true, "/wp-content/themes/": true, "/wp-includes/": true, "/admin/": true,
	"/api/v1/": true, "/api/v2/": true, "/login.php": true, "/user/login": true, "/console/": true,
}

// Common single files every kind of site serves.
var commonFiles = map[string]bool{
	"index.html": true, "index.htm": true, "index.jsp": true, "index.asp": true, "default.aspx": true,
	"default.asp": true, "robots.txt": true, "favicon.ico": true, "sitemap.xml": true, "crossdomain.xml": true,
	"readme.html": true, "readme.txt": true, "license.txt": true, "home.html": true, "main.html": true,
}

// payloadRE marks paths that carry an attack payload many templates share
// rather than naming software: the built-in traversal patterns cover these.
var payloadRE = regexp.MustCompile(`etc/passwd|win\.ini|boot\.ini|interact\.sh|oast\.|\{\{|^/+\.\.|^/+%2e`)

func tooGeneric(p string) bool {
	if !strings.HasPrefix(p, "/") || len(p) < 8 || denylist[p] || denylist[strings.TrimSuffix(p, "/")+"/"] {
		return true
	}
	segs := 0
	for _, s := range strings.Split(p, "/") {
		if s != "" {
			segs++
		}
	}
	last := p[strings.LastIndex(strings.TrimSuffix(p, "/"), "/")+1:]
	if segs < 2 && commonFiles[last] {
		return true
	}
	return segs < 2 && !strings.Contains(last, ".")
}

// benignPaths reads request paths and URIs (lowercased) from access logs.
func benignPaths(files []string) ([]string, error) {
	var out []string
	for _, name := range files {
		f, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		var r io.Reader = f
		if strings.HasSuffix(name, ".gz") {
			zr, err := gzip.NewReader(f)
			if err != nil {
				f.Close()
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			r = zr
		}
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			// combined log format: ... "METHOD URI PROTO" ...
			_, rest, ok := strings.Cut(sc.Text(), `"`)
			if !ok {
				continue
			}
			req, _, _ := strings.Cut(rest, `"`)
			f := strings.Fields(req)
			if len(f) < 2 {
				continue
			}
			uri := strings.ToLower(f[1])
			out = append(out, uri)
			if p, err := url.PathUnescape(strings.SplitN(uri, "?", 2)[0]); err == nil {
				out = append(out, p)
			}
		}
		f.Close()
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	return out, nil
}

// Generate reads every HTTP CVE template (checked against the release's
// checksums) and returns the pack YAML.
func Generate(o Options) ([]byte, Stats, error) {
	var st Stats
	version, err := Version(o.Release)
	if err != nil {
		return nil, st, err
	}
	sums, err := checksums(o.Dir)
	if err != nil {
		return nil, st, err
	}
	benign, err := benignPaths(o.Benign)
	if err != nil {
		return nil, st, err
	}
	entries := map[string]*entry{}
	root := filepath.Join(o.Dir, "http", "cves")
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yaml") {
			return err
		}
		rel, _ := filepath.Rel(o.Dir, p)
		rel = filepath.ToSlash(rel)
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha1.Sum(b)
		if want, ok := sums[rel]; !ok || want != hex.EncodeToString(sum[:]) {
			return fmt.Errorf("%s: checksum does not match templates-checksum.txt", rel)
		}
		var t template
		if err := yaml.Unmarshal(b, &t); err != nil {
			return nil // not every file in the tree is a template we can read
		}
		var cves []string
		for _, c := range list(t.Info.Classification.CVE) {
			if c = strings.ToUpper(c); cveRE.MatchString(c) {
				cves = append(cves, c)
			}
		}
		if len(cves) == 0 {
			return nil
		}
		st.Templates++
		kev := false
		for _, tag := range list(t.Info.Tags) {
			if tag == "kev" {
				kev = true
			}
		}
		var paths []string
		for _, r := range append(t.HTTP, t.Requests...) {
			for _, x := range r.Path {
				paths = append(paths, pathOf(x))
			}
			for _, x := range r.Raw {
				paths = append(paths, rawPath(x))
			}
		}
		found := false
		for _, p := range paths {
			if p == "" {
				continue
			}
			found = true
			e := entries[p]
			if e == nil {
				e = &entry{path: p, cves: map[string]bool{}, refs: map[string]bool{}}
				entries[p] = e
			}
			for _, c := range cves {
				e.cves[c] = true
			}
			e.refs[t.ID] = true
			e.kev = e.kev || kev
		}
		if !found {
			st.NoPath++
		}
		return nil
	})
	if err != nil {
		return nil, st, err
	}
	if st.Templates == 0 {
		return nil, st, errors.New("no HTTP CVE templates found under http/cves")
	}
	st.Paths = len(entries)
	var kept []*entry
	allCVE := map[string]bool{}
	for _, e := range entries {
		if tooGeneric(e.path) {
			st.TooGeneric++
			continue
		}
		if payloadRE.MatchString(e.path) || len(e.cves) > 3 {
			st.Payload++
			continue
		}
		hit := false
		for _, b := range benign {
			if strings.Contains(b, e.path) {
				hit = true
				break
			}
		}
		if hit {
			st.Benign++
			continue
		}
		kept = append(kept, e)
		for c := range e.cves {
			allCVE[c] = true
		}
		if e.kev {
			st.KEV++
		}
	}
	st.Kept, st.CVEs = len(kept), len(allCVE)
	sort.Slice(kept, func(i, j int) bool { return kept[i].path < kept[j].path })
	return render(kept, o.Release, version), st, nil
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func quote(s string) string { return strconv.Quote(s) }

func render(kept []*entry, release string, version int) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, `# Generated by `+"`warden packs gen nuclei`"+` from nuclei-templates %s
# (https://github.com/projectdiscovery/nuclei-templates, MIT licence,
# Copyright (c) ProjectDiscovery, Inc.). Do not edit; regenerate.
#
# Each pattern is the literal path of one or more HTTP CVE templates. A probe
# scores like any path probe (weight 2, 3 for templates tagged kev), and a
# probe answered 2xx raises %s-cve-probe-answered (critical).
pack:
  id: %s
  version: %d
  description: Paths probed by %d Nuclei CVE templates (nuclei-templates %s)
  references:
    - https://github.com/projectdiscovery/nuclei-templates/releases/tag/%s
  mode: monitor

pathprobe:
`, release, PackID, PackID, version, len(kept), release, release)
	for _, e := range kept {
		w := 2
		if e.kev {
			w = 3
		}
		cves := keys(e.cves)
		for i := range cves {
			cves[i] = quote(cves[i])
		}
		refs := keys(e.refs)
		for i := range refs {
			refs[i] = quote(refs[i])
		}
		fmt.Fprintf(&b, "  - { contains: %s, weight: %d, cve: [%s], ref: [%s] }\n", quote(e.path), w, strings.Join(cves, ", "), strings.Join(refs, ", "))
	}
	b.WriteString(tests(kept))
	return []byte(b.String())
}

// tests writes fixtures from the first patterns: two unanswered weight-2
// probes fire the path probe; one answered probe fires the answered rule; an
// ordinary page fires nothing.
func tests(kept []*entry) string {
	// Readable application paths make readable samples.
	var w2 []*entry
	for _, e := range kept {
		if !e.kev && plainRE.MatchString(e.path) {
			w2 = append(w2, e)
		}
	}
	if len(w2) < 3 {
		return ""
	}
	line := func(ip, path, status string, sec int) string {
		return fmt.Sprintf(`      %s - - [18/Nov/2026:10:00:%02d +0000] "GET %s HTTP/1.1" %s 153 "-" "Mozilla/5.0"`+"\n", ip, sec, path, status)
	}
	var b strings.Builder
	b.WriteString("\ntests:\n")
	b.WriteString("  - name: two probes for CVE paths, not answered\n    log_type: nginx\n    log: |\n")
	b.WriteString(line("198.51.100.70", w2[0].path, "404", 1))
	b.WriteString(line("198.51.100.70", w2[1].path, "404", 2))
	fmt.Fprintf(&b, "    expect:\n      rules: { %s-path-probe: 1 }\n      incidents: 1\n", PackID)
	b.WriteString("  - name: a CVE path answered 200\n    log_type: nginx\n    log: |\n")
	b.WriteString(line("198.51.100.71", w2[2].path, "200", 3))
	fmt.Fprintf(&b, "    expect:\n      rules: { %s-cve-probe-answered: 1 }\n      incidents: 1\n", PackID)
	b.WriteString("  - name: an ordinary page\n    log_type: nginx\n    log: |\n")
	b.WriteString(line("192.0.2.70", "/2026/11/hello-world/", "200", 4))
	b.WriteString("    expect:\n      rules: {}\n      incidents: 0\n")
	return b.String()
}
