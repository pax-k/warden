//go:build ignore

// corpustool sends traffic for `make corpus` (scripts/corpus.sh). It is a
// maintainer tool, not part of warden.
//
//	go run scripts/corpustool.go crs -tests DIR -kind attack|benign -target 127.0.0.1:8080
//	go run scripts/corpustool.go crawl -start http://127.0.0.1:8081/ -max 400
//
// crs replays the OWASP CRS regression tests (go-ftw YAML, Apache-2.0)
// byte for byte over raw TCP. A stage whose output expects CRS rule ids is an
// attack; a stage that expects none (only no_expect_ids or a status) is a
// near miss that a WAF must let through. crawl fetches a site's pages and
// assets breadth first, the way a browser or a search crawler would.
package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: corpustool crs|crawl [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "crs":
		err = crs(os.Args[2:])
	case "crawl":
		err = crawl(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "corpustool:", err)
		os.Exit(1)
	}
}

type ftwFile struct {
	RuleID int `yaml:"rule_id"`
	Tests  []struct {
		TestID int `yaml:"test_id"`
		Stages []struct {
			Input struct {
				Method              string            `yaml:"method"`
				URI                 string            `yaml:"uri"`
				Version             string            `yaml:"version"`
				Headers             map[string]string `yaml:"headers"`
				Data                string            `yaml:"data"`
				EncodedRequest      string            `yaml:"encoded_request"`
				AutocompleteHeaders *bool             `yaml:"autocomplete_headers"`
			} `yaml:"input"`
			Output struct {
				Log struct {
					ExpectIDs []int `yaml:"expect_ids"`
				} `yaml:"log"`
			} `yaml:"output"`
		} `yaml:"stages"`
	} `yaml:"tests"`
}

func crs(args []string) error {
	fl := flag.NewFlagSet("crs", flag.ExitOnError)
	dir := fl.String("tests", "", "CRS tests/regression/tests directory")
	kind := fl.String("kind", "attack", "attack (stages expecting rule ids) or benign (stages expecting none)")
	target := fl.String("target", "127.0.0.1:80", "host:port to send to")
	fl.Parse(args)
	if *kind != "attack" && *kind != "benign" {
		return fmt.Errorf("-kind must be attack or benign")
	}
	var files []string
	err := filepath.WalkDir(*dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".yaml") {
			files = append(files, p)
		}
		return err
	})
	if err != nil {
		return err
	}
	sort.Strings(files)
	sent, failed := 0, 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		var ff ftwFile
		if err := yaml.Unmarshal(b, &ff); err != nil {
			fmt.Fprintf(os.Stderr, "skip %s: %v\n", f, err)
			continue
		}
		for _, t := range ff.Tests {
			for _, st := range t.Stages {
				attack := len(st.Output.Log.ExpectIDs) > 0
				if attack != (*kind == "attack") {
					continue
				}
				raw, err := rawRequest(st.Input.Method, st.Input.URI, st.Input.Version, st.Input.Headers, st.Input.Data, st.Input.EncodedRequest, st.Input.AutocompleteHeaders)
				if err != nil {
					fmt.Fprintf(os.Stderr, "skip %s test %d: %v\n", f, t.TestID, err)
					continue
				}
				if send(*target, raw) != nil {
					failed++
				}
				sent++
			}
		}
	}
	fmt.Fprintf(os.Stderr, "crs %s: sent %d requests (%d without a response)\n", *kind, sent, failed)
	return nil
}

func rawRequest(method, uri, version string, headers map[string]string, data, encoded string, autocomplete *bool) ([]byte, error) {
	if encoded != "" {
		return base64.StdEncoding.DecodeString(encoded)
	}
	if method == "" {
		method = "GET"
	}
	if uri == "" {
		uri = "/"
	}
	if version == "" {
		version = "HTTP/1.1"
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s %s\r\n", method, uri, version)
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	has := map[string]bool{}
	for _, k := range keys {
		fmt.Fprintf(&b, "%s: %s\r\n", k, headers[k])
		has[strings.ToLower(k)] = true
	}
	if autocomplete == nil || *autocomplete {
		if data != "" && !has["content-length"] && !has["transfer-encoding"] {
			fmt.Fprintf(&b, "Content-Length: %d\r\n", len(data))
		}
		if !has["connection"] {
			b.WriteString("Connection: close\r\n")
		}
	}
	b.WriteString("\r\n")
	b.WriteString(data)
	return b.Bytes(), nil
}

func send(target string, raw []byte) error {
	c, err := net.DialTimeout("tcp", target, 2*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(raw); err != nil {
		return err
	}
	if cw, ok := c.(*net.TCPConn); ok {
		cw.CloseWrite()
	}
	_, err = bufio.NewReader(c).ReadString('\n') // the status line is enough
	io.Copy(io.Discard, c)
	return err
}

var linkRE = regexp.MustCompile(`(?i)(?:href|src)\s*=\s*["']([^"'#]+)|<loc>([^<]+)</loc>`)

func crawl(args []string) error {
	fl := flag.NewFlagSet("crawl", flag.ExitOnError)
	start := fl.String("start", "", "start URL; only this host is crawled")
	seeds := fl.String("seeds", "", "more comma-separated paths to start from")
	max := fl.Int("max", 400, "maximum number of requests")
	ua := fl.String("ua", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36", "User-Agent")
	fl.Parse(args)
	base, err := url.Parse(*start)
	if err != nil || base.Host == "" {
		return fmt.Errorf("-start must be an absolute URL")
	}
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	queue := []string{base.String()}
	for _, s := range strings.Split(*seeds, ",") {
		if s = strings.TrimSpace(s); s != "" {
			ref, err := url.Parse(s)
			if err != nil {
				return fmt.Errorf("seed %q: %w", s, err)
			}
			queue = append(queue, base.ResolveReference(ref).String())
		}
	}
	seen := map[string]bool{}
	codes := map[int]int{}
	n := 0
	for len(queue) > 0 && n < *max {
		u := queue[0]
		queue = queue[1:]
		if seen[u] {
			continue
		}
		seen[u] = true
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		req.Header.Set("User-Agent", *ua)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
		resp, err := client.Do(req)
		n++
		if err != nil {
			continue
		}
		codes[resp.StatusCode]++
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		next := []string{}
		if loc := resp.Header.Get("Location"); loc != "" {
			next = append(next, loc)
		}
		ct := resp.Header.Get("Content-Type")
		if strings.Contains(ct, "html") || strings.Contains(ct, "xml") {
			for _, m := range linkRE.FindAllStringSubmatch(string(body), -1) {
				next = append(next, m[1]+m[2])
			}
		}
		for _, l := range next {
			ref, err := url.Parse(strings.TrimSpace(l))
			if err != nil {
				continue
			}
			abs := base.ResolveReference(resp.Request.URL.ResolveReference(ref))
			if abs.Host != base.Host || (abs.Scheme != "http" && abs.Scheme != "https") {
				continue
			}
			abs.Fragment = ""
			if !seen[abs.String()] {
				queue = append(queue, abs.String())
			}
		}
	}
	keys := make([]int, 0, len(codes))
	for k := range codes {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, strconv.Itoa(k)+"×"+strconv.Itoa(codes[k]))
	}
	fmt.Fprintf(os.Stderr, "crawl: %d requests, status %s\n", n, strings.Join(parts, " "))
	return nil
}
