//go:build ignore

// gen.go writes snapshot.json.gz from the pinned cdncheck release (Ref in
// cdncheck.go). Run `go generate ./modules/enricher/cdncheck` after bumping
// Ref, and review the size and provider changes it prints.
package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"time"

	"github.com/pax-k/warden/modules/enricher/cdncheck"
)

func main() {
	resp, err := http.Get(cdncheck.DefaultURL)
	if err != nil {
		fail(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fail(fmt.Errorf("%s: %s", cdncheck.DefaultURL, resp.Status))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		fail(err)
	}
	snap, err := cdncheck.ParseUpstream(body)
	if err != nil {
		fail(err)
	}
	snap.Ref, snap.Fetched = cdncheck.Ref, time.Now().UTC().Truncate(24*time.Hour)
	for _, k := range cdncheck.Kinds {
		var names []string
		n := 0
		for p, cidrs := range snap.Kinds[k] {
			names = append(names, p)
			sort.Strings(cidrs)
			n += len(cidrs)
		}
		sort.Strings(names)
		fmt.Printf("%-5s %6d prefixes  %v\n", k, n, names)
	}
	js, err := json.Marshal(snap)
	if err != nil {
		fail(err)
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	zw.Write(js)
	zw.Close()
	if err := os.WriteFile("snapshot.json.gz", buf.Bytes(), 0o644); err != nil {
		fail(err)
	}
	fmt.Printf("wrote snapshot.json.gz (%d bytes)\n", buf.Len())
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "gen:", err)
	os.Exit(1)
}
