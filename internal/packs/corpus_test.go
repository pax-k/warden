package packs

import (
	"bufio"
	"compress/gzip"
	"context"
	"os"
	"testing"

	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// TestNucleiCorpus replays real scanner traffic (testdata/corpus, generated
// by `make corpus`) through the built-in and default HTTP rules: the scanner
// must be caught within its first few requests.
func TestNucleiCorpus(t *testing.T) {
	f, err := os.Open("../../testdata/corpus/nuclei-nginx.log.gz")
	if os.IsNotExist(err) {
		t.Skip("no corpus; run make corpus")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	http, err := LoadAny("../../rules/http.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var dets []module.Detector
	for _, p := range append(Builtin(), http) {
		ds, err := fixtureDetectors(p)
		if err != nil {
			t.Fatal(err)
		}
		dets = append(dets, ds...)
	}
	parsers, err := FixtureParsers(context.Background(), clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	firstBlock, n := -1, 0
	fired := map[string]int{}
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		rec := model.RawRecord{Tag: "nginx", Line: sc.Text()}
		for _, ps := range parsers {
			if !ps.Accepts(&rec) {
				continue
			}
			evs, _ := ps.Parse(&rec)
			for i := range evs {
				for _, d := range dets {
					for _, s := range d.Observe(&evs[i]) {
						fired[s.RuleID]++
						if len(s.Proposes) > 0 && firstBlock < 0 {
							firstBlock = n
						}
					}
				}
			}
		}
		n++
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d requests; first block proposal at request %d; signals %v", n, firstBlock+1, fired)
	if n < 1000 {
		t.Fatalf("corpus too small: %d requests", n)
	}
	if firstBlock < 0 || firstBlock >= 5 {
		t.Fatalf("scanner not caught within its first 5 requests (first block at %d)", firstBlock+1)
	}
	if fired["http-path-probe"] == 0 || fired["http-404-flood"] == 0 {
		t.Fatalf("expected path-probe and 404-flood signals, got %v", fired)
	}
}
