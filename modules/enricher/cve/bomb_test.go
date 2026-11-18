package cve

import (
	"strings"
	"testing"
)

// A gzip bomb of valid rows is refused instead of filling memory: only the
// compressed download is capped by the fetcher.
func TestParseEPSSRefusesBomb(t *testing.T) {
	if _, _, err := ParseEPSS(epssGz(t, "cve,epss,percentile", maxEPSSRows+10)); err == nil || !strings.Contains(err.Error(), "rows") {
		t.Fatalf("over the row cap: %v", err)
	}
	if _, _, err := ParseEPSS(epssGz(t, "cve,epss,percentile", 5000)); err != nil {
		t.Fatalf("a normal file: %v", err)
	}
}
