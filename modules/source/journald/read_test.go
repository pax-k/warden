package journald

import (
	"strings"
	"testing"
)

// A journal entry over maxEntry used to stop the scanner, and Wait then
// blocked forever on journalctl writing to a pipe nobody read. Now the entry
// is skipped and counted, and reading goes on.
func TestReadEntriesSkipsHugeEntry(t *testing.T) {
	huge := `{"MESSAGE":"` + strings.Repeat("A", 3*maxEntry) + `"}`
	in := `{"MESSAGE":"one"}` + "\n" + huge + "\n" + `{"MESSAGE":"two"}` + "\n" +
		strings.Repeat("B", maxEntry+10) + "\n" + `{"MESSAGE":"three"}` + "\n"
	var got []string
	skipped := 0
	err := readEntries(strings.NewReader(in), func(b []byte) { got = append(got, strings.TrimSpace(string(b))) }, func() { skipped++ })
	if err != nil {
		t.Fatal(err)
	}
	want := []string{`{"MESSAGE":"one"}`, `{"MESSAGE":"two"}`, `{"MESSAGE":"three"}`}
	if strings.Join(got, "|") != strings.Join(want, "|") || skipped != 2 {
		t.Fatalf("got %v, skipped %d", got, skipped)
	}
	// A line just under the limit, longer than the reader's buffer, is kept.
	mid := strings.Repeat("C", 200<<10)
	got = nil
	_ = readEntries(strings.NewReader(mid+"\n"), func(b []byte) { got = append(got, string(b)) }, func() { skipped++ })
	if len(got) != 1 || len(got[0]) != len(mid)+1 {
		t.Fatalf("long line not reassembled: %d lines", len(got))
	}
}
