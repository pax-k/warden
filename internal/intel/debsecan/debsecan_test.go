package debsecan

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	for _, tt := range []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0", "1.1", -1},
		{"1.10", "1.9", 1},
		{"1.0~rc1", "1.0", -1}, // ~ sorts before the end
		{"1.0~rc1", "1.0~rc2", -1},
		{"1:1.0", "2.0", 1}, // epoch wins
		{"1.0-1", "1.0-2", -1},
		{"1.0-1", "1.0-1+b1", -1},
		{"3.0.11-1~deb12u1", "3.0.13-1~deb12u1", -1},
		{"3.0.13-1~deb12u1", "3.0.13-1", -1},
		{"2.36-9+deb12u4", "2.36-9+deb12u10", -1},
		{"1.0a", "1.0", 1},
		{"1.0+", "1.0a", 1}, // non-letters sort after letters
		{"0:1.0", "1.0", 0},
		{"1.01", "1.1", 0},
	} {
		if got := CompareVersions(tt.a, tt.b); got != tt.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
		if got := CompareVersions(tt.b, tt.a); got != -tt.want {
			t.Errorf("Compare(%q, %q) = %d, want %d (antisymmetry)", tt.b, tt.a, got, -tt.want)
		}
	}
}

func feed(t *testing.T) []byte {
	var b strings.Builder
	b.WriteString("VERSION 1\n")
	for i := 0; i < 1200; i++ {
		if i == 0 {
			b.WriteString("CVE-2024-0001,,openssl bug\n")
			continue
		}
		if i == 1 {
			b.WriteString("CVE-2024-0002,,openssl old bug\n")
			continue
		}
		if i == 2 {
			b.WriteString("TEMP-0000000-ABCDEF,,not a CVE\n")
			continue
		}
		fmt.Fprintf(&b, "CVE-2010-%04d,,x\n", i)
	}
	b.WriteString("\n")
	// Fixed versions of all branches together, as the real feed lists them.
	b.WriteString("openssl,0,S   ,3.0.15-1,1.1.1w-0+deb11u8 3.0.13-1~deb12u2 3.5.7-1~deb13u3\n")
	b.WriteString("openssl,1,S   ,3.0.9-1,3.0.9-1~deb12u1\n")
	b.WriteString("openssl,2,S   ,3.0.15-1,3.0.13-1~deb12u2\n")
	for i := 0; i < 120; i++ {
		fmt.Fprintf(&b, "pkg%d,%d,S   ,1.0-1,\n", i, 3+i)
	}
	b.WriteString("\nopenssl,libssl3 openssl\n")
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	w.Write([]byte(b.String()))
	w.Close()
	return z.Bytes()
}

func TestFixes(t *testing.T) {
	db, err := Parse(feed(t))
	if err != nil {
		t.Fatal(err)
	}
	db.SetRelease("bookworm")
	// libssl3 3.0.13-1~deb12u1 -> 3.0.13-1~deb12u2 fixes CVE-2024-0001 only
	// (0002 was already fixed; the TEMP id is not a CVE).
	got := db.Fixes("libssl3", "3.0.13-1~deb12u1", "3.0.13-1~deb12u2")
	if strings.Join(got, ",") != "CVE-2024-0001" {
		t.Fatalf("fixes: %v", got)
	}
	if got := db.Fixes("libssl3", "3.0.13-1~deb12u2", "3.0.13-1~deb12u3"); len(got) != 0 {
		t.Fatalf("already fixed: %v", got)
	}
	if got := db.Fixes("libssl3", "3.0.13-1~deb12u1", "3.0.13-1~deb12u1+b1"); len(got) != 0 {
		t.Fatalf("an update that fixes nothing: %v", got)
	}
	if _, err := Parse([]byte("x")); err == nil {
		t.Fatal("garbage accepted")
	}
}

// The real bookworm feed, when present (CI does not download it).
func TestRealFeed(t *testing.T) {
	b, err := os.ReadFile(os.Getenv("DEBSECAN_FEED"))
	if err != nil {
		t.Skip("set DEBSECAN_FEED to a downloaded feed")
	}
	db, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d vulnerabilities, %d source packages, %d binary packages", len(db.vulns), len(db.fixes), len(db.source))
	if db.source["libssl3"] != "openssl" {
		t.Fatalf("libssl3 -> %q", db.source["libssl3"])
	}
}
