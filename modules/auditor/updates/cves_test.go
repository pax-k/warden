package updates

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pax-k/warden/internal/intel/usnoval"
	"github.com/pax-k/warden/modules/enricher/cve"
	"github.com/pax-k/warden/pkg/model"
)

func TestParseApt(t *testing.T) {
	out := []byte(`NOTE: This is only a simulation!
Inst libssl3 [3.0.11-1~deb12u1] (3.0.13-1~deb12u2 Debian-Security:12/stable-security [amd64])
Inst openssl [3.0.11-1~deb12u1] (3.0.13-1~deb12u2 Debian-Security:12/stable-security [amd64]) []
Inst linux-image-6.1.0-30-amd64 (6.1.124-1 Debian:12.9/stable [amd64])
Conf libssl3 (3.0.13-1~deb12u2 Debian-Security:12/stable-security [amd64])
`)
	ups := ParseApt(out)
	if len(ups) != 2 || ups[0] != (Update{"libssl3", "3.0.11-1~deb12u1", "3.0.13-1~deb12u2"}) || ups[1].Name != "openssl" {
		t.Fatalf("apt: %+v", ups)
	}
	if total, sec := CountApt(out); total != 3 || sec != 2 {
		t.Fatalf("counts: %d %d", total, sec)
	}
}

func TestParseDnfCVEs(t *testing.T) {
	out := []byte(`CVE-2024-0001 Important/Sec. openssl-libs-1:3.0.7-27.el9.x86_64
CVE-2024-0002 Moderate/Sec.  openssl-libs-1:3.0.7-27.el9.x86_64
CVE-2024-0001 Important/Sec. openssl-1:3.0.7-27.el9.x86_64
CVE-2024-0003 Low/Sec.       python3.11-libs-3.11.7-1.el9.x86_64
RHSA-2024:1234 Important/Sec. ignored-1-1.el9.noarch
`)
	got := ParseDnfCVEs(out)
	if strings.Join(got["openssl-libs"], ",") != "CVE-2024-0001,CVE-2024-0002" || len(got["openssl"]) != 1 || len(got["python3.11-libs"]) != 1 || len(got) != 3 {
		t.Fatalf("dnf: %v", got)
	}
}

func TestCVEFindings(t *testing.T) {
	db, _ := cve.Load(t.TempDir()) // empty: no KEV data
	fs := cveFindings(map[string][]string{"openssl": {"CVE-2024-0002", "CVE-2024-0001"}, "zlib": nil}, db, func(p string) string { return "upgrade " + p })
	if len(fs) != 1 || fs[0].CheckID != "update-fixes-cves:openssl" || fs[0].Severity != model.SevMedium ||
		fs[0].Title != "openssl: pending update fixes 2 CVEs" || fs[0].Detail != "CVE-2024-0001; CVE-2024-0002" || fs[0].Remediation != "upgrade openssl" {
		t.Fatalf("findings: %+v", fs)
	}
}

func TestCVEFindingsKEV(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cisa-kev.json"), []byte(`{"CVE-2024-0002":{"added":"2024-02-01","ransomware":true}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	db, err := cve.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	fs := cveFindings(map[string][]string{"openssl": {"CVE-2024-0001", "CVE-2024-0002"}, "curl": {"CVE-2024-0009", "CVE-2024-0008", "CVE-2024-0007"}}, db, func(p string) string { return p })
	if len(fs) != 2 || fs[0].CheckID != "update-fixes-cves:openssl" || fs[0].Severity != model.SevHigh ||
		!strings.Contains(fs[0].Title, "1 known exploited") || !strings.HasPrefix(fs[0].Detail, "CVE-2024-0002 (KEV since 2024-02-01, used by ransomware); CVE-2024-0001") {
		t.Fatalf("KEV first: %+v", fs)
	}
	if fs[1].Severity != model.SevMedium {
		t.Fatalf("no KEV: %+v", fs[1])
	}
}

// With the real Debian feed and KEV data (set CVE_INTEL_DIR to a directory
// `warden intel update` filled on, or for, Debian bookworm).
func TestRealDebianMapping(t *testing.T) {
	dir := os.Getenv("CVE_INTEL_DIR")
	db, err := cve.LoadConfig(cve.Config{Dir: dir, DebianRelease: "bookworm", UbuntuRelease: "none"})
	if dir == "" || err != nil || !db.HasFixes() {
		t.Skip("set CVE_INTEL_DIR")
	}
	ups := []Update{{"libssl3", "3.0.11-1~deb12u1", "3.0.17-1~deb12u3"}, {"openssh-server", "1:9.2p1-2+deb12u1", "1:9.2p1-2+deb12u7"}}
	for _, f := range cveFindings(aptFixes(ups, db), db, func(p string) string { return p }) {
		t.Logf("%s [%s] %s", f.Title, f.Severity, f.Detail)
	}
	if len(aptFixes(ups, db)) == 0 {
		t.Fatal("no fixes found for long-outdated packages")
	}
}

// On Ubuntu 24.04 (G7a): `apt-get -s upgrade` output, the stored Ubuntu feed
// and KEV data name the known exploited CVE a pending update fixes, as on
// Debian.
func TestUbuntuPendingKEV(t *testing.T) {
	dir := t.TempDir()
	feed := &usnoval.DB{Fixes: map[string][]usnoval.Fix{
		"libssl3t64": {{Version: "3.0.13-0ubuntu3.1", CVEs: []string{"CVE-2024-0727"}}, {Version: "3.0.13-0ubuntu3.4", CVEs: []string{"CVE-2024-5535", "CVE-2024-6119"}}},
		"openssl":    {{Version: "3.0.13-0ubuntu3.4", CVEs: []string{"CVE-2024-5535", "CVE-2024-6119"}}},
		"curl":       {{Version: "8.5.0-2ubuntu10.1", CVEs: []string{"CVE-2024-2398"}}},
	}}
	stored, err := feed.Store()
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "ubuntu-security.json.gz"), stored, 0o644)
	os.WriteFile(filepath.Join(dir, "cisa-kev.json"), []byte(`{"CVE-2024-6119":{"added":"2024-12-01"}}`), 0o644)
	db, err := cve.LoadConfig(cve.Config{Dir: dir, DebianRelease: "none", UbuntuRelease: "noble"})
	if err != nil {
		t.Fatal(err)
	}
	out := []byte(`NOTE: This is only a simulation!
Inst libssl3t64 [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])
Inst openssl [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])
Inst curl [8.5.0-2ubuntu10.1] (8.5.0-2ubuntu10.6 Ubuntu:24.04/noble-updates [amd64])
`)
	fs := aptCVEFindings(out, db)
	if len(fs) != 2 {
		t.Fatalf("findings: %+v", fs)
	}
	for _, f := range fs {
		if f.Severity != model.SevHigh || !strings.Contains(f.Title, "1 known exploited (CISA KEV)") || !strings.HasPrefix(f.Detail, "CVE-2024-6119 (KEV since 2024-12-01)") ||
			!strings.Contains(f.Detail, "CVE-2024-5535") || strings.Contains(f.Detail, "CVE-2024-0727") {
			t.Fatalf("finding: %+v", f)
		}
	}
	if fs[0].CheckID != "update-fixes-cves:libssl3t64" || fs[0].Remediation != "apt-get install --only-upgrade libssl3t64" {
		t.Fatalf("first finding: %+v", fs[0])
	}
	// curl is already fixed for its CVE; no feed, no findings.
	if none := aptCVEFindings(out, &cve.DB{}); none != nil {
		t.Fatalf("without a feed: %+v", none)
	}
}
