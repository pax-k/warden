package cvefind

import (
	"fmt"
	"strings"
	"testing"

	"github.com/pax-k/warden/pkg/model"
)

func TestDetail(t *testing.T) {
	facts := []model.CVEFact{{ID: "CVE-2024-1", KEV: true, KEVAdded: "2024-02-01", Ransomware: true}, {ID: "CVE-2024-2", KEV: true, KEVAdded: "2024-03-01"}, {ID: "CVE-2024-3", EPSS: 0.42}}
	for i := range 20 {
		facts = append(facts, model.CVEFact{ID: fmt.Sprintf("CVE-2025-%04d", i)})
	}
	d := Detail(facts)
	if !strings.HasPrefix(d, "CVE-2024-1 (KEV since 2024-02-01, used by ransomware); CVE-2024-2 (KEV since 2024-03-01); CVE-2024-3 (EPSS 0.42); ") ||
		!strings.HasSuffix(d, "; and 8 more") {
		t.Fatalf("detail: %s", d)
	}
	if Count(1) != "1 CVE" || Count(3) != "3 CVEs" {
		t.Fatal(Count(1), Count(3))
	}
	f, kev := Facts([]string{"CVE-2024-9", "CVE-2024-8"}, nil)
	if kev != 0 || f[0].ID != "CVE-2024-8" {
		t.Fatalf("facts without data: %+v %d", f, kev)
	}
}
