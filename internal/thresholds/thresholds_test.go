package thresholds

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pax-k/warden/pkg/model"
)

func TestReadWrite(t *testing.T) {
	p := filepath.Join(t.TempDir(), "t.yaml")
	if err := Write(p, File{ModelVersion: "jev-1.13.0", Questions: map[string]Cutoff{"intent": {Review: 0.2, Act: 0.95}}}); err != nil {
		t.Fatal(err)
	}
	f, err := Read(p)
	if err != nil || f.Intent() != (Cutoff{0.2, 0.95}) || f.ModelVersion != "jev-1.13.0" {
		t.Fatalf("%+v %v", f, err)
	}
	if (*File)(nil).Intent().Act != Never || (&File{}).Intent().Act != Never {
		t.Error("a missing cutoff must default to never")
	}
	for _, bad := range []string{"questions: {intent: {review: 0.9, act: 0.5}}", "questions: {intent: {review: -1, act: 0.5}}", "questions: {intent: {review: 0, act: 2}}", "questions: ["} {
		os.WriteFile(p, []byte(bad), 0o644)
		if _, err := Read(p); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestMaliciousP(t *testing.T) {
	p, ok := MaliciousP([]model.Answer{{Question: "urgency"}, {Question: "intent", Probabilities: map[string]float64{
		"credential_attack": 0.5, "recon_scan": 0.2, "not_enough_evidence": 0.2, "benign_automation": 0.1}}})
	if !ok || p < 0.799 || p > 0.801 {
		t.Fatalf("p = %v %v, want 0.8", p, ok)
	}
	if _, ok := MaliciousP([]model.Answer{{Question: "verdict"}}); ok {
		t.Error("no intent distribution must report !ok")
	}
}
