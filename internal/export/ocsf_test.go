package export

import (
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

// An approved action carries who approved it and when (W1); others don't.
func TestActionApproval(t *testing.T) {
	at := time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)
	a := model.Action{ID: "a1", Kind: model.ActBlockIP, Target: "198.51.100.7", TTL: time.Hour, Status: model.ActionApplied}
	u := Action(a, "ask", "web1", "dev", at).OCSF["unmapped"].(map[string]any)
	if _, ok := u["approved_by"]; ok {
		t.Fatal("an unapproved action has approved_by")
	}
	a.ApprovedBy, a.ApprovedAt = "ctl:alice", &at
	u = Action(a, "ask", "web1", "dev", at).OCSF["unmapped"].(map[string]any)
	if u["approved_by"] != "ctl:alice" || u["approved_at"] != at.UnixMilli() {
		t.Fatalf("unmapped %v", u)
	}
}
