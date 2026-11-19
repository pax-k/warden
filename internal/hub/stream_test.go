package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/pax-k/warden/internal/export"
	"github.com/pax-k/warden/pkg/model"
)

// send ingests one action record from host, as its exporter would.
func (f *fixture) send(t *testing.T, host string, a model.Action, at time.Time) {
	t.Helper()
	rec := export.Action(a, "ask", host, "dev", at)
	b, err := json.Marshal(rec.OCSF)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Ingest(context.Background(), host, bytes.NewReader(append(b, '\n')), at); err != nil {
		t.Fatal(err)
	}
}

func approved(id, target, by string, status model.ActionStatus) model.Action {
	at := t0
	return model.Action{ID: id, Kind: model.ActBlockIP, Target: target, TTL: time.Hour, Status: status, By: by, ApprovedBy: "web:alice", ApprovedAt: &at}
}

func (f *fixture) pull(t *testing.T, key string, startup bool) StreamAnswer {
	t.Helper()
	u := f.srv.URL + "/hub/v1/bans/stream"
	if startup {
		u += "?startup=true"
	}
	var ans StreamAnswer
	if code := get(t, u, key, &ans); code != 200 {
		t.Fatalf("stream: %d", code)
	}
	return ans
}

func targets(ss []Shared) []string {
	var out []string
	for _, s := range ss {
		out = append(out, s.Origin+"/"+s.Target)
	}
	return out
}

func same(got []string, want ...string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// What is shared (docs/hub-plan.md §W2): approved bans only, never a hub:
// ban again, never a host's own, once per (origin, target); an unban or an
// expiry at the origin comes back as deleted.
func TestBansStream(t *testing.T) {
	f := newHub(t)
	web2 := f.key(t, "web2", ScopeIngest, ScopeBansRead)
	f.key(t, "web1")

	f.send(t, "web1", approved("a1", "198.51.100.1", "rule:ssh-bruteforce", model.ActionApplied), t0)
	f.send(t, "web1", approved("a2", "198.51.100.1", "analyst:anthropic", model.ActionApplied), t0) // the same target: one offer
	ruleOnly := approved("a3", "198.51.100.3", "rule:ssh-bruteforce", model.ActionApplied)
	ruleOnly.ApprovedBy, ruleOnly.ApprovedAt = "", nil
	f.send(t, "web1", ruleOnly, t0)
	f.send(t, "web1", approved("a4", "198.51.100.4", "hub:web3", model.ActionApplied), t0)            // came from the hub: not again
	f.send(t, "web1", approved("a5", "198.51.100.5", "chat:alice", model.ActionPending), t0)          // not applied
	f.send(t, "web2", approved("b1", "198.51.100.6", "rule:ssh-bruteforce", model.ActionApplied), t0) // web2's own

	ans := f.pull(t, web2, true)
	if !ans.Snapshot || !same(targets(ans.New), "web1/198.51.100.1") || len(ans.Deleted) != 0 {
		t.Fatalf("snapshot %+v", ans)
	}
	if sh := ans.New[0]; sh.ApprovedBy != "web:alice" || !sh.Expires.Equal(t0.Add(time.Hour)) {
		t.Fatalf("shared %+v", sh)
	}
	// Nothing new: an empty answer.
	if ans := f.pull(t, web2, false); ans.Snapshot || len(ans.New)+len(ans.Deleted) != 0 {
		t.Fatalf("second pull %+v", ans)
	}
	// A new approval arrives; the first is unbanned at web1 (both actions).
	f.send(t, "web1", approved("a6", "198.51.100.7", "rule:web-scan", model.ActionApplied), t0.Add(time.Minute))
	f.send(t, "web1", approved("a1", "198.51.100.1", "rule:ssh-bruteforce", model.ActionReverted), t0.Add(time.Minute))
	f.send(t, "web1", approved("a2", "198.51.100.1", "analyst:anthropic", model.ActionReverted), t0.Add(time.Minute))
	ans = f.pull(t, web2, false)
	if !same(targets(ans.New), "web1/198.51.100.7") || !same(targets(ans.Deleted), "web1/198.51.100.1") {
		t.Fatalf("after unban %+v", ans)
	}
	// Expiry at the origin is a delete too.
	f.clock.Set(t0.Add(2 * time.Hour))
	if ans := f.pull(t, web2, false); !same(targets(ans.Deleted), "web1/198.51.100.7") {
		t.Fatalf("after expiry %+v", ans)
	}
	// web2 restarts while web1 unbans: the startup snapshot re-sends what is
	// still shared and still reports the unban.
	later := t0.Add(2 * time.Hour)
	f.send(t, "web1", approved("a8", "198.51.100.8", "rule:x", model.ActionApplied), later)
	f.send(t, "web1", approved("a9", "198.51.100.9", "rule:x", model.ActionApplied), later)
	f.pull(t, web2, false)
	f.send(t, "web1", approved("a8", "198.51.100.8", "rule:x", model.ActionReverted), later.Add(time.Minute))
	if ans := f.pull(t, web2, true); !ans.Snapshot || !same(targets(ans.New), "web1/198.51.100.9") || !same(targets(ans.Deleted), "web1/198.51.100.8") {
		t.Fatalf("startup after an unban %+v", ans)
	}
	// An ingest-only key may not pull.
	if code := get(t, f.srv.URL+"/hub/v1/bans/stream", f.key(t, "web4"), nil); code != 401 {
		t.Fatalf("ingest-only key: %d", code)
	}
}

// A restored hub.db without the host's position answers with a snapshot,
// and each answer stops at MaxStream with More set.
func TestBansStreamSnapshotAndCap(t *testing.T) {
	f := newHub(t)
	web2 := f.key(t, "web2", ScopeBansRead)
	f.send(t, "web1", approved("a1", "198.51.100.1", "rule:x", model.ActionApplied), t0)
	f.pull(t, web2, true)
	if _, err := f.st.db.Exec(`DELETE FROM positions`); err != nil {
		t.Fatal(err)
	}
	if ans := f.pull(t, web2, false); !ans.Snapshot || !same(targets(ans.New), "web1/198.51.100.1") {
		t.Fatalf("lost position %+v", ans)
	}

	for i := range MaxStream + 3 {
		a := approved("c"+strconv.Itoa(i), "2001:db8::"+strconv.Itoa(i), "rule:x", model.ActionApplied)
		f.send(t, "web3", a, t0)
	}
	ans := f.pull(t, web2, false)
	if len(ans.New) != MaxStream || !ans.More {
		t.Fatalf("cap: %d new, more %v", len(ans.New), ans.More)
	}
	if ans := f.pull(t, web2, false); len(ans.New) != 3 || ans.More {
		t.Fatalf("rest: %d new, more %v", len(ans.New), ans.More)
	}
}

// An older hub.db (W1) gains the proposed_by column on open.
func TestStoreAddsColumn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hub.db")
	st, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`ALTER TABLE actions DROP COLUMN proposed_by`); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st, err = OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.db.Exec(`SELECT proposed_by FROM actions`); err != nil {
		t.Fatal(err)
	}
}
