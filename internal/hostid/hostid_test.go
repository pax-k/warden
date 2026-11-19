package hostid

import (
	"os"
	"testing"
)

func TestEnsure(t *testing.T) {
	dir := t.TempDir()
	if id, err := Read(dir); id != "" || err != nil {
		t.Fatalf("empty dir: %q %v", id, err)
	}
	id, created, err := Ensure(dir)
	if err != nil || !created || !valid.MatchString(id) {
		t.Fatalf("first: %q %v %v", id, created, err)
	}
	again, created, err := Ensure(dir)
	if err != nil || created || again != id {
		t.Fatalf("second: %q %v %v, want %q kept", again, created, err, id)
	}
	if err := os.Remove(Path(dir)); err != nil {
		t.Fatal(err)
	}
	fresh, created, err := Ensure(dir)
	if err != nil || !created || fresh == id {
		t.Fatalf("after delete: %q %v %v, want a new id", fresh, created, err)
	}
	if err := os.WriteFile(Path(dir), []byte("../../etc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Ensure(dir); err == nil {
		t.Fatal("a garbage id was accepted")
	}
}
