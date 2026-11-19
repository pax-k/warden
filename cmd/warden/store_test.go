package main

import (
	"bytes"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pax-k/warden/internal/config"

	_ "modernc.org/sqlite"
)

func TestStoreVacuum(t *testing.T) {
	path := filepath.Join(t.TempDir(), "warden.db")
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE legacy (x TEXT)`); err != nil { // a store from before T3
		t.Fatal(err)
	}
	raw.Close()
	c := storeCmd(func() (*config.Config, error) { return &config.Config{DataDir: filepath.Dir(path)}, nil })
	var out bytes.Buffer
	c.SetOut(&out)
	c.SetArgs([]string{"vacuum"})
	if err := c.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "auto_vacuum none → incremental") {
		t.Fatalf("output: %s", out.String())
	}
}
