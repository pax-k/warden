// Package hostid keeps the host's generated id in <data_dir>/host-id: a
// random 128-bit hex string made on the daemon's first start. It tells
// hosts apart when they share a hostname, as clones of one image do.
// `warden reset --for-image` deletes it, so each clone makes its own.
package hostid

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// File is the id's name in the data directory.
const File = "host-id"

var valid = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Path is the id file in dataDir.
func Path(dataDir string) string { return filepath.Join(dataDir, File) }

// Read returns the id, or "" with no error when there is none yet.
func Read(dataDir string) (string, error) {
	b, err := os.ReadFile(Path(dataDir))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(b))
	if !valid.MatchString(id) {
		return "", fmt.Errorf("%s: not a host id (want 32 hex digits); delete it to make a new one", Path(dataDir))
	}
	return id, nil
}

// Ensure returns the id, making and saving one when there is none.
func Ensure(dataDir string) (id string, created bool, err error) {
	id, err = Read(dataDir)
	if err != nil || id != "" {
		return id, false, err
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", false, err
	}
	id = hex.EncodeToString(b)
	tmp, err := os.CreateTemp(dataDir, "."+File+".*")
	if err != nil {
		return "", false, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(id + "\n"); err != nil {
		tmp.Close()
		return "", false, err
	}
	if err := tmp.Close(); err != nil {
		return "", false, err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return "", false, err
	}
	// Link, not rename: a second process starting at the same moment keeps
	// the first id instead of replacing it.
	if err := os.Link(tmp.Name(), Path(dataDir)); err != nil {
		if errors.Is(err, os.ErrExist) {
			id, err = Read(dataDir)
			return id, false, err
		}
		return "", false, err
	}
	return id, true, nil
}
