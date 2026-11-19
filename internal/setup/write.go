package setup

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ErrExists is returned by WriteConfig when the file exists and force is off.
var ErrExists = errors.New("config exists")

// WriteConfig writes the config atomically with mode 0640, group warden when
// that group exists. An existing file is kept unless force is set, and then
// it is copied to <path>.bak-<time> first.
func WriteConfig(s System, path string, data []byte, force bool, now time.Time) (backup string, err error) {
	p := s.P(path)
	if old, err := os.ReadFile(p); err == nil {
		if !force {
			return "", fmt.Errorf("%s: %w (use --force to replace it; the old file is kept as a backup)", path, ErrExists)
		}
		backup = path + ".bak-" + now.UTC().Format("20060102T150405Z")
		if err := os.WriteFile(s.P(backup), old, 0o600); err != nil {
			return "", err
		}
	}
	if err := writeAtomic(s, path, data, 0o640, true); err != nil {
		return backup, err
	}
	return backup, nil
}

// WriteAtomic writes a file below s.Root through a temp file and a rename,
// with the given mode and owned by whoever writes it (root for warden
// harden). A reader sees the old file or the new one, never half of it.
func WriteAtomic(s System, path string, data []byte, mode os.FileMode) error {
	return writeAtomic(s, path, data, mode, false)
}

func writeAtomic(s System, path string, data []byte, mode os.FileMode, wardenGroup bool) error {
	p := s.P(path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), "."+filepath.Base(p)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	// Group warden so the daemon (User=warden) can read it; only root can chown.
	if gid, ok := s.lookupGroup("warden"); ok && wardenGroup && s.UID == 0 {
		if err := os.Chown(tmp.Name(), 0, gid); err != nil {
			return err
		}
	}
	return os.Rename(tmp.Name(), p)
}

// SetEnv adds KEY=value to an EnvironmentFile (mode 0600) unless KEY is
// already set there. It reports whether it added the line.
func SetEnv(s System, path, key, value string) (bool, error) {
	if strings.ContainsAny(value, "\n\r") {
		return false, fmt.Errorf("%s: value contains a newline", key)
	}
	old, err := os.ReadFile(s.P(path))
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	sc := bufio.NewScanner(bytes.NewReader(old))
	for sc.Scan() {
		if k, _, ok := strings.Cut(strings.TrimSpace(sc.Text()), "="); ok && k == key {
			return false, nil
		}
	}
	if len(old) > 0 && !bytes.HasSuffix(old, []byte("\n")) {
		old = append(old, '\n')
	}
	old = append(old, []byte(key+"="+value+"\n")...)
	return true, writeAtomic(s, path, old, 0o600, true)
}

// NewToken returns a random dashboard login token.
func NewToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
