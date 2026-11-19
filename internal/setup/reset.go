package setup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/hostid"
)

// ResetForImage prepares an installed host to be snapshotted as an image:
// each clone then starts like a new install. It removes what belongs to this
// host: the store, the host id, warden.yaml and its
// backups (the never-touch list seeded with this host's addresses and
// sessions lives there), and the dashboard token in warden.env. It keeps
// what every clone shares: conf.d, rules.d, approved drafts, init.env, the
// rest of warden.env (an API key, a webhook URL) and downloaded intel and
// GeoIP data. It enables warden-firstboot.service, which runs
// `warden init --write` on the clone's first boot and then disables itself.
// The services must be stopped first.
func ResetForImage(s System, configPath string) (removed []string, err error) {
	if s.UID != 0 {
		return nil, errors.New("reset changes /etc/warden and /var/lib/warden: run it as root")
	}
	if active := activeUnits(s, "warden.service", "warden-enforcer.service"); len(active) > 0 {
		return nil, fmt.Errorf("%s running: stop it first (systemctl stop warden warden-enforcer)", strings.Join(active, " and "))
	}
	dataDir, tokenEnv := "/var/lib/warden", config.DefaultWebTokenEnv
	if cfg, err := config.Load(s.P(configPath)); err == nil {
		dataDir, tokenEnv = cfg.DataDir, cfg.Web.TokenEnv
	}
	rm := func(path string) error {
		err := os.RemoveAll(s.P(path))
		if err == nil {
			removed = append(removed, path)
		}
		return err
	}
	var paths []string
	for _, n := range []string{"warden.db", "warden.db-wal", "warden.db-shm", hostid.File} {
		paths = append(paths, filepath.Join(dataDir, n))
	}
	backups, _ := filepath.Glob(s.P(configPath + ".bak-*"))
	for _, p := range backups {
		paths = append(paths, strings.TrimPrefix(p, s.Root))
	}
	paths = append(paths, configPath)
	for _, p := range paths {
		if !s.exists(p) {
			continue
		}
		if err := rm(p); err != nil {
			return removed, err
		}
	}
	env := filepath.Join(filepath.Dir(configPath), "warden.env")
	dropped, err := UnsetEnv(s, env, tokenEnv)
	if err != nil {
		return removed, err
	}
	if dropped {
		removed = append(removed, env+": "+tokenEnv)
	}
	if s.hasCommand("systemctl") {
		if out, err := s.run("systemctl", "enable", "warden-firstboot.service"); err != nil {
			return removed, fmt.Errorf("systemctl enable warden-firstboot.service: %v: %s", err, strings.TrimSpace(string(out)))
		}
	}
	return removed, nil
}

// activeUnits returns the units systemctl reports active.
func activeUnits(s System, units ...string) []string {
	out, _ := s.run("systemctl", append([]string{"is-active"}, units...)...)
	var active []string
	for i, l := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		if i < len(units) && strings.TrimSpace(l) == "active" {
			active = append(active, units[i])
		}
	}
	return active
}

// UnsetEnv removes KEY= lines from an EnvironmentFile and reports whether
// there were any.
func UnsetEnv(s System, path, key string) (bool, error) {
	old, err := os.ReadFile(s.P(path))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var keep []string
	found := false
	for _, l := range strings.SplitAfter(string(old), "\n") {
		if k, _, ok := strings.Cut(strings.TrimSpace(l), "="); ok && strings.TrimSpace(k) == key {
			found = true
			continue
		}
		keep = append(keep, l)
	}
	if !found {
		return false, nil
	}
	return true, writeAtomic(s, path, []byte(strings.Join(keep, "")), 0o600, true)
}
