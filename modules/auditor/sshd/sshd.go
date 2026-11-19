// Package sshd audits the OpenSSH server configuration by reading
// sshd_config (and Include'd files) with sshd's first-value-wins semantics.
package sshd

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("auditor.sshd", func() module.Module { return &Auditor{} })
	module.DeclareSends("auditor.sshd", module.SendsNothing, "")
}

type config struct {
	Path string `yaml:"path"`
}

type Auditor struct{ path string }

func (a *Auditor) Provision(_ context.Context, _ module.Deps, c module.Config) error {
	cfg := config{Path: "/etc/ssh/sshd_config"}
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	a.path = cfg.Path
	return nil
}

// splitKeyword splits an sshd_config line into its lower-cased keyword and
// value. sshd accepts "Keyword value", "Keyword=value" and "Keyword = value";
// missing the "=" forms would hide "PermitRootLogin=yes".
func splitKeyword(line string) (string, string) {
	i := strings.IndexAny(line, " \t=")
	if i < 0 {
		return strings.ToLower(line), ""
	}
	k, rest := line[:i], strings.TrimLeft(line[i:], " \t")
	rest = strings.TrimPrefix(rest, "=")
	return strings.ToLower(k), strings.Join(strings.Fields(rest), " ")
}

// Parse returns effective global settings (lower-cased keys). Settings inside
// Match blocks are ignored.
func Parse(path string) (map[string]string, error) {
	out := map[string]string{}
	var walk func(p string, depth int) error
	walk = func(p string, depth int) error {
		if depth > 8 {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || line[0] == '#' {
				continue
			}
			k, v := splitKeyword(line)
			if k == "match" {
				return nil
			}
			if k == "include" {
				for _, pat := range strings.Fields(v) {
					if !filepath.IsAbs(pat) {
						pat = filepath.Join(filepath.Dir(path), pat)
					}
					files, _ := filepath.Glob(pat)
					for _, inc := range files {
						_ = walk(inc, depth+1)
					}
				}
				continue
			}
			if _, set := out[k]; !set {
				out[k] = strings.ToLower(strings.Trim(v, `"`))
			}
		}
		return sc.Err()
	}
	return out, walk(path, 0)
}

func (a *Auditor) Audit(context.Context) ([]model.Finding, error) {
	cfg, err := Parse(a.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil // no sshd on this host
		}
		return nil, err
	}
	get := func(k, def string) string {
		if v, ok := cfg[k]; ok {
			return v
		}
		return def
	}
	var fs []model.Finding
	add := func(id string, sev model.Severity, title, fix string) {
		fs = append(fs, model.Finding{CheckID: id, Severity: sev, Title: title, Remediation: fix})
	}
	if get("permitemptypasswords", "no") == "yes" {
		add("empty-passwords", model.SevCritical, "PermitEmptyPasswords is enabled", "Set PermitEmptyPasswords no")
	}
	if get("permitrootlogin", "prohibit-password") == "yes" {
		add("root-login", model.SevHigh, "Root can log in with a password", "Set PermitRootLogin no (or prohibit-password)")
	}
	if get("passwordauthentication", "yes") == "yes" {
		add("password-auth", model.SevMedium, "Password authentication is enabled", "Use keys and set PasswordAuthentication no")
	}
	kbd := get("kbdinteractiveauthentication", get("challengeresponseauthentication", "yes"))
	if kbd == "yes" && get("usepam", "no") == "yes" && get("passwordauthentication", "yes") == "no" {
		add("kbd-interactive", model.SevLow, "Keyboard-interactive auth may still allow passwords via PAM", "Set KbdInteractiveAuthentication no")
	}
	if get("x11forwarding", "no") == "yes" {
		add("x11-forwarding", model.SevLow, "X11Forwarding is enabled", "Set X11Forwarding no unless needed")
	}
	if n, err := strconv.Atoi(get("maxauthtries", "6")); err == nil && n > 4 {
		add("max-auth-tries", model.SevInfo, "MaxAuthTries is "+strconv.Itoa(n), "Set MaxAuthTries 3")
	}
	return fs, nil
}
