package setup

import (
	"bufio"
	"bytes"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// SSHDConfig is the file sshd reads first.
const SSHDConfig = "/etc/ssh/sshd_config"

// SSHDSetting is one keyword as sshd reads it.
type SSHDSetting struct {
	Key     string // lower-cased keyword
	Value   string // its value, whitespace collapsed
	File    string // host path of the file that sets it
	Line    int
	InMatch bool // inside a Match block: applies to some connections only
}

// SSHDOrder walks sshd_config the way sshd reads it: Include expanded in
// place, the files of a glob in name order. dropIn is read as holding
// dropInLines even when it doesn't exist yet, wherever an Include pattern names
// it; with dropInLines nil it is read like any other file. read takes a host
// path (it is called for every file the walk reaches, so a caller can
// record them); glob takes a pattern already joined below root, as
// filepath.Glob does (nil means filepath.Glob). reached reports whether
// the drop-in is read outside a Match block. Only a failure to read
// sshd_config itself is an error; a missing or unreadable include is
// skipped.
func SSHDOrder(root string, read func(string) ([]byte, error), glob func(string) ([]string, error), dropIn string, dropInLines []string) (out []SSHDSetting, reached bool, err error) {
	if root == "" {
		root = "/"
	}
	if glob == nil {
		glob = filepath.Glob
	}
	// cond is true inside a Match block of an including file: an Include
	// there applies only to the matching connections.
	var walk func(name string, depth int, lines []string, cond bool) error
	walk = func(name string, depth int, lines []string, cond bool) error {
		if depth > 8 {
			return nil
		}
		if lines == nil {
			b, err := read(name)
			if err != nil {
				if name == SSHDConfig {
					return err
				}
				return nil // missing or unreadable include: the caller records it
			}
			sc := bufio.NewScanner(bytes.NewReader(b))
			for sc.Scan() {
				lines = append(lines, sc.Text())
			}
		}
		inMatch := cond
		for i, raw := range lines {
			line := strings.TrimSpace(raw)
			if line == "" || line[0] == '#' {
				continue
			}
			k, v := SSHDKeyword(line)
			switch k {
			case "match":
				inMatch = cond || !strings.EqualFold(v, "all")
				continue
			case "include":
				for _, pat := range strings.Fields(v) {
					if !path.IsAbs(pat) {
						pat = path.Join("/etc/ssh", pat)
					}
					matches, _ := glob(filepath.Join(root, pat))
					files := make([]string, 0, len(matches)+1)
					for _, m := range matches {
						rel, _ := filepath.Rel(root, m)
						files = append(files, "/"+filepath.ToSlash(rel))
					}
					if ok, _ := path.Match(pat, dropIn); ok && !slices.Contains(files, dropIn) {
						files = append(files, dropIn)
					}
					sort.Strings(files)
					for _, f := range files {
						if f == dropIn {
							// Inside a Match block the drop-in would apply to
							// some connections only: not reached.
							reached = reached || !inMatch
							_, _ = read(dropIn)
							if err := walk(f, depth+1, dropInLines, inMatch); err != nil {
								return err
							}
							continue
						}
						if err := walk(f, depth+1, nil, inMatch); err != nil {
							return err
						}
					}
				}
				continue
			}
			out = append(out, SSHDSetting{Key: k, Value: v, File: name, Line: i + 1, InMatch: inMatch})
		}
		return nil
	}
	err = walk(SSHDConfig, 0, nil, false)
	return out, reached, err
}

// SSHDKeyword splits sshd's "Keyword value" or "Keyword=value" into the
// lower-cased keyword and the value with whitespace collapsed.
func SSHDKeyword(line string) (string, string) {
	i := strings.IndexAny(line, " \t=")
	if i < 0 {
		return strings.ToLower(line), ""
	}
	k, rest := line[:i], strings.TrimLeft(line[i:], " \t")
	rest = strings.TrimPrefix(rest, "=")
	return strings.ToLower(k), strings.Join(strings.Fields(rest), " ")
}
