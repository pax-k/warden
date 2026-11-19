package catalogue

import (
	"embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed profiles/*.yaml
var profileFS embed.FS

//go:embed services.yaml
var servicesYAML []byte

var profileName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// Dirs are where the catalogue is installed: packages, then install.sh.
var Dirs = []string{Dir, "/usr/local/share/warden/catalogue"}

// Profile returns a config profile's YAML from the installed catalogue
// (<dir>/profiles/<name>.yaml), else the copy built into the binary, and says
// which it read.
func Profile(name string) (data []byte, source string, err error) {
	if !profileName.MatchString(name) {
		return nil, "", fmt.Errorf("profile names are lowercase letters, digits and dashes")
	}
	for _, d := range Dirs {
		p := filepath.Join(d, "profiles", name+".yaml")
		b, err := os.ReadFile(p)
		if err == nil {
			return b, p, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, "", err
		}
	}
	b, err := profileFS.ReadFile("profiles/" + name + ".yaml")
	if err != nil {
		return nil, "", fmt.Errorf("no such profile (known: %s)", strings.Join(ProfileNames(), ", "))
	}
	return b, "built in", nil
}

// ProfileNames lists the built-in profiles.
func ProfileNames() []string {
	ents, _ := profileFS.ReadDir("profiles")
	var out []string
	for _, e := range ents {
		out = append(out, strings.TrimSuffix(e.Name(), ".yaml"))
	}
	return out
}

// Service is one entry of the log-path list: how init recognises a service
// on the host and which profile it picks.
type Service struct {
	Name     string   `yaml:"name"`
	Profile  string   `yaml:"profile"`
	Tag      string   `yaml:"tag"`      // source tag the profile's parser accepts
	Logs     []string `yaml:"logs"`     // log files, tried in order
	Units    []string `yaml:"units"`    // systemd units
	Packages []string `yaml:"packages"` // dpkg or rpm package names
	Ports    []int    `yaml:"ports"`    // usual listening ports (a hint only)
	JSON     bool     `yaml:"json"`     // the profile expects JSON lines
	Hint     string   `yaml:"hint"`     // what to do when the service runs but no log is readable
}

// Services is the parsed services file.
type Services struct {
	Services []Service `yaml:"services"`
}

// EmbeddedServices returns the service list built into the binary.
func EmbeddedServices() Services {
	s, err := ParseServices(servicesYAML)
	if err != nil {
		panic("catalogue/services.yaml: " + err.Error()) // caught by the tests
	}
	return s
}

// LoadServices reads a services file; a missing one gives the embedded copy.
func LoadServices(path string) (Services, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return EmbeddedServices(), nil
	}
	if err != nil {
		return EmbeddedServices(), err
	}
	s, err := ParseServices(b)
	if err != nil {
		return EmbeddedServices(), fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// ParseServices parses and checks a services file.
func ParseServices(b []byte) (Services, error) {
	var s Services
	if err := yaml.Unmarshal(b, &s); err != nil {
		return s, err
	}
	seen := map[string]bool{}
	for _, x := range s.Services {
		switch {
		case x.Name == "":
			return s, fmt.Errorf("a service has no name")
		case seen[x.Name]:
			return s, fmt.Errorf("service %q listed twice", x.Name)
		case !profileName.MatchString(x.Profile):
			return s, fmt.Errorf("service %q: profile %q", x.Name, x.Profile)
		case len(x.Logs) == 0:
			return s, fmt.Errorf("service %q has no logs", x.Name)
		}
		seen[x.Name] = true
	}
	return s, nil
}

// Profiles lists the distinct profiles the services pick, in file order.
func (s Services) Profiles() []string {
	var out []string
	for _, x := range s.Services {
		if !slices.Contains(out, x.Profile) {
			out = append(out, x.Profile)
		}
	}
	return out
}
