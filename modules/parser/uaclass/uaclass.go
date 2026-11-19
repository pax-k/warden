// Package uaclass sorts HTTP User-Agent strings into coarse classes that rules
// and the evidence builder can use: scanner, tool, bot, browser, empty, other.
//
// Classification is by case-insensitive substring, in class order: the first
// class with a matching marker wins. Scanners are only recognised by explicit
// markers (they often pretend to be browsers otherwise), so "browser" means
// "claims to be a browser", not "is a person".
package uaclass

import (
	"sync/atomic"
	_ "embed"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// Classes, in the order they are checked.
const (
	Empty   = "empty"
	Scanner = "scanner"
	Tool    = "tool"
	Bot     = "bot"
	Browser = "browser"
	Other   = "other"
)

// Class lists the markers for one class.
type Class struct {
	Name    string   `yaml:"name"`
	Markers []string `yaml:"markers"` // lower-case substrings
}

// Default is the built-in table. Keep markers specific: a too-short marker
// (e.g. "bot") would misfile scanners that mention it.
// PackYAML is the built-in "ua-classes" rule pack the Default table comes from.
//
//go:embed pack.yaml
var PackYAML []byte

// Default is the built-in table, read from PackYAML.
var Default = mustLoadDefault()

func mustLoadDefault() []Class {
	var p struct {
		Classes []Class `yaml:"ua_classes"`
	}
	if err := yaml.Unmarshal(PackYAML, &p); err != nil || len(p.Classes) == 0 {
		panic(fmt.Sprintf("uaclass: built-in pack is invalid: %v", err))
	}
	return p.Classes
}

// Classifier classifies User-Agent strings with a table.
type Classifier struct{ classes []Class }

// New returns a classifier for the given table (Default if nil).
func New(table []Class) *Classifier {
	if table == nil {
		table = Default
	}
	cs := make([]Class, len(table))
	for i, c := range table {
		ms := make([]string, len(c.Markers))
		for j, m := range c.Markers {
			ms[j] = strings.ToLower(m)
		}
		cs[i] = Class{Name: c.Name, Markers: ms}
	}
	return &Classifier{classes: cs}
}

// Classify returns the class of ua.
func (c *Classifier) Classify(ua string) string {
	ua = strings.TrimSpace(ua)
	if ua == "" || ua == "-" {
		return Empty
	}
	lower := strings.ToLower(ua)
	for _, cl := range c.classes {
		for _, m := range cl.Markers {
			if strings.Contains(lower, m) {
				return cl.Name
			}
		}
	}
	return Other
}

// std is the shared classifier: operator packs' classes first (G6a), then
// the built-in table. Swapped whole on a pack reload.
var std atomic.Pointer[Classifier]

func init() { std.Store(New(nil)) }

// Classify uses the shared table.
func Classify(ua string) string { return std.Load().Classify(ua) }

// SetPackClasses puts operator packs' classes ahead of the built-in table
// (nil goes back to the built-in table alone).
func SetPackClasses(cs []Class) {
	std.Store(New(append(append([]Class{}, cs...), Default...)))
}
