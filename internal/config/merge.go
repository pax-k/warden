package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/catalogue"
)

// A config is built from layers, merged in this order:
//
//	base → the profiles warden.yaml names → conf.d/*.yaml → warden.yaml
//
// Maps merge deep, a later scalar wins, lists append, and a value tagged
// `!replace` replaces what the earlier layers set instead of merging with
// it. Profiles and conf.d files go through the same code. A warden.yaml
// without `profiles:` and without a conf.d directory loads exactly as one
// file, as before profiles existed.

// ReplaceTag on a value replaces the earlier layers' value.
const ReplaceTag = "!replace"

// BaseProfile is merged first whenever warden.yaml names profiles.
const BaseProfile = "base"

// Layer is one config fragment and where it came from.
type Layer struct {
	Source string // "profile ssh", "/etc/warden/conf.d/10-web.yaml", ...
	Data   []byte
}

// ProfileFunc returns a profile's YAML and where it was read from. Tests
// replace it.
var ProfileFunc = catalogue.Profile

// ConfDir is the directory of fragments next to a config file.
func ConfDir(path string) string { return filepath.Join(filepath.Dir(path), "conf.d") }

// Layers reads the config file at path and every layer it pulls in, in
// merge order.
func Layers(path string) ([]Layer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	main := Layer{Source: path, Data: b}
	out, err := ProfileLayers(b)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	frags, err := confFragments(ConfDir(path))
	if err != nil {
		return nil, err
	}
	out = append(out, frags...)
	return append(out, main), nil
}

// ProfileLayers returns the profiles a warden.yaml names, base first.
func ProfileLayers(b []byte) ([]Layer, error) {
	profiles, err := profileNames(b)
	if err != nil {
		return nil, err
	}
	var out []Layer
	for _, p := range profiles {
		data, src, err := ProfileFunc(p)
		if err != nil {
			return nil, fmt.Errorf("profile %q: %w", p, err)
		}
		out = append(out, Layer{Source: "profile " + p + " (" + src + ")", Data: data})
	}
	return out, nil
}

// profileNames is base plus the profiles the file names, in order, each
// once. A file that names none gets none, not even base.
func profileNames(b []byte) ([]string, error) {
	var head struct {
		Profiles []string `yaml:"profiles"`
	}
	if err := yaml.Unmarshal(b, &head); err != nil {
		return nil, err
	}
	if len(head.Profiles) == 0 {
		return nil, nil
	}
	out := []string{BaseProfile}
	for _, p := range head.Profiles {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out, nil
}

func confFragments(dir string) ([]Layer, error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Layer
	for _, e := range ents { // ReadDir sorts by name
		n := e.Name()
		if e.IsDir() || strings.HasPrefix(n, ".") || (!strings.HasSuffix(n, ".yaml") && !strings.HasSuffix(n, ".yml")) {
			continue
		}
		p := filepath.Join(dir, n)
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		out = append(out, Layer{Source: p, Data: b})
	}
	return out, nil
}

// Merged is the result of merging layers.
type Merged struct {
	Root   *yaml.Node // a mapping node
	origin map[*yaml.Node]string
}

// Merge merges layers in order. Only the last layer may name profiles.
func Merge(layers []Layer) (*Merged, error) {
	m := &Merged{origin: map[*yaml.Node]string{}}
	for i, l := range layers {
		var doc yaml.Node
		if err := yaml.Unmarshal(l.Data, &doc); err != nil {
			return nil, fmt.Errorf("%s: %w", l.Source, err)
		}
		if doc.Kind == 0 || len(doc.Content) == 0 {
			continue // empty or only comments
		}
		root := doc.Content[0]
		if root.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("%s: the top level must be a map", l.Source)
		}
		if i < len(layers)-1 && mapValue(root, "profiles") != nil {
			return nil, fmt.Errorf("%s: only warden.yaml may name profiles", l.Source)
		}
		m.mark(root, l.Source)
		m.Root = merge(m.Root, root)
	}
	if m.Root == nil {
		m.Root = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	}
	stripReplace(m.Root)
	return m, nil
}

func (m *Merged) mark(n *yaml.Node, src string) {
	m.origin[n] = src
	for _, c := range n.Content {
		m.mark(c, src)
	}
}

// Source returns the layer a node came from.
func (m *Merged) Source(n *yaml.Node) string { return m.origin[n] }

func merge(dst, src *yaml.Node) *yaml.Node {
	if dst == nil || src.Tag == ReplaceTag {
		return src
	}
	switch {
	case dst.Kind == yaml.MappingNode && src.Kind == yaml.MappingNode:
		for i := 0; i+1 < len(src.Content); i += 2 {
			k, v := src.Content[i], src.Content[i+1]
			if j := mapIndex(dst, k.Value); j >= 0 {
				dst.Content[j+1] = merge(dst.Content[j+1], v)
			} else {
				dst.Content = append(dst.Content, k, v)
			}
		}
		return dst
	case dst.Kind == yaml.SequenceNode && src.Kind == yaml.SequenceNode:
		dst.Content = append(dst.Content, src.Content...)
		return dst
	case src.Kind == yaml.ScalarNode && src.Tag == "!!null" && dst.Kind != yaml.ScalarNode:
		// `key:` with nothing after it adds nothing to a map or list.
		return dst
	default:
		return src
	}
}

func mapIndex(n *yaml.Node, key string) int {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return i
		}
	}
	return -1
}

func mapValue(n *yaml.Node, key string) *yaml.Node {
	if i := mapIndex(n, key); i >= 0 {
		return n.Content[i+1]
	}
	return nil
}

func stripReplace(n *yaml.Node) {
	if n.Tag == ReplaceTag {
		n.Tag = ""
	}
	for _, c := range n.Content {
		stripReplace(c)
	}
}

// Explain renders the merged config as YAML with the source of each value
// as a comment on its line.
func (m *Merged) Explain() ([]byte, error) {
	m.annotate(m.Root)
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(m.Root); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func (m *Merged) annotate(n *yaml.Node) {
	n.HeadComment, n.LineComment, n.FootComment = "", "", ""
	n.Style &^= yaml.FlowStyle
	switch n.Kind {
	case yaml.ScalarNode, yaml.AliasNode:
		n.LineComment = m.origin[n]
	case yaml.MappingNode, yaml.SequenceNode:
		if len(n.Content) == 0 {
			n.Style |= yaml.FlowStyle // [] and {} stay on their key's line
			n.LineComment = m.origin[n]
		}
		for _, c := range n.Content {
			m.annotate(c)
		}
		if n.Kind == yaml.MappingNode {
			for i := 0; i < len(n.Content); i += 2 {
				n.Content[i].LineComment = "" // the comment goes on the value
			}
		}
	}
}

// Explain loads the config at path with every layer and returns the merged
// result annotated with where each value came from, and the layers read.
func Explain(path string) ([]byte, []Layer, error) {
	layers, err := Layers(path)
	if err != nil {
		return nil, nil, err
	}
	m, err := Merge(layers)
	if err != nil {
		return nil, layers, err
	}
	if _, err := parseNode(m.Root); err != nil {
		return nil, layers, err
	}
	out, err := m.Explain()
	return out, layers, err
}
