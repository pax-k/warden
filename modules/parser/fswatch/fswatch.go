// Package fswatch is parser.fswatch (I8b): it turns source.fswatch records
// into file.created events. The path is attacker-chosen text (a file name
// an upload picked); it is kept as a field, bounded, and never opened.
package fswatch

import (
	"context"
	"errors"
	"path/filepath"
	"strings"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

const (
	tag     = "fswatch" // source.fswatch's records
	maxPath = 4096
)

func init() {
	module.Register("parser.fswatch", func() module.Module { return &Parser{} })
	module.DeclareSends("parser.fswatch", module.SendsNothing, "")
}

// Parser implements module.Parser.
type Parser struct{}

func (*Parser) Provision(context.Context, module.Deps, module.Config) error { return nil }

func (*Parser) Accepts(r *model.RawRecord) bool { return r.Tag == tag }

func (*Parser) Parse(r *model.RawRecord) ([]model.Event, error) {
	p := r.Line
	if len(p) > maxPath || !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsRune(p, 0) {
		return nil, errors.New("parser.fswatch: not an absolute, clean path")
	}
	op := r.Meta["op"]
	if op != "moved" {
		op = "written"
	}
	return []model.Event{{ID: model.NewID(r.Time), Time: r.Time, Source: r.Source, Kind: model.KindFileCreated, Raw: p,
		Fields: map[string]string{model.FieldFile: p, model.FieldOp: op}}}, nil
}
