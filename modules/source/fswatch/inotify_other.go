//go:build !linux

package fswatch

import (
	"context"
	"errors"

	"github.com/pax-k/warden/pkg/model"
)

// Run needs inotify, which only Linux has.
func (s *Source) Run(context.Context, func(model.RawRecord) bool) error {
	return errors.New("source.fswatch: inotify needs Linux")
}
