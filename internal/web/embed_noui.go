//go:build !ui

package web

import "io/fs"

// Built without the "ui" tag: no dashboard assets (see `make build-ui`).
func embeddedAssets() fs.FS { return nil }
