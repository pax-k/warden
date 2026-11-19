package packs

// The engines whose sections the shipped packs and these tests use; the
// daemon links them through cmd/warden/modules.go.
import (
	_ "github.com/pax-k/warden/internal/scan" // the yara section
	_ "github.com/pax-k/warden/modules/detector/pathprobe"
	_ "github.com/pax-k/warden/modules/detector/threshold"
	_ "github.com/pax-k/warden/modules/parser/uaclass"
)
