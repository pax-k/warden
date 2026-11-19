package ctl

// SetHardenRoot points GET /v1/harden/plan at a test file system and
// returns a func that restores it.
func SetHardenRoot(root string) func() {
	old := hardenRoot
	hardenRoot = root
	return func() { hardenRoot = old }
}
