//go:build !linux

package setup

// nftables and rtnetlink exist only on Linux.
var (
	nftablesProbe func() (string, error)
	datapathProbe func() ([]Hook, error)
)
