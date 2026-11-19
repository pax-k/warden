//go:build !linux

package setup

// nftables and rtnetlink exist only on Linux.
var (
	nftablesProbe func(table string) (string, error)
	datapathProbe func() ([]Hook, error)
)
