//go:build !linux

package setup

var nftablesCheck func() error // nftables exists only on Linux
