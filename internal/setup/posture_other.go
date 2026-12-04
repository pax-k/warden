//go:build !linux

package setup

// nftables exists only on Linux.
var nftChains func() ([]NFTChain, error)
