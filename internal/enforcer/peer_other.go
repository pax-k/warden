//go:build !linux

package enforcer

import "net"

// checkPeer is a no-op outside Linux; socket file permissions still apply.
func checkPeer(net.Conn, []uint32) error { return nil }
