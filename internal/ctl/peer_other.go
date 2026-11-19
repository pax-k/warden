//go:build !linux

package ctl

import "net"

// peerUID is Linux-only (SO_PEERCRED); elsewhere the actor is plain "ctl".
func peerUID(net.Conn) (uint32, bool) { return 0, false }
