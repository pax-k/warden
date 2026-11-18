package enforcer

import (
	"fmt"
	"net"
	"slices"

	"golang.org/x/sys/unix"
)

// checkPeer verifies the connecting process's uid via SO_PEERCRED.
func checkPeer(c net.Conn, allowed []uint32) error {
	if len(allowed) == 0 {
		return nil // rely on socket file permissions
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("not a unix connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if cerr != nil {
		return cerr
	}
	if cred.Uid == 0 || slices.Contains(allowed, cred.Uid) {
		return nil
	}
	return fmt.Errorf("uid %d not allowed", cred.Uid)
}
