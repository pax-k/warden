//go:build !linux

package enforcer

import (
	"fmt"
	"net"
	"os"
)

// checkPeer is a no-op outside Linux; socket file permissions still apply.
func checkPeer(net.Conn, []uint32) error { return nil }

// checkRootDir only checks the mode outside Linux (development builds).
func checkRootDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("socket directory %s must be a directory not writable by group or others", dir)
	}
	return nil
}
