//go:build unix

package core

import "golang.org/x/sys/unix"

// diskFree is the bytes an unprivileged process can still write in dir.
func diskFree(dir string) (uint64, bool) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, false
	}
	return uint64(st.Bavail) * uint64(st.Bsize), true //nolint:unconvert // field types differ per OS
}
