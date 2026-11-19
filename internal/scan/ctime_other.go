//go:build !linux

package scan

import (
	"io/fs"
	"syscall"
)

// changeID is the file's inode change time and inode number (see the
// Linux version); scans run on Linux, this serves development on macOS.
func changeID(fi fs.FileInfo) (int64, uint64) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0
	}
	return st.Ctimespec.Sec*1e9 + st.Ctimespec.Nsec, st.Ino
}
