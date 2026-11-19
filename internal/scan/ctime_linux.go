//go:build linux

package scan

import (
	"io/fs"
	"syscall"
)

// changeID is the file's inode change time and inode number. Unlike
// mtime, no user can set ctime, so an edit hidden with `touch -r` still
// changes it.
func changeID(fi fs.FileInfo) (int64, uint64) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0
	}
	return st.Ctim.Sec*1e9 + st.Ctim.Nsec, st.Ino
}
