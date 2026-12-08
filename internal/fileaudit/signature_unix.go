//go:build darwin || linux

package fileaudit

import (
	"os"
	"syscall"
)

// errSymlink reports that O_NOFOLLOW refused to open a symbolic link.
var errSymlink = syscall.ELOOP

// fileOwner returns the Unix owner and group of info. The values are used only
// inside the package signature and are never returned to callers.
func fileOwner(info os.FileInfo) (uint32, uint32) {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint32(stat.Uid), uint32(stat.Gid)
	}
	return 0, 0
}

// openNoFollow opens path without following a final symbolic link and without
// blocking on a FIFO that replaced the file after Lstat.
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
