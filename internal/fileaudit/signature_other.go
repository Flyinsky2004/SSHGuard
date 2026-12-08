//go:build !darwin && !linux

package fileaudit

import (
	"errors"
	"os"
)

// errSymlink has no platform-specific value outside macOS and Linux.
var errSymlink = errors.New("fileaudit: symbolic link")

// fileOwner reports no owner information on unsupported platforms.
func fileOwner(os.FileInfo) (uint32, uint32) {
	return 0, 0
}

// openNoFollow falls back to a normal open; the Lstat check in readSignature
// still rejects symlinks in the common case.
func openNoFollow(path string) (*os.File, error) {
	return os.Open(path)
}
