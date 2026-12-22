//go:build !windows

package helper

import (
	"os"
	"syscall"
)

// noFollow makes OpenFile refuse a symbolic link.
const noFollow = syscall.O_NOFOLLOW

// noBlock makes OpenFile return instead of waiting for the other end of a
// FIFO: a planted FIFO would otherwise hang the helper for ever.
const noBlock = syscall.O_NONBLOCK

// ownedByRoot reports whether a file belongs to root and has no second
// name (a hard link from elsewhere).
func ownedByRoot(st os.FileInfo) bool {
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && sys.Uid == 0 && sys.Nlink == 1
}
