//go:build unix

package web

import "golang.org/x/sys/unix"

// freeBytes is how much room is left where path lives; ok is false when
// the file system says nothing useful (then nothing is held against the
// caller).
func freeBytes(path string) (uint64, bool) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil || st.Bsize <= 0 {
		return 0, false
	}
	return st.Bavail * uint64(st.Bsize), true // #nosec G115 -- a block size is never negative here
}
