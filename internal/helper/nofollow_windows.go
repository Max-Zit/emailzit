//go:build windows

package helper

import "os"

// noFollow: the helper runs only on Linux (tests on Windows).
const noFollow = 0

// noBlock: see noFollow.
const noBlock = 0

// ownedByRoot: no owner to check on Windows (tests only); never trusted.
func ownedByRoot(os.FileInfo) bool { return false }
