//go:build !unix

package web

// freeBytes has no answer on a system the server does not run on (the
// tests build for Windows); the caller then checks nothing.
func freeBytes(string) (uint64, bool) { return 0, false }
