//go:build !(linux || darwin || freebsd || netbsd || openbsd)

package identity

import "os"

func openNoFollow(p string) (*os.File, error) { return os.Open(p) }

// syncDir is a no-op where directories cannot be fsynced (windows).
func syncDir(string) error { return nil }
