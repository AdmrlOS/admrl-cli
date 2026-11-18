//go:build !(linux || darwin || freebsd || netbsd || openbsd)

package discovery

import "syscall"

func reuseControl(string, string, syscall.RawConn) error { return nil }
