//go:build !(darwin || freebsd || netbsd || openbsd)

package main

// notifyInfo is a no-op: only BSD kernels have SIGINFO.
func notifyInfo(func()) func() { return func() {} }
