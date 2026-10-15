//go:build darwin || freebsd || netbsd || openbsd

package main

import (
	"syscall"
	"testing"
	"time"
)

func TestNotifyInfoPingsOnSIGINFO(t *testing.T) {
	got := make(chan struct{}, 1)
	stop := notifyInfo(func() { got <- struct{}{} })
	defer stop()
	_ = syscall.Kill(syscall.Getpid(), syscall.SIGINFO)
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("SIGINFO did not ping")
	}
}
