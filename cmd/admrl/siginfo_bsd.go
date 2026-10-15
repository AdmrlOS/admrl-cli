//go:build darwin || freebsd || netbsd || openbsd

package main

import (
	"os"
	"os/signal"
	"syscall"
)

// notifyInfo calls ping on every SIGINFO (Ctrl-T) until the returned func runs.
func notifyInfo(ping func()) func() {
	ch, fin := make(chan os.Signal, 1), make(chan struct{})
	signal.Notify(ch, syscall.SIGINFO)
	go func() {
		for {
			select {
			case <-ch:
				ping()
			case <-fin:
				return
			}
		}
	}()
	return func() { signal.Stop(ch); close(fin) }
}
