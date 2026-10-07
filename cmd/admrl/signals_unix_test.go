//go:build unix

package main

import (
	"context"
	"os/signal"
	"syscall"
	"testing"
	"time"
)

// Bug 36: OpenSSH sends SIGHUP to the ProxyCommand when ssh exits; it must
// cancel the context (so the relay publishes its EOF marker) rather than
// kill the process.
func TestSIGHUPEndsTheCommandCleanly(t *testing.T) {
	ctx, stop := signal.NotifyContext(context.Background(), shutdownSignals...)
	defer stop()
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("SIGHUP did not cancel the command context")
	}
}
