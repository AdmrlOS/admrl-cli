package main

import (
	"io"
	"testing"
	"time"
)

func TestSSHLegacyRescueCompatibility(t *testing.T) {
	f := newEWFixture(t)
	f.mu.Lock()
	f.legacyRescue = true
	f.mu.Unlock()
	pr, pw := io.Pipe()
	defer pw.Close()
	var out lockedBuf
	done := make(chan int, 1)
	go func() { code, _ := runWith(t, pr, &out, "ssh-proxy", "--relay", testDevice); done <- code }()
	go func() { _, _ = pw.Write([]byte("SSH-2.0-legacy")) }()
	deadline := time.Now().Add(15 * time.Second)
	for out.String() != "SSH-2.0-legacy" && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if out.String() != "SSH-2.0-legacy" {
		t.Fatalf("out=%q", out.String())
	}
	pw.Close()
	if code := <-done; code != 0 {
		t.Fatalf("code=%d", code)
	}
}

func TestExecLegacyRescueCompatibility(t *testing.T) {
	for _, debug := range []bool{false, true} {
		f := newEWFixture(t)
		f.mu.Lock()
		f.legacyRescue = true
		f.mu.Unlock()
		args := []string{"exec", "edge-1", "--relay"}
		if debug {
			args = append(args, "--debug")
		}
		args = append(args, "--", "ls")
		var out lockedBuf
		code, errs := runWith(t, emptyStdin(), &out, args...)
		if code != 3 || out.String() != "out\n" {
			t.Fatalf("debug=%v code=%d out=%q err=%q", debug, code, out.String(), errs)
		}
	}
}
