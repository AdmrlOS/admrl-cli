package main

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestServeStatusPrintsOnTrigger(t *testing.T) {
	trig, done := make(chan struct{}), make(chan struct{})
	prints := make(chan struct{}, 4)
	exited := make(chan struct{})
	go func() { serveStatus(done, trig, func() { prints <- struct{}{} }); close(exited) }()
	trig <- struct{}{}
	select {
	case <-prints:
	case <-time.After(5 * time.Second):
		t.Fatal("no print")
	}
	close(done)
	<-exited
	select {
	case trig <- struct{}{}:
		t.Fatal("served after done")
	default:
	}
	if len(prints) != 0 {
		t.Fatal("printed after done")
	}
}

func fakeTTY(t *testing.T, in io.ReadCloser) {
	old := isTerminal
	isTerminal = func(f any) bool { return f == in }
	t.Cleanup(func() { isTerminal = old })
}

func TestForwardEnterPrintsStatus(t *testing.T) {
	newEWFixture(t)
	pl, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := pl.Addr().String()
	pl.Close()
	pr, pw := io.Pipe()
	defer pw.Close()
	fakeTTY(t, pr)
	e := &env{stdin: pr, stdout: io.Discard, stderr: &lockedBuf{}, now: time.Now}
	if err := e.needStore(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.ctx = ctx
	done := make(chan error, 1)
	go func() { done <- e.edgewireCmd(ctx, []string{"forward", "--relay", "edge-1", "web", addr}) }()
	errs := e.stderr.(*lockedBuf)
	wait := func(s string) {
		t.Helper()
		for i := 0; i < 300 && !strings.Contains(errs.String(), s); i++ {
			time.Sleep(50 * time.Millisecond)
		}
		if !strings.Contains(errs.String(), s) {
			t.Fatalf("no %q in %q", s, errs.String())
		}
	}
	wait("(press Enter for path status)")
	_, _ = pw.Write([]byte("\n"))
	wait(", up ")
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	n := len(errs.String())
	_, _ = pw.Write([]byte("\n"))
	time.Sleep(200 * time.Millisecond)
	if len(errs.String()) != n {
		t.Fatalf("printed after return: %q", errs.String()[n:])
	}
}

func TestStdioHasNoStatusReader(t *testing.T) {
	newEWFixture(t)
	in := io.NopCloser(strings.NewReader("hello\n"))
	fakeTTY(t, in)
	var out lockedBuf
	code, errs := runWith(t, in, &out, "edgewire", "stdio", "--relay", "edge-1", "web")
	if code != 0 || out.String() != "hello\n" || strings.Contains(errs, "path status") || strings.Contains(errs, ", up ") {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errs)
	}
}
