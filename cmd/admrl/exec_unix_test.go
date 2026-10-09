//go:build unix

package main

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/qdynamicsco/admrl-cli/internal/execclient/exectest"
	"github.com/qdynamicsco/admrl-cli/internal/execproto"
)

func TestShellSIGWINCHSendsResize(t *testing.T) {
	gotResize := make(chan [2]int, 4)
	script := func(_ execproto.StartRequest, rw io.ReadWriter) {
		exectest.Started(rw, true)
		_ = execproto.Write(rw, execproto.TypeStdout, []byte("$ "))
		for {
			f, err := execproto.Read(rw)
			if err != nil {
				return
			}
			switch f.Type {
			case execproto.TypeResize:
				r, c, _ := execproto.ParseResize(f.Payload)
				gotResize <- [2]int{r, c}
			case execproto.TypeStdin:
				exectest.Exit(rw, 0, 0)
				return
			}
		}
	}
	newExecFixture(t, wxSession, "workload", script)
	stdinR, stdinW := io.Pipe()
	defer stdinW.Close()
	var out lockedBuf
	ft := &fakeTerm{in: stdinR, out: &out, rows: 24, cols: 80}
	ft.install(t)
	done := make(chan int, 1)
	go func() { c, _ := runWith(t, stdinR, &out, "shell", testDevice, "--relay"); done <- c }()
	waitUntil(t, func() bool { return strings.Contains(out.String(), "$ ") })

	ft.mu.Lock()
	ft.rows, ft.cols = 55, 211
	ft.mu.Unlock()
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGWINCH); err != nil {
		t.Fatal(err)
	}
	if r := <-gotResize; r != [2]int{55, 211} {
		t.Errorf("resize=%v", r)
	}
	_, _ = stdinW.Write([]byte("x"))
	if code := <-done; code != 0 {
		t.Fatalf("code=%d", code)
	}
}

// Without a terminal, SIGINT is forwarded to the remote process.
func TestExecNonTTYForwardsSIGINT(t *testing.T) {
	var mu sync.Mutex
	got := []byte{}
	script := func(_ execproto.StartRequest, rw io.ReadWriter) {
		exectest.Started(rw, false)
		_ = execproto.Write(rw, execproto.TypeStdout, []byte("ready\n"))
		for {
			f, err := execproto.Read(rw)
			if err != nil {
				return
			}
			if f.Type == execproto.TypeSignal {
				mu.Lock()
				got = append(got, f.Payload...)
				mu.Unlock()
				exectest.Exit(rw, 0, int(f.Payload[0]))
				return
			}
		}
	}
	newExecFixture(t, wxSession, "workload", script)
	var out lockedBuf
	done := make(chan int, 1)
	go func() {
		c, _ := runWith(t, emptyStdin(), &out, "exec", testDevice, "--relay", "--", "sleep", "99")
		done <- c
	}()
	waitUntil(t, func() bool { return strings.Contains(out.String(), "ready") })
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	if code := <-done; code != 130 {
		t.Fatalf("code=%d", code)
	}
	mu.Lock()
	defer mu.Unlock()
	if string(got) != string([]byte{execproto.SigINT}) {
		t.Errorf("signals=%v", got)
	}
}

// Before the session runs, SIGINT just ends the command.
func TestExecSIGTERMDuringSetupCancels(t *testing.T) {
	d := newDocAPI(t)
	d.devicesByName()
	release := make(chan struct{})
	d.on("POST /v1/cli/workload/exec/session", func(w http.ResponseWriter, r *http.Request) {
		<-release
	})
	defer close(release)
	done := make(chan int, 1)
	go func() { c, _ := runWith(t, emptyStdin(), io.Discard, "exec", testDevice, "--", "x"); done <- c }()
	waitUntil(t, func() bool { return len(d.requests("POST", "/v1/cli/workload/exec/session")) == 1 })
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if code := <-done; code == 0 {
		t.Fatal("expected a failure exit")
	}
}
