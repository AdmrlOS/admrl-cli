//go:build unix

package cli

import (
	"context"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/build"
)

// blockingRunner stands for a running container: it waits for the
// interrupt and records that the container was told to stop.
type blockingRunner struct {
	started chan struct{}
	stopped chan struct{}
}

func (b *blockingRunner) Run(ctx context.Context, _ []string, _ []byte, line func(string)) (int, error) {
	line(`{"stage":"pull","message":"pulling 2 image(s)"}`)
	close(b.started)
	<-ctx.Done()
	close(b.stopped) // ExecRunner calls Kill here (TestExecRunnerInterruptKills)
	return -1, ctx.Err()
}

// Ctrl-C during the container run stops it and exits 130 without a message
// or an output file.
func TestBuildCtrlC(t *testing.T) {
	w := newBuildWorld(t)
	br := &blockingRunner{started: make(chan struct{}), stopped: make(chan struct{})}
	buildTestDeps.runner = func(build.Engine, string) build.Runner { return br }
	type result struct {
		code     int
		out, err string
	}
	done := make(chan result, 1)
	go func() {
		code, out, e := w.run("build", "--api", w.api(), "--pair-url", "https://dash.example/p", "--board", "x86")
		done <- result{code, out, e}
	}()
	select {
	case <-br.started:
	case <-time.After(10 * time.Second):
		t.Fatal("container did not start")
	}
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	select {
	case <-br.stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the container was not stopped on Ctrl-C")
	}
	select {
	case r := <-done:
		if r.code != 130 || r.out != "" || strings.Contains(r.err, "context canceled") {
			t.Errorf("code %d stdout %q stderr %q", r.code, r.out, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("build did not end")
	}
}
