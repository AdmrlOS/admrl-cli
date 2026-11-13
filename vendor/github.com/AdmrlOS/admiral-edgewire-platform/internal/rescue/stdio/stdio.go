// Package stdio serves the internal rescue application's stdio targets: a
// session stream connected to the stdin/stdout of a process compiled into
// the device (sshd stdio, workload exec, debug). Customers never reach it.
package stdio

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"sync"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/session"
)

// Target is one rescue target. Cmd builds the process; stdio targets are
// built-ins of the device, never configured by customers.
type Target struct {
	ID  string
	Cmd func(ctx context.Context) *exec.Cmd
}

// Targets is the allowlist keyed by target id. Absent means denied.
type Targets map[string]Target

// Validate checks every entry.
func (ts Targets) Validate() error {
	for id, t := range ts {
		if id != t.ID {
			return fmt.Errorf("stdio: target key %q != id %q", id, t.ID)
		}
		if t.Cmd == nil {
			return errors.New("stdio: target needs a command")
		}
	}
	return nil
}

// Allow adapts the allowlist to session.Config.Allow.
func (ts Targets) Allow(id string) bool { _, ok := ts[id]; return ok }

// DefaultMaxStdio is the default cap on concurrent processes per session.
const DefaultMaxStdio = 8

// Options tunes Serve.
type Options struct {
	// MaxStdio caps concurrent processes for the session (default
	// DefaultMaxStdio). Streams beyond it are rejected with Busy, so one
	// client cannot fork-bomb the device through a shell target.
	MaxStdio int
}

// Serve accepts streams from a device-side session until it ends and runs
// the matching target for each. Flows are not offered.
func Serve(ctx context.Context, s session.Session, ts Targets, o Options) error {
	if o.MaxStdio <= 0 {
		o.MaxStdio = DefaultMaxStdio
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, o.MaxStdio)
	for {
		c, id, err := s.AcceptStream(ctx)
		if err != nil {
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			t, ok := ts[id]
			if !ok {
				_ = session.Reject(c, session.TargetDenied)
				return
			}
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			default:
				_ = session.Reject(c, session.Busy)
				return
			}
			Run(ctx, c, t)
		}()
	}
}

// stdioWaitDelay bounds how long Wait lingers for output pipes after the
// process is gone (a grandchild that escaped the group could hold them).
const stdioWaitDelay = 2 * time.Second

// Run connects an accepted stream to the process of t until either ends.
func Run(ctx context.Context, c net.Conn, t Target) {
	cmd := t.Cmd(ctx)
	ownGroup(cmd)
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = stdioWaitDelay
	}
	if cmd.Cancel != nil { // built with CommandContext: cancel kills the group, not just the leader
		cmd.Cancel = func() error { killGroup(cmd); return nil }
	}
	// Output goes through a plain writer so that Wait owns that copy: once
	// the leader exits, Wait gives the output WaitDelay to drain and then
	// closes the pipe, even if a child that escaped the group still holds it.
	// Input is copied by hand because Wait cannot interrupt a read on the
	// session stream; closing c below does.
	cmd.Stdout = c
	in, err := cmd.StdinPipe()
	if err != nil || cmd.Start() != nil {
		_ = session.Reject(c, session.TargetUnreachable)
		return
	}
	if err := ack(c); err != nil {
		killGroup(cmd)
		_ = cmd.Wait()
		return
	}
	done := make(chan struct{})
	go func() { // client -> process
		defer close(done)
		_, _ = io.Copy(in, &killOnError{r: c, kill: func() { killGroup(cmd) }})
		_ = in.Close()
	}()
	_ = cmd.Wait()
	killGroup(cmd) // the leader is gone: take any children with it
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	_ = c.Close() // releases the input copy
	<-done
}

// killOnError reads from the client stream and, on a read error that is not
// a clean end of input (a reset stream or a dead session), kills the target:
// nobody is left to read its output. A clean EOF is a half-close and lets the
// process finish.
type killOnError struct {
	r    io.Reader
	kill func()
}

func (k *killOnError) Read(p []byte) (int, error) {
	n, err := k.r.Read(p)
	if err != nil && err != io.EOF {
		k.kill()
	}
	return n, err
}

// ack confirms an accepted session stream; plain conns need no ack.
func ack(c net.Conn) error {
	if a, ok := c.(interface{ Ack() error }); ok {
		return a.Ack()
	}
	return nil
}
