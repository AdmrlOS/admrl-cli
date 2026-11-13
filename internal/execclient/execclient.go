// Package execclient speaks the workload exec protocol over an established
// device stream (see internal/execproto): it sends START, forwards stdin,
// resize events and signals, and writes STDOUT/STDERR until EXIT or ERROR.
package execclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/qdynamicsco/admrl-cli/internal/execproto"
)

// Exit codes (kubectl/docker style): the process's own code, 128+signal
// when it was killed, 127 when the device found no shell, 125 for every
// other failure of the exec machinery.
const (
	CodeNoShell = 127
	CodeFailure = 125
)

// Size is a terminal size.
type Size struct{ Rows, Cols int }

// Params describes one exec.
type Params struct {
	Start execproto.StartRequest
	// Stdin is forwarded as STDIN frames; nil sends EOF straight away.
	Stdin io.Reader
	// Stdout receives STDOUT frames, Stderr STDERR frames (non-tty).
	Stdout, Stderr io.Writer
	// Resize events become RESIZE frames (tty).
	Resize <-chan Size
	// Signals (execproto.Sig*) become SIGNAL frames.
	Signals <-chan byte
	// OnStarted runs once, before any output is written.
	OnStarted func(execproto.Started)
	// Begin, when set, replaces the START frame: it writes whatever opens the
	// stream (a developer-session RUN frame, or nothing when an earlier hop
	// already did). With Begin set a missing STARTED frame is accepted and
	// the first frame is treated as output.
	Begin func(w io.Writer) error
}

// Result is the outcome of a completed exec.
type Result struct {
	Started execproto.Started
	Exit    execproto.Exit
}

// Code is the process exit status: the exit code, or 128+signal.
func (r Result) Code() int {
	if r.Exit.Signal > 0 {
		return 128 + r.Exit.Signal
	}
	return r.Exit.Code
}

// RemoteError is an ERROR frame from the device.
type RemoteError struct{ Err execproto.Error }

func (e *RemoteError) Error() string { return e.Err.Error() }

// Code is the ERROR code ("no_shell", "busy", ...).
func (e *RemoteError) Code() string { return e.Err.Code }

// ExitCode maps the outcome of Run to a process exit status.
func ExitCode(res Result, err error) int {
	if err == nil {
		return res.Code()
	}
	var re *RemoteError
	if errors.As(err, &re) && re.Code() == execproto.CodeNoShell {
		return CodeNoShell
	}
	return CodeFailure
}

// Run executes p over stream and closes stream before returning. It
// returns a *RemoteError for an ERROR frame, ctx.Err() if cancelled, and
// another error for protocol or transport failures.
func Run(ctx context.Context, stream io.ReadWriteCloser, p Params) (Result, error) {
	var res Result
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { <-ctx.Done(); _ = stream.Close() }()
	defer stream.Close()

	var wmu sync.Mutex
	send := func(typ byte, payload []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		return execproto.Write(stream, typ, payload)
	}

	wmu.Lock()
	var err error
	if p.Begin != nil {
		err = p.Begin(stream)
	} else {
		err = execproto.WriteStart(stream, p.Start)
	}
	wmu.Unlock()
	if err != nil {
		return res, fmt.Errorf("start: %w", err)
	}

	first, err := execproto.Read(stream)
	if err != nil {
		return res, readErr(ctx, err, "waiting for the device to start the session")
	}
	var pending *execproto.Frame
	switch first.Type {
	case execproto.TypeStarted:
		if err := json.Unmarshal(first.Payload, &res.Started); err != nil {
			return res, fmt.Errorf("bad STARTED frame: %w", err)
		}
	case execproto.TypeError:
		return res, remoteErr(first.Payload)
	default:
		if p.Begin == nil {
			return res, fmt.Errorf("protocol error: expected STARTED, got frame 0x%02x", first.Type)
		}
		pending = &first
	}
	if p.OnStarted != nil {
		p.OnStarted(res.Started)
	}

	// Input side. These goroutines end when the stream closes (write
	// errors) or ctx ends; a blocked Stdin.Read cannot be interrupted and
	// is abandoned (the process is about to exit).
	go pumpStdin(ctx, p.Stdin, send)
	if p.Resize != nil {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case sz, ok := <-p.Resize:
					if !ok {
						return
					}
					if send(execproto.TypeResize, execproto.ResizePayload(sz.Rows, sz.Cols)) != nil {
						return
					}
				}
			}
		}()
	}
	if p.Signals != nil {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case sig, ok := <-p.Signals:
					if !ok {
						return
					}
					if send(execproto.TypeSignal, []byte{sig}) != nil {
						return
					}
				}
			}
		}()
	}

	for {
		var f execproto.Frame
		if pending != nil {
			f, pending = *pending, nil
		} else if f, err = execproto.Read(stream); err != nil {
			return res, readErr(ctx, err, "the session ended before the command exited")
		}
		switch f.Type {
		case execproto.TypeStdout:
			if err := writeAll(p.Stdout, f.Payload); err != nil {
				return res, fmt.Errorf("write output: %w", err)
			}
		case execproto.TypeStderr:
			w := p.Stderr
			if w == nil {
				w = p.Stdout
			}
			if err := writeAll(w, f.Payload); err != nil {
				return res, fmt.Errorf("write output: %w", err)
			}
		case execproto.TypeExit:
			if err := json.Unmarshal(f.Payload, &res.Exit); err != nil {
				return res, fmt.Errorf("bad EXIT frame: %w", err)
			}
			return res, nil
		case execproto.TypeError:
			return res, remoteErr(f.Payload)
		default:
			return res, fmt.Errorf("protocol error: unexpected frame 0x%02x from the device", f.Type)
		}
	}
}

func writeAll(w io.Writer, b []byte) error {
	if w == nil || len(b) == 0 {
		return nil
	}
	_, err := w.Write(b)
	return err
}

func remoteErr(payload []byte) error {
	var e execproto.Error
	if err := json.Unmarshal(payload, &e); err != nil {
		return &RemoteError{execproto.Error{Code: "unknown", Message: "the device reported an error that could not be read"}}
	}
	return &RemoteError{e}
}

func readErr(ctx context.Context, err error, what string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrClosedPipe) {
		return fmt.Errorf("%s (connection closed)", what)
	}
	return fmt.Errorf("%s: %w", what, err)
}

// pumpStdin forwards r as STDIN frames, then the zero-length EOF frame.
func pumpStdin(ctx context.Context, r io.Reader, send func(byte, []byte) error) {
	if r != nil {
		buf := make([]byte, 32<<10)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				if send(execproto.TypeStdin, buf[:n]) != nil {
					return
				}
			}
			if err != nil {
				break
			}
			if ctx.Err() != nil {
				return
			}
		}
	}
	_ = send(execproto.TypeStdin, nil)
}
