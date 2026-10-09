package execclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/qdynamicsco/admrl-cli/internal/api"
	"github.com/qdynamicsco/admrl-cli/internal/execclient/exectest"
	"github.com/qdynamicsco/admrl-cli/internal/execproto"
	"github.com/qdynamicsco/admrl-cli/internal/sshproxy"
)

const (
	devID = "6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f"
	sid   = "wx_0123456789abcdef0123"
)

// session opens an exec session through sshproxy with the exec subjects.
func session(t *testing.T, url string, mode sshproxy.Mode) *sshproxy.Session {
	t.Helper()
	issue := func(_ context.Context, device, _ string) (*api.SSHSession, error) {
		return &api.SSHSession{JWT: "eyJ0eX...kifQ.e30.c2ln", SessionID: sid, InboxPrefix: "_INBOX." + sid,
			DeviceID: device, NATSURLs: []string{url}, ExpiresAt: time.Now().Add(time.Hour)}, nil
	}
	s, err := sshproxy.OpenWith(context.Background(), issue, sshproxy.Options{
		DeviceID: devID, Mode: mode, Subjects: sshproxy.ExecSubjects, Insecure: true,
		STUN: []string{}, OfferTimeout: 300 * time.Millisecond, GatherTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

// exec runs p through the relay against a device running script.
func execRelay(t *testing.T, script func(execproto.StartRequest, io.ReadWriter), p Params) (Result, error) {
	t.Helper()
	url := startNATS(t)
	exectest.StartDevice(t, url, devID, script)
	s := session(t, url, sshproxy.RelayOnly)
	return runVia(t, s, p)
}

func runVia(t *testing.T, s *sshproxy.Session, p Params) (Result, error) {
	t.Helper()
	var res Result
	var rerr error
	done := make(chan error, 1)
	go func() {
		done <- s.Run(context.Background(), func(stream io.ReadWriteCloser) error {
			res, rerr = Run(context.Background(), stream, p)
			return nil
		})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("transport: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("exec did not finish")
	}
	return res, rerr
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// ---- tests over the relay ----

func TestNonTTYOutputAndExitCode(t *testing.T) {
	var out, errb syncBuf
	var gotStart execproto.StartRequest
	res, err := execRelay(t, func(st execproto.StartRequest, rw io.ReadWriter) {
		gotStart = st
		exectest.Started(rw, false)
		_ = execproto.Write(rw, execproto.TypeStdout, []byte("hello "))
		_ = execproto.Write(rw, execproto.TypeStderr, []byte("warn\n"))
		_ = execproto.Write(rw, execproto.TypeStdout, []byte("world\n"))
		exectest.Exit(rw, 3, 0)
	}, Params{
		Start:  execproto.StartRequest{Cmd: []string{"echo", "hi"}},
		Stdout: &out, Stderr: &errb,
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.String() != "hello world\n" || errb.String() != "warn\n" {
		t.Errorf("stdout=%q stderr=%q", out.String(), errb.String())
	}
	if res.Code() != 3 || ExitCode(res, err) != 3 {
		t.Errorf("code=%d", res.Code())
	}
	if gotStart.V != 1 || gotStart.TTY || strings.Join(gotStart.Cmd, " ") != "echo hi" {
		t.Errorf("start = %+v", gotStart)
	}
	if res.Started.Container != "default-workload" || res.Started.Shell != "/bin/ash" {
		t.Errorf("started = %+v", res.Started)
	}
}

func TestStdinForwardedAndEOF(t *testing.T) {
	var out syncBuf
	var mu sync.Mutex
	var in bytes.Buffer
	res, err := execRelay(t, func(_ execproto.StartRequest, rw io.ReadWriter) {
		exectest.Started(rw, false)
		for {
			f, err := execproto.Read(rw)
			if err != nil {
				return
			}
			if f.Type != execproto.TypeStdin {
				continue
			}
			if len(f.Payload) == 0 { // EOF
				mu.Lock()
				_ = execproto.Write(rw, execproto.TypeStdout, bytes.ToUpper(in.Bytes()))
				mu.Unlock()
				exectest.Exit(rw, 0, 0)
				return
			}
			mu.Lock()
			in.Write(f.Payload)
			mu.Unlock()
		}
	}, Params{
		Start:  execproto.StartRequest{Cmd: []string{"tr"}},
		Stdin:  strings.NewReader("abc\ndef\n"),
		Stdout: &out,
	})
	if err != nil || res.Code() != 0 {
		t.Fatalf("%v %d", err, res.Code())
	}
	if out.String() != "ABC\nDEF\n" {
		t.Errorf("out=%q", out.String())
	}
}

func TestLargeStdinIsChunkedWithinMaxPayload(t *testing.T) {
	payload := bytes.Repeat([]byte("x"), 300_000)
	var total int
	var maxFrame int
	var out syncBuf
	res, err := execRelay(t, func(_ execproto.StartRequest, rw io.ReadWriter) {
		exectest.Started(rw, false)
		for {
			f, err := execproto.Read(rw)
			if err != nil {
				return
			}
			if len(f.Payload) == 0 {
				_ = execproto.Write(rw, execproto.TypeStdout, []byte(strings.Repeat("y", 1)))
				exectest.Exit(rw, 0, 0)
				return
			}
			total += len(f.Payload)
			maxFrame = max(maxFrame, len(f.Payload))
		}
	}, Params{Start: execproto.StartRequest{Cmd: []string{"cat"}}, Stdin: bytes.NewReader(payload), Stdout: &out})
	if err != nil || res.Code() != 0 {
		t.Fatalf("%v", err)
	}
	if total != len(payload) || maxFrame > execproto.MaxPayload {
		t.Errorf("total=%d max=%d", total, maxFrame)
	}
}

func TestTTYResizeAndSignalsAndStart(t *testing.T) {
	resize := make(chan Size)
	sigs := make(chan byte)
	var out syncBuf
	gotResize := make(chan [2]int, 4)
	gotSignal := make(chan byte, 4)
	var start execproto.StartRequest
	var startMu sync.Mutex
	stdinR, stdinW := io.Pipe()
	defer stdinW.Close()

	type outcome struct {
		res Result
		err error
	}
	oc := make(chan outcome, 1)
	url := startNATS(t)
	exectest.StartDevice(t, url, devID, func(st execproto.StartRequest, rw io.ReadWriter) {
		startMu.Lock()
		start = st
		startMu.Unlock()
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
			case execproto.TypeSignal:
				gotSignal <- f.Payload[0]
			case execproto.TypeStdin:
				if string(f.Payload) == "exit\n" {
					_ = execproto.Write(rw, execproto.TypeStdout, []byte("logout\r\n"))
					exectest.Exit(rw, 0, 0)
					return
				}
				_ = execproto.Write(rw, execproto.TypeStdout, f.Payload) // pty echo
			}
		}
	})
	s := session(t, url, sshproxy.RelayOnly)
	go func() {
		res, err := runVia(t, s, Params{
			Start: execproto.StartRequest{TTY: true, Rows: 40, Cols: 120, Term: "xterm-256color", Env: []string{"LANG=C.UTF-8"}},
			Stdin: stdinR, Stdout: &out, Resize: resize, Signals: sigs,
		})
		oc <- outcome{res, err}
	}()

	resize <- Size{50, 200}
	if r := <-gotResize; r != [2]int{50, 200} {
		t.Errorf("resize = %v", r)
	}
	sigs <- execproto.SigTERM
	if g := <-gotSignal; g != execproto.SigTERM {
		t.Errorf("signal = %d", g)
	}
	_, _ = stdinW.Write([]byte("ls\n"))
	waitFor(t, func() bool { return strings.Contains(out.String(), "ls\n") })
	_, _ = stdinW.Write([]byte("exit\n"))
	o := <-oc
	if o.err != nil || o.res.Code() != 0 || !o.res.Started.TTY {
		t.Fatalf("%+v", o)
	}
	if !strings.HasPrefix(out.String(), "$ ") || !strings.HasSuffix(out.String(), "logout\r\n") {
		t.Errorf("out=%q", out.String())
	}
	startMu.Lock()
	defer startMu.Unlock()
	if !start.TTY || start.Rows != 40 || start.Cols != 120 || start.Term != "xterm-256color" || len(start.Env) != 1 || len(start.Cmd) != 0 {
		t.Errorf("start=%+v", start)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

func TestExitBySignal(t *testing.T) {
	res, err := execRelay(t, func(_ execproto.StartRequest, rw io.ReadWriter) {
		exectest.Started(rw, false)
		exectest.Exit(rw, 0, 9)
	}, Params{Start: execproto.StartRequest{Cmd: []string{"sleep", "9"}}})
	if err != nil || ExitCode(res, err) != 137 {
		t.Fatalf("code=%d err=%v", ExitCode(res, err), err)
	}
}

func TestErrorMapping(t *testing.T) {
	cases := []struct {
		code, msg string
		want      int
	}{
		{execproto.CodeNoShell, "no shell found; try a command or --debug", 127},
		{execproto.CodeNoWorkload, "no workload", 125},
		{execproto.CodeWorkloadTransition, "workload is restarting", 125},
		{execproto.CodeDisabled, "remote access is disabled", 125},
		{execproto.CodeBusy, "too many sessions", 125},
		{execproto.CodeBadRequest, "bad", 125},
		{execproto.CodeExecFailed, "crun failed", 125},
		{execproto.CodeTimeout, "no START", 125},
	}
	for _, c := range cases {
		t.Run(c.code, func(t *testing.T) {
			res, err := execRelay(t, func(_ execproto.StartRequest, rw io.ReadWriter) { exectest.ErrFrame(rw, c.code, c.msg) },
				Params{Start: execproto.StartRequest{}})
			var re *RemoteError
			if !errors.As(err, &re) || re.Code() != c.code || re.Error() != c.msg {
				t.Fatalf("err=%v", err)
			}
			if got := ExitCode(res, err); got != c.want {
				t.Errorf("exit=%d want %d", got, c.want)
			}
		})
	}
}

func TestErrorAfterStarted(t *testing.T) {
	var out syncBuf
	_, err := execRelay(t, func(_ execproto.StartRequest, rw io.ReadWriter) {
		exectest.Started(rw, true)
		_ = execproto.Write(rw, execproto.TypeStdout, []byte("partial"))
		exectest.ErrFrame(rw, execproto.CodeWorkloadTransition, "the workload is restarting")
	}, Params{Start: execproto.StartRequest{TTY: true}, Stdout: &out})
	var re *RemoteError
	if !errors.As(err, &re) || re.Code() != execproto.CodeWorkloadTransition || out.String() != "partial" {
		t.Fatalf("err=%v out=%q", err, out.String())
	}
}

func TestDeviceClosesWithoutExit(t *testing.T) {
	res, err := execRelay(t, func(_ execproto.StartRequest, rw io.ReadWriter) { exectest.Started(rw, false) },
		Params{Start: execproto.StartRequest{Cmd: []string{"x"}}})
	if err == nil || !strings.Contains(err.Error(), "ended before the command exited") || ExitCode(res, err) != 125 {
		t.Fatalf("err=%v", err)
	}
}

func TestOnStartedRunsBeforeOutput(t *testing.T) {
	var order []string
	var mu sync.Mutex
	w := writerFunc(func(p []byte) { mu.Lock(); order = append(order, "out:"+string(p)); mu.Unlock() })
	_, err := execRelay(t, func(_ execproto.StartRequest, rw io.ReadWriter) {
		exectest.Started(rw, false)
		_ = execproto.Write(rw, execproto.TypeStdout, []byte("x"))
		exectest.Exit(rw, 0, 0)
	}, Params{
		Start: execproto.StartRequest{Cmd: []string{"x"}}, Stdout: w,
		OnStarted: func(s execproto.Started) { mu.Lock(); order = append(order, "started:"+s.Shell); mu.Unlock() },
	})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(order, ",") != "started:/bin/ash,out:x" {
		t.Errorf("order=%v", order)
	}
}

type writerFunc func([]byte)

func (f writerFunc) Write(p []byte) (int, error) { f(p); return len(p), nil }

func TestRelayRefused(t *testing.T) {
	url := startNATS(t)
	d := exectest.StartDevice(t, url, devID, func(execproto.StartRequest, io.ReadWriter) {})
	d.Mu.Lock()
	d.AnswerRelay = "ssh disabled"
	d.Mu.Unlock()
	s := session(t, url, sshproxy.RelayOnly)
	err := s.Run(context.Background(), func(io.ReadWriteCloser) error { t.Error("stream opened"); return nil })
	if err == nil || !strings.Contains(err.Error(), "ssh disabled") {
		t.Fatalf("err=%v", err)
	}
}

// The exec subjects bind the session in the subject, the relay request has
// an empty body, and an unanswered direct offer falls back to the relay.
func TestExecSubjectsAndFallback(t *testing.T) {
	url := startNATS(t)
	d := exectest.StartDevice(t, url, devID, func(_ execproto.StartRequest, rw io.ReadWriter) { exectest.Started(rw, false); exectest.Exit(rw, 0, 0) })
	s := session(t, url, sshproxy.Auto)
	res, err := runVia(t, s, Params{Start: execproto.StartRequest{Cmd: []string{"true"}}})
	if err != nil || res.Code() != 0 {
		t.Fatalf("%v", err)
	}
	select {
	case subj := <-d.OfferSeen:
		if subj != "cmd."+devID+".exec."+sid+".offer" {
			t.Errorf("offer subject %q", subj)
		}
	default:
		t.Error("no direct offer was made")
	}
	d.Mu.Lock()
	defer d.Mu.Unlock()
	if len(d.RelayBody) != 1 || d.RelayBody[0] != "" || d.Sessions[0] != sid {
		t.Errorf("relay body=%q sessions=%v", d.RelayBody, d.Sessions)
	}
}

// ---- in-memory tests (net.Pipe) ----

func pipeDevice(t *testing.T, script func(net.Conn)) io.ReadWriteCloser {
	t.Helper()
	c, d := net.Pipe()
	go func() { defer d.Close(); script(d) }()
	return c
}

func TestStartValidationFailsBeforeWriting(t *testing.T) {
	c, d := net.Pipe()
	defer d.Close()
	_, err := Run(context.Background(), c, Params{Start: execproto.StartRequest{Env: []string{"bad"}}})
	if err == nil || !strings.Contains(err.Error(), "environment") {
		t.Fatalf("err=%v", err)
	}
}

func TestProtocolErrors(t *testing.T) {
	t.Run("first frame not STARTED", func(t *testing.T) {
		c := pipeDevice(t, func(d net.Conn) {
			_, _ = execproto.Read(d)
			_ = execproto.Write(d, execproto.TypeStdout, []byte("x"))
		})
		if _, err := Run(context.Background(), c, Params{}); err == nil || !strings.Contains(err.Error(), "expected STARTED") {
			t.Fatalf("err=%v", err)
		}
	})
	t.Run("bad STARTED json", func(t *testing.T) {
		c := pipeDevice(t, func(d net.Conn) {
			_, _ = execproto.Read(d)
			_ = execproto.Write(d, execproto.TypeStarted, []byte("{"))
		})
		if _, err := Run(context.Background(), c, Params{}); err == nil || !strings.Contains(err.Error(), "STARTED") {
			t.Fatalf("err=%v", err)
		}
	})
	t.Run("bad EXIT json", func(t *testing.T) {
		c := pipeDevice(t, func(d net.Conn) {
			_, _ = execproto.Read(d)
			exectest.Started(d, false)
			_ = execproto.Write(d, execproto.TypeExit, []byte("nope"))
		})
		if _, err := Run(context.Background(), c, Params{}); err == nil || !strings.Contains(err.Error(), "EXIT") {
			t.Fatalf("err=%v", err)
		}
	})
	t.Run("unreadable ERROR still maps", func(t *testing.T) {
		c := pipeDevice(t, func(d net.Conn) {
			_, _ = execproto.Read(d)
			_ = execproto.Write(d, execproto.TypeError, []byte("nope"))
		})
		res, err := Run(context.Background(), c, Params{})
		var re *RemoteError
		if !errors.As(err, &re) || ExitCode(res, err) != 125 {
			t.Fatalf("err=%v", err)
		}
	})
	t.Run("unexpected frame type after STARTED", func(t *testing.T) {
		c := pipeDevice(t, func(d net.Conn) {
			_, _ = execproto.Read(d)
			exectest.Started(d, false)
			_ = execproto.Write(d, execproto.TypeResize, execproto.ResizePayload(1, 1))
		})
		if _, err := Run(context.Background(), c, Params{}); err == nil || !strings.Contains(err.Error(), "unexpected frame") {
			t.Fatalf("err=%v", err)
		}
	})
	t.Run("oversize frame from device", func(t *testing.T) {
		c := pipeDevice(t, func(d net.Conn) {
			_, _ = execproto.Read(d)
			exectest.Started(d, false)
			_, _ = d.Write([]byte{execproto.TypeStdout, 0, 1, 0, 1})
		})
		if _, err := Run(context.Background(), c, Params{}); !errors.Is(err, execproto.ErrFrameTooLarge) {
			t.Fatalf("err=%v", err)
		}
	})
	t.Run("closed before STARTED", func(t *testing.T) {
		c := pipeDevice(t, func(d net.Conn) { _, _ = execproto.Read(d) })
		if _, err := Run(context.Background(), c, Params{}); err == nil || !strings.Contains(err.Error(), "waiting for the device") {
			t.Fatalf("err=%v", err)
		}
	})
}

func TestStderrFallsBackToStdout(t *testing.T) {
	var out syncBuf
	c := pipeDevice(t, func(d net.Conn) {
		_, _ = execproto.Read(d)
		exectest.Started(d, false)
		_ = execproto.Write(d, execproto.TypeStderr, []byte("e"))
		_ = execproto.Write(d, execproto.TypeStdout, nil)
		exectest.Exit(d, 0, 0)
	})
	if _, err := Run(context.Background(), c, Params{Stdout: &out}); err != nil || out.String() != "e" {
		t.Fatalf("%v %q", err, out.String())
	}
}

func TestOutputWriteErrorEndsRun(t *testing.T) {
	c := pipeDevice(t, func(d net.Conn) {
		_, _ = execproto.Read(d)
		exectest.Started(d, false)
		_ = execproto.Write(d, execproto.TypeStdout, []byte("x"))
		_, _ = io.Copy(io.Discard, d)
	})
	_, err := Run(context.Background(), c, Params{Stdout: errWriter{}})
	if err == nil || !strings.Contains(err.Error(), "write output") {
		t.Fatalf("err=%v", err)
	}
}

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }

func TestContextCancelEndsRun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	c := pipeDevice(t, func(d net.Conn) {
		_, _ = execproto.Read(d)
		exectest.Started(d, true)
		_, _ = io.Copy(io.Discard, d)
	})
	done := make(chan error, 1)
	go func() { _, err := Run(ctx, c, Params{}); done <- err }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || ExitCode(Result{}, err) != 125 {
			t.Fatalf("err=%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run ignored cancellation")
	}
}

func TestResultCode(t *testing.T) {
	if (Result{Exit: execproto.Exit{Code: 0, Signal: 2}}).Code() != 130 || (Result{Exit: execproto.Exit{Code: 7}}).Code() != 7 {
		t.Error("Code()")
	}
	if ExitCode(Result{}, errors.New("x")) != 125 {
		t.Error("generic error code")
	}
}

// startNATS runs an embedded NATS server and returns its URL.
func startNATS(t *testing.T) string {
	t.Helper()
	s, err := server.NewServer(&server.Options{Host: "127.0.0.1", Port: -1, NoLog: true, NoSigs: true})
	if err != nil {
		t.Fatal(err)
	}
	go s.Start()
	if !s.ReadyForConnections(5 * time.Second) {
		t.Fatal("nats not ready")
	}
	t.Cleanup(s.Shutdown)
	return s.ClientURL()
}
