package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/qdynamicsco/admrl-cli/internal/execclient/exectest"
	"github.com/qdynamicsco/admrl-cli/internal/execproto"
)

const (
	wxSession = "wx_0123456789abcdef0123"
	wdSession = "wd_0123456789abcdef0123"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// execFixture is a fake API plus a fake device on an embedded NATS.
type execFixture struct {
	api  *docAPI
	dev  *exectest.Device
	nats string
}

func newExecFixture(t *testing.T, session, mode string, script func(execproto.StartRequest, io.ReadWriter)) *execFixture {
	t.Helper()
	d := newDocAPI(t)
	d.devicesByName()
	url := startNATS(t)
	dev := exectest.StartDevice(t, url, testDevice, script)
	d.on("POST /v1/cli/workload/exec/session", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, "ok", map[string]any{
			"jwt": "eyJ0eX...kifQ.e30.c2ln", "session_id": session, "inbox_prefix": "_INBOX." + session,
			"device_id": testDevice, "device_name": "edge-1", "nats_urls": []string{url},
			"expires_at": time.Now().Add(time.Hour), "mode": mode,
		})
	})
	return &execFixture{api: d, dev: dev, nats: url}
}

func runWith(t *testing.T, stdin io.ReadCloser, stdout io.Writer, args ...string) (int, string) {
	t.Helper()
	var errb lockedBuf
	code := run(args, stdin, stdout, &errb)
	return code, errb.String()
}

func emptyStdin() io.ReadCloser { return io.NopCloser(strings.NewReader("")) }

func TestExecNonTTYByName(t *testing.T) {
	var start execproto.StartRequest
	f := newExecFixture(t, wxSession, "workload", func(st execproto.StartRequest, rw io.ReadWriter) {
		start = st
		exectest.Started(rw, false)
		_ = execproto.Write(rw, execproto.TypeStdout, []byte("out\n"))
		_ = execproto.Write(rw, execproto.TypeStderr, []byte("err\n"))
		exectest.Exit(rw, 3, 0)
	})
	var out lockedBuf
	code, errs := runWith(t, emptyStdin(), &out, "exec", "edge-1", "--relay", "--", "ls", "-l", "--all")
	if code != 3 || out.String() != "out\n" || errs != "err\n" {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errs)
	}
	if start.TTY || strings.Join(start.Cmd, " ") != "ls -l --all" || start.V != 1 {
		t.Errorf("start=%+v", start)
	}
	r := f.api.one("POST", "/v1/cli/workload/exec/session")
	if r.Header.Get("Authorization") != "Bearer admrl_cli_t" {
		t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
	}
	body := bodyJSON(t, r.Body)
	if body["device_id"] != testDevice || body["debug"] != false || body["pub_key"] == "" {
		t.Errorf("session request: %v", body)
	}
	if len(f.api.requests("GET", "/v1/devices")) != 1 {
		t.Error("the device name was not looked up once")
	}
}

func TestExecByUUIDNeedsNoLookupOrOrg(t *testing.T) {
	f := newExecFixture(t, wxSession, "workload", func(_ execproto.StartRequest, rw io.ReadWriter) {
		exectest.Started(rw, false)
		exectest.Exit(rw, 0, 0)
	})
	t.Setenv("ADMRL_ORG", "")
	// Drop the saved org: a UUID must still work.
	if err := saveCredsWithoutOrg(t, f.api); err != nil {
		t.Fatal(err)
	}
	code, errs := runWith(t, emptyStdin(), io.Discard, "exec", strings.ToUpper(testDevice), "--relay", "--", "true")
	if code != 0 {
		t.Fatalf("code=%d %s", code, errs)
	}
	if n := len(f.api.requests("GET", "/v1/devices")); n != 0 {
		t.Errorf("%d lookups for a UUID", n)
	}
}

func TestExecExitCodes(t *testing.T) {
	cases := []struct {
		name    string
		script  func(execproto.StartRequest, io.ReadWriter)
		want    int
		wantErr string
	}{
		{"signal exit", func(_ execproto.StartRequest, rw io.ReadWriter) {
			exectest.Started(rw, false)
			exectest.Exit(rw, 0, 15)
		}, 143, ""},
		{"no shell", func(_ execproto.StartRequest, rw io.ReadWriter) {
			exectest.ErrFrame(rw, execproto.CodeNoShell, "no shell in the image; try a command or --debug")
		}, 127, "no shell in the image"},
		{"busy", func(_ execproto.StartRequest, rw io.ReadWriter) {
			exectest.ErrFrame(rw, execproto.CodeBusy, "too many exec sessions")
		}, 125, "too many exec sessions"},
		{"transition", func(_ execproto.StartRequest, rw io.ReadWriter) {
			exectest.ErrFrame(rw, execproto.CodeWorkloadTransition, "the workload is restarting")
		}, 125, "workload is restarting"},
		{"closed early", func(_ execproto.StartRequest, rw io.ReadWriter) { exectest.Started(rw, false) }, 125, "ended before the command exited"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			newExecFixture(t, wxSession, "workload", c.script)
			code, errs := runWith(t, emptyStdin(), io.Discard, "exec", testDevice, "--relay", "--", "x")
			if code != c.want || !strings.Contains(errs, c.wantErr) {
				t.Fatalf("code=%d err=%q", code, errs)
			}
		})
	}
}

func TestExecStdinOnlyWithI(t *testing.T) {
	script := func(_ execproto.StartRequest, rw io.ReadWriter) {
		exectest.Started(rw, false)
		var got []byte
		for {
			f, err := execproto.Read(rw)
			if err != nil {
				return
			}
			if f.Type != execproto.TypeStdin {
				continue
			}
			if len(f.Payload) == 0 {
				_ = execproto.Write(rw, execproto.TypeStdout, []byte("got:"+string(got)))
				exectest.Exit(rw, 0, 0)
				return
			}
			got = append(got, f.Payload...)
		}
	}
	newExecFixture(t, wxSession, "workload", script)
	var out lockedBuf
	if code, e := runWith(t, io.NopCloser(strings.NewReader("data")), &out, "exec", testDevice, "--relay", "-i", "--", "cat"); code != 0 || out.String() != "got:data" {
		t.Fatalf("-i: %d %q %s", code, out.String(), e)
	}
	out = lockedBuf{}
	if code, e := runWith(t, io.NopCloser(strings.NewReader("data")), &out, "exec", testDevice, "--relay", "--", "cat"); code != 0 || out.String() != "got:" {
		t.Fatalf("no -i must not forward stdin: %d %q %s", code, out.String(), e)
	}
}

func TestExecDebugMode(t *testing.T) {
	var start execproto.StartRequest
	f := newExecFixture(t, wdSession, "debug", func(st execproto.StartRequest, rw io.ReadWriter) {
		start = st
		exectest.Started(rw, false)
		exectest.Exit(rw, 0, 0)
	})
	code, errs := runWith(t, emptyStdin(), io.Discard, "exec", testDevice, "--relay", "--debug", "-v", "--", "ls")
	if code != 0 || !strings.Contains(errs, "host-level") {
		t.Fatalf("code=%d %s", code, errs)
	}
	if body := bodyJSON(t, f.api.one("POST", "/v1/cli/workload/exec/session").Body); body["debug"] != true {
		t.Errorf("debug not requested: %v", body)
	}
	if strings.Join(start.Cmd, "") != "ls" {
		t.Errorf("start=%+v", start)
	}
}

func TestExecRefusesMismatchedSession(t *testing.T) {
	for _, c := range []struct {
		name, session, mode string
		args                []string
	}{
		{"workload asked, debug granted", wdSession, "debug", nil},
		{"debug asked, workload granted", wxSession, "workload", []string{"--debug"}},
		{"bad id", "ssh_0123456789abcdef0123", "workload", nil},
		{"mode disagrees with id", wxSession, "debug", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newExecFixture(t, c.session, c.mode, func(execproto.StartRequest, io.ReadWriter) { t.Error("session started") })
			args := append([]string{"exec", testDevice, "--relay"}, c.args...)
			code, errs := runWith(t, emptyStdin(), io.Discard, append(args, "--", "x")...)
			if code != 1 || !strings.Contains(errs, "admrl:") {
				t.Fatalf("code=%d %s", code, errs)
			}
			f.dev.Mu.Lock()
			defer f.dev.Mu.Unlock()
			if len(f.dev.Sessions) != 0 {
				t.Error("the relay was contacted")
			}
		})
	}
}

func TestExecAPIErrors(t *testing.T) {
	d := newDocAPI(t)
	d.devicesByName()
	d.json("POST /v1/cli/workload/exec/session", 403, map[string]any{"msg": "you do not have workload_exec access to this device"})
	code, errs := runWith(t, emptyStdin(), io.Discard, "exec", testDevice, "--", "x")
	if code != 1 || !strings.Contains(errs, "workload_exec access") {
		t.Fatalf("403: %d %s", code, errs)
	}
	d.json("POST /v1/cli/workload/exec/session", 409, map[string]any{"msg": "remote access is disabled for this fleet"})
	if code, errs := runWith(t, emptyStdin(), io.Discard, "exec", testDevice, "--", "x"); code != 1 || !strings.Contains(errs, "disabled") {
		t.Fatalf("disabled: %d %s", code, errs)
	}
	if code, errs := runWith(t, emptyStdin(), io.Discard, "exec", "no-such-device", "--", "x"); code != 1 || !strings.Contains(errs, "no device named") {
		t.Fatalf("unknown device: %d %s", code, errs)
	}
	d.json("POST /v1/cli/workload/exec/session", 401, map[string]any{"msg": "nope"})
	if code, errs := runWith(t, emptyStdin(), io.Discard, "exec", testDevice, "--no-login", "--", "x"); code != 1 || !strings.Contains(errs, "no longer valid") {
		t.Fatalf("401: %d %s", code, errs)
	}
}

func TestExecUsageErrors(t *testing.T) {
	newDocAPI(t)
	for _, args := range [][]string{
		{"exec"},
		{"exec", "a", "ls"},
		{"exec", "a", "b", "--", "ls"},
		{"exec", "--bogus", "a"},
		{"exec", "-t", "a", "--", "sh"}, // stdin is not a terminal
		{"exec", "a", "--relay", "--direct"},
		{"shell"},
		{"shell", "a", "b"},
		{"shell", "a", "--", "ls"},
	} {
		if code, errs := runWith(t, emptyStdin(), io.Discard, args...); code != 2 {
			t.Errorf("%v: code=%d %s", args, code, errs)
		}
	}
	if code, _ := runWith(t, emptyStdin(), io.Discard, "exec", "-h"); code != 0 {
		t.Error("exec -h")
	}
}

func TestUsageMentionsShellAndExec(t *testing.T) {
	_, _, e := cli(t, "--help")
	for _, w := range []string{"admrl shell", "admrl exec", "--debug", "127", "125"} {
		if !strings.Contains(e, w) {
			t.Errorf("usage missing %q", w)
		}
	}
}

// ---- terminal behaviour with stubbed terminal hooks ----

type fakeTerm struct {
	in, out       any
	mu            sync.Mutex
	raw, restored int
	rows, cols    int
	rawErr        error
}

func (ft *fakeTerm) install(t *testing.T) {
	t.Helper()
	oldT, oldR, oldS := isTerminal, makeRaw, termSize
	t.Cleanup(func() { isTerminal, makeRaw, termSize = oldT, oldR, oldS })
	isTerminal = func(f any) bool { return f == ft.in || f == ft.out }
	makeRaw = func(any) (func(), error) {
		ft.mu.Lock()
		defer ft.mu.Unlock()
		if ft.rawErr != nil {
			return nil, ft.rawErr
		}
		ft.raw++
		return func() { ft.mu.Lock(); ft.restored++; ft.mu.Unlock() }, nil
	}
	termSize = func(any) (int, int, error) {
		ft.mu.Lock()
		defer ft.mu.Unlock()
		return ft.rows, ft.cols, nil
	}
}

func (ft *fakeTerm) counts() (int, int) {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	return ft.raw, ft.restored
}

func ttyDevice(start *execproto.StartRequest, mu *sync.Mutex) func(execproto.StartRequest, io.ReadWriter) {
	return func(st execproto.StartRequest, rw io.ReadWriter) {
		mu.Lock()
		*start = st
		mu.Unlock()
		exectest.Started(rw, true)
		_ = execproto.Write(rw, execproto.TypeStdout, []byte("$ "))
		for {
			f, err := execproto.Read(rw)
			if err != nil {
				return
			}
			if f.Type == execproto.TypeStdin {
				if string(f.Payload) == "exit\n" {
					exectest.Exit(rw, 0, 0)
					return
				}
				if string(f.Payload) == "fail\n" {
					exectest.ErrFrame(rw, execproto.CodeWorkloadTransition, "the workload is restarting")
					return
				}
				_ = execproto.Write(rw, execproto.TypeStdout, f.Payload)
			}
		}
	}
}

func TestShellTTYRawModeAndRestore(t *testing.T) {
	var start execproto.StartRequest
	var mu sync.Mutex
	newExecFixture(t, wxSession, "workload", ttyDevice(&start, &mu))
	stdinR, stdinW := io.Pipe()
	defer stdinW.Close()
	var out lockedBuf
	ft := &fakeTerm{in: stdinR, out: &out, rows: 33, cols: 101}
	ft.install(t)
	t.Setenv("TERM", "screen-256color")

	done := make(chan int, 1)
	go func() { code, _ := runWith(t, stdinR, &out, "shell", "edge-1", "--relay"); done <- code }()
	waitUntil(t, func() bool { return strings.Contains(out.String(), "$ ") })
	if raw, restored := ft.counts(); raw != 1 || restored != 0 {
		t.Fatalf("while running raw=%d restored=%d", raw, restored)
	}
	_, _ = stdinW.Write([]byte("hi"))
	waitUntil(t, func() bool { return strings.HasSuffix(out.String(), "hi") })
	_, _ = stdinW.Write([]byte("exit\n"))
	if code := <-done; code != 0 {
		t.Fatalf("code=%d", code)
	}
	if raw, restored := ft.counts(); raw != 1 || restored != 1 {
		t.Errorf("raw=%d restored=%d", raw, restored)
	}
	mu.Lock()
	defer mu.Unlock()
	if !start.TTY || start.Rows != 33 || start.Cols != 101 || start.Term != "screen-256color" || len(start.Cmd) != 0 {
		t.Errorf("start=%+v", start)
	}
}

func TestShellRestoresOnRemoteError(t *testing.T) {
	var start execproto.StartRequest
	var mu sync.Mutex
	newExecFixture(t, wxSession, "workload", ttyDevice(&start, &mu))
	stdinR, stdinW := io.Pipe()
	defer stdinW.Close()
	var out lockedBuf
	ft := &fakeTerm{in: stdinR, out: &out, rows: 24, cols: 80}
	ft.install(t)
	done := make(chan int, 1)
	var errs string
	go func() { var c int; c, errs = runWith(t, stdinR, &out, "exec", testDevice, "--relay", "-t"); done <- c }()
	waitUntil(t, func() bool { return strings.Contains(out.String(), "$ ") })
	_, _ = stdinW.Write([]byte("fail\n"))
	if code := <-done; code != 125 || !strings.Contains(errs, "restarting") {
		t.Fatalf("code=%d %s", code, errs)
	}
	if raw, restored := ft.counts(); raw != 1 || restored != 1 {
		t.Errorf("raw=%d restored=%d", raw, restored)
	}
}

func TestShellRestoresOnPanic(t *testing.T) {
	var start execproto.StartRequest
	var mu sync.Mutex
	newExecFixture(t, wxSession, "workload", ttyDevice(&start, &mu))
	stdinR, stdinW := io.Pipe()
	defer stdinW.Close()
	ft := &fakeTerm{in: stdinR, rows: 24, cols: 80}
	out := &panicWriter{}
	ft.out = out
	ft.install(t)
	func() {
		defer func() {
			if recover() == nil {
				t.Error("expected a panic")
			}
		}()
		runWith(t, stdinR, out, "shell", testDevice, "--relay")
	}()
	if raw, restored := ft.counts(); raw != 1 || restored != 1 {
		t.Errorf("after panic raw=%d restored=%d", raw, restored)
	}
}

type panicWriter struct{ n atomic.Int32 }

func (p *panicWriter) Write(b []byte) (int, error) {
	if p.n.Add(1) > 0 {
		panic("boom")
	}
	return len(b), nil
}

func TestShellRawModeFailureIsNotFatal(t *testing.T) {
	var start execproto.StartRequest
	var mu sync.Mutex
	newExecFixture(t, wxSession, "workload", ttyDevice(&start, &mu))
	stdinR, stdinW := io.Pipe()
	defer stdinW.Close()
	var out lockedBuf
	ft := &fakeTerm{in: stdinR, out: &out, rows: 24, cols: 80, rawErr: io.ErrClosedPipe}
	ft.install(t)
	done := make(chan int, 1)
	var errs string
	go func() { var c int; c, errs = runWith(t, stdinR, &out, "shell", testDevice, "--relay"); done <- c }()
	waitUntil(t, func() bool { return strings.Contains(out.String(), "$ ") })
	_, _ = stdinW.Write([]byte("exit\n"))
	if code := <-done; code != 0 || !strings.Contains(errs, "raw mode") {
		t.Fatalf("code=%d %s", code, errs)
	}
}

func TestTerminalSizeFallback(t *testing.T) {
	old := termSize
	defer func() { termSize = old }()
	termSize = func(any) (int, int, error) { return 0, 0, io.EOF }
	e := &env{stdin: emptyStdin(), stdout: io.Discard}
	if r, c := e.terminalSize(); r != 24 || c != 80 {
		t.Errorf("%d x %d", r, c)
	}
}

func TestFdOfAndSignalNumber(t *testing.T) {
	if _, ok := fdOf(strings.NewReader("")); ok {
		t.Error("reader has no fd")
	}
	if isTerminal(strings.NewReader("")) {
		t.Error("reader is not a terminal")
	}
	if _, err := makeRaw(strings.NewReader("")); err == nil {
		t.Error("makeRaw on a non-file")
	}
	if _, _, err := termSize(strings.NewReader("")); err == nil {
		t.Error("termSize on a non-file")
	}
	for s, want := range map[string]byte{"int": 2, "hup": 1, "term": 15} {
		var got byte
		switch s {
		case "int":
			got = signalNumber(execSignals[0])
		case "hup":
			got = signalNumber(execSignals[2])
		case "term":
			got = signalNumber(execSignals[1])
		}
		if got != want {
			t.Errorf("%s: %d", s, got)
		}
	}
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

var _ = json.Marshal

// saveCredsWithoutOrg rewrites the stored login with no organisation.
func saveCredsWithoutOrg(t *testing.T, d *docAPI) error {
	t.Helper()
	e := &env{now: time.Now}
	if err := e.needStore(); err != nil {
		return err
	}
	c, err := e.store.Load()
	if err != nil {
		return err
	}
	c.Org = ""
	return e.store.Save(c)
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
