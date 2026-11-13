package devsync

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/devsync/wire"
	"github.com/qdynamicsco/admrl-cli/internal/execclient"
	"github.com/qdynamicsco/admrl-cli/internal/execproto"
)

type harness struct {
	d      *fakeDevice
	eng    *Engine
	dm     *Daemon
	sock   string
	root   string
	cancel context.CancelFunc
	done   chan error
	evMu   sync.Mutex
	evs    []Event
}

func (h *harness) events(name string) int {
	h.evMu.Lock()
	defer h.evMu.Unlock()
	n := 0
	for _, e := range h.evs {
		if e.Event == name {
			n++
		}
	}
	return n
}

func startDaemon(t *testing.T) *harness {
	t.Helper()
	h := &harness{d: newFakeDevice(t), done: make(chan error, 1)}
	h.root = t.TempDir()
	write(t, h.root, "main.go", "package main")
	write(t, h.root, "sub/x.txt", "x")
	sockDir, err := os.MkdirTemp("", "dvs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	h.sock = filepath.Join(sockDir, "dev-test.sock")
	h.dm = NewDaemon("test", h.sock)
	h.eng = NewEngine(EngineConfig{
		Dir: t.TempDir(), Mounts: []MountSpec{{Local: h.root, Dest: mnt}}, Dial: h.d.dial,
		Hello: wire.Hello{Mode: wire.ModeDev, UserHint: "dan"},
		Poll:  20 * time.Millisecond, Debounce: 5 * time.Millisecond, RenewEvery: 50 * time.Millisecond,
		Sink: func(e Event) {
			h.evMu.Lock()
			h.evs = append(h.evs, e)
			h.evMu.Unlock()
			h.dm.Sink(e)
		},
	})
	h.dm.Engine = h.eng
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	t.Cleanup(cancel)
	if _, err := h.eng.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := h.eng.SyncAll(ctx, ""); err != nil {
		t.Fatal(err)
	}
	l, err := Listen(h.sock)
	if err != nil {
		t.Skipf("unix sockets unavailable: %v", err)
	}
	go func() { h.done <- h.dm.Serve(ctx, l) }()
	return h
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestDaemonStatusWatchSyncAndRenew(t *testing.T) {
	h := startDaemon(t)
	ctx := testCtx(t)
	r, err := Ask(ctx, h.sock, Request{Op: "status"}, nil)
	if err != nil || r.Status == nil || !r.Status.Connected || !r.Status.Synced || !r.Status.Daemon || r.Status.Mounts[0].Files != 2 || r.Status.Session == "" {
		t.Fatalf("status %+v %v", r.Status, err)
	}
	// A subscriber sees the watcher pick up a local change.
	got := make(chan Event, 64)
	wctx, wcancel := context.WithCancel(ctx)
	go func() { _ = Watch(wctx, h.sock, func(e Event) { got <- e }) }()
	time.Sleep(100 * time.Millisecond)
	write(t, h.root, "main.go", "package main // changed")
	waitFor(t, "applied event", func() bool {
		select {
		case e := <-got:
			return e.Event == "applied" && e.Files == 1
		default:
			return false
		}
	})
	wcancel()
	h.d.mu.Lock()
	last := h.d.applies[len(h.d.applies)-1]
	h.d.mu.Unlock()
	if len(last.Ops) != 1 || last.Ops[0].Path != "main.go" {
		t.Fatalf("delta %+v", last)
	}
	waitFor(t, "renew", func() bool { h.d.mu.Lock(); defer h.d.mu.Unlock(); return h.d.renews >= 2 })
	// Explicit sync through the socket with nothing pending.
	var evs []string
	if _, err := Ask(ctx, h.sock, Request{Op: "sync"}, func(e Event) { evs = append(evs, e.Event) }); err != nil || !strings.Contains(strings.Join(evs, ","), "synced") {
		t.Fatalf("sync %v %v", evs, err)
	}
	if _, err := Ask(ctx, h.sock, Request{Op: "bogus"}, nil); err == nil {
		t.Fatal("unknown op accepted")
	}
}

func TestDaemonRunFlushesThenProxies(t *testing.T) {
	h := startDaemon(t)
	h.d.runHandler = func(r wire.Run, s io.ReadWriteCloser) {
		defer s.Close()
		execFrame(s, execproto.TypeStdout, []byte("out:"+strings.Join(r.Cmd, " ")))
		execFrame(s, execproto.TypeStderr, []byte("err"))
		execFrame(s, execproto.TypeExit, execproto.Exit{Code: 7})
	}
	write(t, h.root, "new.go", "package x") // pending change, flushed before RUN
	var out, errb bytes.Buffer
	run := wire.Run{Cmd: []string{"go", "test"}}
	res, err := AskRun(testCtx(t), h.sock, Request{Run: &run}, nil, execclient.Params{Stdout: &out, Stderr: &errb})
	if err != nil || execclient.ExitCode(res, err) != 7 || out.String() != "out:go test" || errb.String() != "err" {
		t.Fatalf("run %v %v %q %q", res, err, out.String(), errb.String())
	}
	h.d.mu.Lock()
	defer h.d.mu.Unlock()
	if len(h.d.runs) != 1 {
		t.Fatal("RUN not sent")
	}
	paths := ""
	for _, a := range h.d.applies {
		for _, o := range a.Ops {
			paths += o.Path + ","
		}
	}
	if !strings.Contains(paths, "new.go") {
		t.Fatalf("pending delta not flushed before RUN: %s", paths)
	}
	// --no-sync skips the flush; a refusal comes back as a failure before any frames.
	h.d.runHandler = nil
	if _, err := AskRun(testCtx(t), h.sock, Request{NoSync: true}, nil, execclient.Params{}); err == nil || !strings.Contains(err.Error(), "without a command") {
		t.Fatalf("missing command: %v", err)
	}
}

func TestDaemonEnd(t *testing.T) {
	h := startDaemon(t)
	var evs []Event
	r, err := Ask(testCtx(t), h.sock, Request{Op: "end", ApplyParked: true}, func(e Event) { evs = append(evs, e) })
	if err != nil || r.Event == nil || r.Event.Reason != "user" {
		t.Fatalf("end %+v %v", r, err)
	}
	select {
	case err := <-h.done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("daemon did not exit after end")
	}
	h.d.mu.Lock()
	if len(h.d.ended) != 1 || !h.d.ended[0].ApplyParked {
		t.Fatalf("END %+v", h.d.ended)
	}
	h.d.mu.Unlock()
	if _, err := os.Stat(h.sock); !os.IsNotExist(err) {
		t.Fatal("socket not removed")
	}
	if _, err := Ask(testCtx(t), h.sock, Request{Op: "status"}, nil); !errors.Is(err, ErrNoDaemon) {
		t.Fatalf("after end: %v", err)
	}
}

func TestDaemonReconnectsAfterLinkLoss(t *testing.T) {
	h := startDaemon(t)
	h.d.conns[0].Close()
	// Backoff is 1 s for the first attempt.
	waitFor(t, "reconnect", func() bool { return h.events("reconnected") == 1 })
	h.d.mu.Lock()
	n, hellos := len(h.d.manifests), len(h.d.hello)
	h.d.mu.Unlock()
	if n < 2 || hellos != 2 {
		t.Fatalf("manifest must be resent on a new HELLO: manifests=%d hellos=%d", n, hellos)
	}
	r, err := Ask(testCtx(t), h.sock, Request{Op: "status"}, nil)
	if err != nil || !r.Status.Connected {
		t.Fatalf("status after reconnect %+v %v", r.Status, err)
	}
}

func TestDaemonStopsWhenDeviceRefuses(t *testing.T) {
	h := startDaemon(t)
	h.d.mu.Lock()
	h.d.ready = func(wire.Hello) (wire.Ready, *wire.Error) { return wire.Ready{}, &wire.Error{Code: wire.CodeExpired} }
	h.d.mu.Unlock()
	h.d.conns[0].Close()
	select {
	case err := <-h.done:
		var re *RemoteError
		if !errors.As(err, &re) || ExitCode(err) != ExitExpired {
			t.Fatalf("daemon error %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("daemon kept running after expiry")
	}
}

func TestListenReplacesStaleSocketButNotLiveOne(t *testing.T) {
	dir, err := os.MkdirTemp("", "dvs")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "x.sock")
	l, err := Listen(sock)
	if err != nil {
		t.Skipf("unix sockets unavailable: %v", err)
	}
	if _, err := Listen(sock); err == nil {
		t.Fatal("second daemon allowed")
	}
	l.Close()
	// A daemon that died without cleaning up leaves a stale socket file.
	raw, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	raw.(*net.UnixListener).SetUnlinkOnClose(false)
	raw.Close()
	if _, err := os.Stat(sock); err != nil {
		t.Skip("platform removed the socket file itself")
	}
	l2, err := Listen(sock)
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	l2.Close()
}

func TestSessionFileAndPaths(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "d")
	if _, err := LoadSession(dir); !os.IsNotExist(err) {
		t.Fatalf("missing: %v", err)
	}
	s := &SessionFile{Device: "x", Session: "dv_1", Mounts: []MountSpec{{Local: "/a", Dest: "/opt"}}, Restart: "never"}
	if err := s.Save(dir); err != nil {
		t.Fatal(err)
	}
	got, err := LoadSession(dir)
	if err != nil || got.Session != "dv_1" || got.Mounts[0].Dest != "/opt" {
		t.Fatalf("%+v %v", got, err)
	}
	_ = os.WriteFile(filepath.Join(dir, "opt.idx"), nil, 0o600)
	if err := RemoveSession(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSession(dir); !os.IsNotExist(err) {
		t.Fatal("session file survived")
	}
	_ = os.WriteFile(SessionFilePath(dir), []byte("{"), 0o600)
	if _, err := LoadSession(dir); err == nil {
		t.Fatal("corrupt session file accepted")
	}
	if DeviceKey("my dev/1.admrl") != "my_dev_1" {
		t.Fatal(DeviceKey("my dev/1.admrl"))
	}
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")
	if p := SocketPath("fridge"); p != filepath.Join("/run/user/1000", "admrl", "dev-fridge.sock") {
		t.Fatal(p)
	}
	if p := SocketPath(strings.Repeat("u", 120)); len(p) > 100 {
		t.Fatalf("long socket path kept: %d", len(p))
	}
	t.Setenv("XDG_RUNTIME_DIR", "")
	if p := SocketPath("fridge"); !strings.HasPrefix(p, os.TempDir()) {
		t.Fatal(p)
	}
	if d, err := StateDir("fridge"); err != nil || !strings.HasSuffix(filepath.ToSlash(d), "admrl/dev/fridge") {
		t.Fatalf("%s %v", d, err)
	}
}

func TestEngineWatchRefusedTreeIsReported(t *testing.T) {
	h := startDaemon(t)
	write(t, h.root, "CON", "x") // reserved name: refused, nothing sent
	waitFor(t, "error event", func() bool { return h.events("error") > 0 })
	h.evMu.Lock()
	defer h.evMu.Unlock()
	found := false
	for _, e := range h.evs {
		if e.Event == "error" && strings.Contains(e.Message, "reserved") {
			found = true
		}
	}
	if !found {
		t.Fatalf("events %+v", h.evs)
	}
}

func TestDaemonInitialSyncAndIdleTimeout(t *testing.T) {
	h := &harness{d: newFakeDevice(t), done: make(chan error, 1)}
	h.root = t.TempDir()
	write(t, h.root, "a.txt", "a")
	sockDir, _ := os.MkdirTemp("", "dvs")
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	h.sock = filepath.Join(sockDir, "d.sock")
	h.dm = NewDaemon("test", h.sock)
	h.dm.InitialSync, h.dm.IdleTimeout = true, 1500*time.Millisecond
	h.eng = NewEngine(EngineConfig{Dir: t.TempDir(), Mounts: []MountSpec{{Local: h.root, Dest: mnt}}, Dial: h.d.dial, Sink: h.dm.Sink})
	h.dm.Engine = h.eng
	ctx := testCtx(t)
	if _, err := h.eng.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	l, err := Listen(h.sock)
	if err != nil {
		t.Skip(err)
	}
	go func() { h.done <- h.dm.Serve(ctx, l) }()
	waitFor(t, "initial sync", func() bool {
		r, err := Ask(ctx, h.sock, Request{Op: "status"}, nil)
		return err == nil && r.Status.Synced
	})
	h.d.mu.Lock()
	n := len(h.d.applies)
	h.d.mu.Unlock()
	if n != 1 {
		t.Fatalf("applies %d", n)
	}
	select {
	case err := <-h.done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("idle daemon did not exit")
	}
	h.d.mu.Lock()
	ended := len(h.d.ended)
	h.d.mu.Unlock()
	if ended != 1 || !h.dm.Ended() {
		t.Fatalf("idle shutdown must end the session on the device: ended=%d", ended)
	}
}

func TestInitialSyncFailureStopsDaemon(t *testing.T) {
	d := newFakeDevice(t)
	root := t.TempDir()
	write(t, root, "ok.txt", "a")
	d.applyReply = nil
	sockDir, _ := os.MkdirTemp("", "dvs")
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	dm := NewDaemon("test", filepath.Join(sockDir, "d.sock"))
	dm.InitialSync = true
	dm.Engine = NewEngine(EngineConfig{Dir: t.TempDir(), Mounts: []MountSpec{{Local: filepath.Join(root, "missing"), Dest: mnt}}, Dial: d.dial, Sink: dm.Sink})
	ctx := testCtx(t)
	if _, err := dm.Engine.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	l, err := Listen(dm.Socket)
	if err != nil {
		t.Skip(err)
	}
	if err := dm.Serve(ctx, l); err == nil {
		t.Fatal("a failed first sync must stop the daemon")
	}
}
