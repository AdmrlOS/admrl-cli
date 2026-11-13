package devsync

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/devsync/wire"
)

// Request is the first line a client sends to the daemon socket.
type Request struct {
	Op          string    `json:"op"` // status | sync | watch | run | end
	Restart     string    `json:"restart,omitempty"`
	NoSync      bool      `json:"no_sync,omitempty"`
	Run         *wire.Run `json:"run,omitempty"`
	ApplyParked bool      `json:"apply_parked,omitempty"`
}

// Reply is one line from the daemon. After a Done reply to a run request the
// connection carries raw exec frames in both directions.
type Reply struct {
	Event  *Event  `json:"event,omitempty"`
	Done   bool    `json:"done,omitempty"`
	Err    string  `json:"error,omitempty"`
	Exit   int     `json:"exit,omitempty"` // process exit status for the error
	Status *Status `json:"status,omitempty"`
}

// Daemon serves one session: the engine's watch loop plus the socket.
type Daemon struct {
	Name   string
	Socket string
	Engine *Engine

	// InitialSync makes Serve run the first sync itself, after the socket is
	// up, so that a starting `dev start` can follow its progress.
	InitialSync bool
	// IdleTimeout ends the daemon after this long without a client request,
	// open run stream or watcher, or a synced change (0: never). It then
	// sends END to the device, so the session does not stay held, unless
	// Keep is set.
	IdleTimeout time.Duration
	Keep        bool

	mu     sync.Mutex
	active time.Time
	open   map[net.Conn]struct{} // client connections that count as activity (runs, watchers)
	subs   map[chan Event]struct{}
	end    chan struct{}
	once   sync.Once
	// Ended carries the reason once the session ended through the socket.
	endReason string
}

// NewDaemon wires the engine's events to the daemon's subscribers. Build the
// engine with Daemon.Sink as its Sink.
func NewDaemon(name, socket string) *Daemon {
	return &Daemon{Name: name, Socket: socket, subs: map[chan Event]struct{}{}, open: map[net.Conn]struct{}{}, end: make(chan struct{})}
}

// Sink is the EngineConfig.Sink of the daemon's engine.
func (d *Daemon) Sink(e Event) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if e.Event == "applied" {
		d.active = time.Now()
	}
	for ch := range d.subs {
		select {
		case ch <- e:
		default: // a slow subscriber loses events rather than blocking the sync
		}
	}
}

func (d *Daemon) subscribe() (chan Event, func()) {
	ch := make(chan Event, 256)
	d.mu.Lock()
	d.subs[ch] = struct{}{}
	d.mu.Unlock()
	return ch, func() { d.mu.Lock(); delete(d.subs, ch); d.mu.Unlock() }
}

// sockListener removes the socket path on Close only while it is still the
// inode this listener created (a successor daemon may have replaced it).
type sockListener struct {
	net.Listener
	path string
	fi   os.FileInfo
	once sync.Once
}

func (l *sockListener) Close() error {
	err := l.Listener.Close()
	l.once.Do(func() {
		if cur, e := os.Lstat(l.path); e == nil && os.SameFile(l.fi, cur) {
			_ = os.Remove(l.path)
		}
	})
	return err
}

// Listen creates the socket (0600) in a directory that is verified to be a
// real directory owned by the current user with mode 0700. A stale socket
// left by a killed daemon is replaced, only when the path is a socket and
// nothing answers on it; it fails if another daemon answers.
func Listen(sock string) (net.Listener, error) {
	if err := ensureSocketDir(filepath.Dir(sock)); err != nil {
		return nil, err
	}
	if err := clearStaleSocket(sock); err != nil {
		return nil, err
	}
	l, err := listenUnix(sock)
	if err != nil {
		return nil, err
	}
	if ul, ok := l.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false) // sockListener unlinks, and only our own inode
	}
	_ = os.Chmod(sock, 0o600)
	fi, err := os.Lstat(sock)
	if err != nil {
		_ = l.Close()
		return nil, err
	}
	return &sockListener{Listener: l, path: sock, fi: fi}, nil
}

func clearStaleSocket(sock string) error {
	fi, err := os.Lstat(sock)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !isSocketFile(fi) {
		return fmt.Errorf("%s exists and is not a socket; remove it", sock)
	}
	c, err := net.DialTimeout("unix", sock, time.Second)
	if err == nil {
		_ = c.Close()
		return fmt.Errorf("a developer-session daemon is already running (%s)", sock)
	}
	if !staleDialError(err) {
		return fmt.Errorf("cannot tell whether the socket %s is stale: %w", sock, err)
	}
	return os.Remove(sock)
}

// Serve accepts clients on l and runs the watch loop until ctx ends, the
// device ends the session or a client sends `end`. The caller has already
// connected and made the first sync.
func (d *Daemon) Serve(ctx context.Context, l net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-ctx.Done()
		_ = l.Close()
	}()
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() { defer wg.Done(); d.handle(ctx, c) }()
		}
	}()
	d.touch()
	werr := make(chan error, 1)
	go func() {
		if d.InitialSync {
			if _, err := d.Engine.SyncAll(ctx, ""); err != nil {
				werr <- err
				return
			}
		}
		werr <- d.Engine.Watch(ctx)
	}()
	tick := d.IdleTimeout / 4
	if tick <= 0 || tick > time.Second {
		tick = time.Second
	}
	idle := time.NewTicker(tick)
	defer idle.Stop()
	var err error
	idled, watchDone := false, false
loop:
	for {
		select {
		case err = <-werr:
			watchDone = true
			break loop
		case <-d.end:
			break loop
		case <-ctx.Done():
			break loop
		case <-idle.C:
			d.mu.Lock()
			expired := d.IdleTimeout > 0 && len(d.open) == 0 && time.Since(d.active) > d.IdleTimeout
			d.mu.Unlock()
			if expired {
				idled = true
				break loop
			}
		}
	}
	cancel()
	_ = l.Close()
	d.closeOpen()
	wg.Wait()
	if idled && !d.Keep {
		if !watchDone {
			select {
			case <-werr:
			case <-time.After(5 * time.Second):
			}
		}
		ectx, ecancel := context.WithTimeout(context.Background(), 15*time.Second)
		_, eerr := d.Engine.Client.End(ectx, true)
		ecancel()
		var ee *EndedError
		if eerr == nil || errors.As(eerr, &ee) {
			d.mu.Lock()
			d.endReason = "idle"
			d.mu.Unlock()
			d.Engine.emit(Event{Event: "ended", Reason: "idle"})
		} else {
			d.Engine.emit(Event{Event: "error", Message: "idle shutdown: could not end the session: " + eerr.Error()})
		}
	}
	return err
}

// track registers a client connection that keeps the daemon from idling.
func (d *Daemon) track(c net.Conn) (done func()) {
	d.mu.Lock()
	d.open[c] = struct{}{}
	d.mu.Unlock()
	return func() {
		d.mu.Lock()
		delete(d.open, c)
		d.active = time.Now()
		d.mu.Unlock()
	}
}

// closeOpen closes every tracked connection (run streams, watchers).
func (d *Daemon) closeOpen() {
	d.mu.Lock()
	conns := make([]net.Conn, 0, len(d.open))
	for c := range d.open {
		conns = append(conns, c)
	}
	d.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// Ended reports whether the session was ended through the socket.
func (d *Daemon) Ended() bool { d.mu.Lock(); defer d.mu.Unlock(); return d.endReason != "" }

func (d *Daemon) touch() { d.mu.Lock(); d.active = time.Now(); d.mu.Unlock() }

func (d *Daemon) handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	d.touch()
	br := bufio.NewReader(c)
	line, err := br.ReadBytes('\n')
	if err != nil {
		return
	}
	var req Request
	if json.Unmarshal(line, &req) != nil {
		return
	}
	enc := json.NewEncoder(c)
	fail := func(err error) {
		code := ExitCode(err)
		if req.Op == "run" {
			if code = RunExitCode(err); code == 0 {
				code = ExitRunMachinery
			}
		}
		_ = enc.Encode(Reply{Done: true, Err: err.Error(), Exit: code})
	}
	switch req.Op {
	case "status":
		st := d.Engine.Status(d.Name)
		st.Daemon = true
		_ = enc.Encode(Reply{Done: true, Status: &st})
	case "sync", "run":
		ch, unsub := d.subscribe()
		defer unsub()
		if !(req.Op == "run" && req.NoSync) {
			done := make(chan error, 1)
			go func() { _, err := d.Engine.SyncAll(ctx, req.Restart); done <- err }()
			if err := d.forward(enc, ch, done); err != nil {
				fail(err)
				return
			}
		}
		if req.Op == "sync" {
			_ = enc.Encode(Reply{Done: true})
			return
		}
		if req.Run == nil {
			fail(errors.New("run request without a command"))
			return
		}
		st, err := d.Engine.Client.OpenRun(ctx, *req.Run)
		if err != nil {
			fail(err)
			return
		}
		defer st.Close()
		defer d.track(c)()
		if ctx.Err() != nil {
			return
		}
		if err := enc.Encode(Reply{Done: true}); err != nil {
			return
		}
		bridge(&rwc{Reader: br, Conn: c}, st)
	case "watch":
		ch, unsub := d.subscribe()
		defer unsub()
		defer d.track(c)()
		gone := make(chan struct{})
		go func() { _, _ = io.Copy(io.Discard, br); close(gone) }()
		for {
			select {
			case ev := <-ch:
				if enc.Encode(Reply{Event: &ev}) != nil {
					return
				}
			case <-gone:
				return
			case <-ctx.Done():
				return
			}
		}
	case "end":
		reason, err := d.Engine.Client.End(ctx, req.ApplyParked)
		if err != nil {
			var ee *EndedError
			if !errors.As(err, &ee) {
				fail(err)
				return
			}
			reason = ee.Reason
		}
		if reason == "" {
			reason = "ended"
		}
		d.mu.Lock()
		d.endReason = reason
		d.mu.Unlock()
		_ = enc.Encode(Reply{Done: true, Event: &Event{Event: "ended", Reason: reason}})
		d.once.Do(func() { close(d.end) })
	default:
		fail(fmt.Errorf("unknown request %q", req.Op))
	}
}

// forward relays engine events to the client until done delivers.
func (d *Daemon) forward(enc *json.Encoder, ch chan Event, done <-chan error) error {
	for {
		select {
		case ev := <-ch:
			if enc.Encode(Reply{Event: &ev}) != nil {
				return io.ErrClosedPipe
			}
		case err := <-done:
			for { // drain what was queued before completion
				select {
				case ev := <-ch:
					_ = enc.Encode(Reply{Event: &ev})
				default:
					return err
				}
			}
		}
	}
}

// rwc glues a buffered reader (holding bytes read past the request line) to
// the connection's writer.
type rwc struct {
	io.Reader
	net.Conn
}

func (r *rwc) Read(p []byte) (int, error) { return r.Reader.Read(p) }

// bridge copies both ways until either side ends.
func bridge(a, b io.ReadWriteCloser) {
	done := make(chan struct{}, 2)
	cp := func(dst io.Writer, src io.Reader) { _, _ = io.Copy(dst, src); done <- struct{}{} }
	go cp(a, b)
	go cp(b, a)
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}
