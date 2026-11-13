// Package devsync is the CLI side of developer sessions (`admrl dev`) and
// file uploads (`admrl cp`): the local index, the protocol client for the
// device (see the wire package), the per-session daemon and its socket.
package devsync

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/devsync/wire"
	"github.com/qdynamicsco/admrl-cli/internal/execclient"
)

// Conn is an established EdgeWire rescue session: it carries the control
// stream and one stream per RUN.
type Conn interface {
	OpenStream(ctx context.Context) (io.ReadWriteCloser, error)
	Done() <-chan struct{}
	Close() error
}

// Dialer establishes a Conn (and again after a link loss).
type Dialer func(ctx context.Context) (Conn, error)

// Event is one line of `--json` output and of the daemon's event stream.
type Event struct {
	Event   string `json:"event"`
	Mount   string `json:"mount,omitempty"`
	Session string `json:"session,omitempty"`
	Files   int64  `json:"files,omitempty"`
	Bytes   int64  `json:"bytes,omitempty"`
	Need    int    `json:"need,omitempty"`
	Code    int    `json:"code,omitempty"`
	Path    string `json:"path,omitempty"`
	Expires string `json:"expires,omitempty"`
	Message string `json:"message,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// Config configures a Client.
type Config struct {
	Dial  Dialer
	Hello wire.Hello
	// Baseline returns the manifest the device last acknowledged for a mount
	// if its hash is hash (persisted by an earlier process).
	Baseline func(mount, hash string) ([]wire.Entry, bool)
	// OnApplied is told after a mount's manifest was applied in full.
	OnApplied func(mount, hash string, entries []wire.Entry)
	// Synced reports whether the local cache believes the mount was synced
	// before (used to warn when the device has lost its manifest).
	Synced func(mount string) bool
	Events func(Event)
	// ControlTimeout bounds the wait for an answer to HELLO, RENEW and END
	// (default 15 s); ApplyTimeout the wait for NEED and APPLIED (default
	// 5 min).
	ControlTimeout, ApplyTimeout time.Duration
	// ReadyTimeout bounds the wait for READY when Hello.Image is set, as the
	// device pulls the image before answering (default 10 min). After
	// PullNoteAfter (default 5 s) Notice is told that the pull is going on.
	ReadyTimeout, PullNoteAfter time.Duration
	Notice                      func(string)
}

const (
	defaultControlTimeout = 15 * time.Second
	defaultApplyTimeout   = 5 * time.Minute
	defaultReadyImage     = 10 * time.Minute
	defaultPullNoteAfter  = 5 * time.Second
)

// RemoteError is an ERROR frame on the control stream.
type RemoteError struct{ Code, Message string }

func (e *RemoteError) Error() string {
	if e.Message == "" {
		return "device refused: " + e.Code
	}
	return fmt.Sprintf("device refused (%s): %s", e.Code, e.Message)
}

// EndedError means the device ended the session (ENDED frame).
type EndedError struct{ Reason string }

func (e *EndedError) Error() string { return "the developer session ended: " + e.Reason }

// ErrLost means the control stream broke.
var ErrLost = errors.New("connection to the device lost")

// ErrChanged means a file changed while it was being sent.
var ErrChanged = errors.New("a file changed while syncing")

// Exit codes of the dev commands other than run (spec 7.1).
const (
	ExitFailure = 1
	ExitBusy    = 3
	ExitExpired = 4
)

// ExitCode maps a protocol error to a process exit status.
func ExitCode(err error) int {
	var re *RemoteError
	if errors.As(err, &re) {
		switch re.Code {
		case wire.CodeBusy:
			return ExitBusy
		case wire.CodeExpired:
			return ExitExpired
		}
	}
	var ee *EndedError
	if errors.As(err, &ee) && ee.Reason == wire.CodeExpired {
		return ExitExpired
	}
	return ExitFailure
}

// ExitRunMachinery is the status of `dev run` when the sync or session
// machinery fails before or around the command (spec 7.1).
const ExitRunMachinery = 125

// RunExitCode is the exit status `dev run` uses for err when it is a
// machinery failure: 125 for per-path apply errors and for the session
// being in transition or without a workload, 3 busy, 4 expired; 0 when err
// is of no special kind.
func RunExitCode(err error) int {
	var ae *ApplyError
	if errors.As(err, &ae) {
		return ExitRunMachinery
	}
	var re *RemoteError
	if errors.As(err, &re) {
		switch re.Code {
		case wire.CodeTransition, wire.CodeNoWorkload:
			return ExitRunMachinery
		}
	}
	if c := ExitCode(err); c == ExitBusy || c == ExitExpired {
		return c
	}
	return 0
}

type frame struct {
	typ     byte
	payload []byte
}

// link is one connection: its rescue session, control stream and reader.
type link struct {
	conn   Conn
	ctrl   io.ReadWriteCloser
	frames chan frame
	lost   chan struct{} // closed when the reader stops
	quit   chan struct{} // closed when the link is abandoned
	once   sync.Once
	sent   map[string]bool // mounts whose manifest went over this link
}

// dead reports whether the link was dropped or its reader has stopped.
func (l *link) dead() bool {
	select {
	case <-l.quit:
		return true
	case <-l.lost:
		return true
	default:
		return false
	}
}

// drop closes the link's streams. It stays the client's current link, so
// Lost fires and the owner reconnects.
func (l *link) drop() {
	l.once.Do(func() {
		close(l.quit)
		_ = l.ctrl.Close()
		_ = l.conn.Close()
	})
}

// cleanErr marks an ErrChanged raised before anything of the blob was sent:
// the control stream framing is intact and the sync can be retried on it.
type cleanErr struct{ error }

func (e cleanErr) Unwrap() error { return e.error }

type mountState struct {
	hash    string
	entries []wire.Entry
	known   bool
}

// Client speaks the devsync protocol. Control exchanges are serialised;
// RUN streams are independent.
type Client struct {
	cfg Config

	mu      sync.Mutex // one control exchange at a time
	apply   sync.RWMutex
	link    *link
	session string
	ready   wire.Ready
	state   map[string]*mountState
	batch   uint64
}

// NewClient returns an unconnected client.
func NewClient(cfg Config) *Client {
	return &Client{cfg: cfg, session: cfg.Hello.Session, state: map[string]*mountState{}}
}

func (c *Client) emit(e Event) {
	if c.cfg.Events != nil {
		c.cfg.Events(e)
	}
}

// Session is the session id (from READY once connected).
func (c *Client) Session() string { c.mu.Lock(); defer c.mu.Unlock(); return c.session }

// Ready is the last READY answer.
func (c *Client) Ready() wire.Ready { c.mu.Lock(); defer c.mu.Unlock(); return c.ready }

// Lost is closed when the control stream breaks; nil before Connect.
func (c *Client) Lost() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.link == nil {
		return nil
	}
	return c.link.lost
}

func marshal(v any) []byte {
	b, err := wire.Marshal(v)
	if err != nil {
		panic(err) // payload structs always encode
	}
	return b
}

func (c *Client) send(l *link, typ byte, v any) error {
	return wire.WriteFrame(l.ctrl, typ, marshal(v))
}

func readLoop(ctrl io.Reader, out chan<- frame, lost chan<- struct{}, quit <-chan struct{}) {
	defer close(lost)
	defer close(out)
	for {
		typ, p, err := wire.ReadFrame(ctrl)
		if err != nil {
			return
		}
		select {
		case out <- frame{typ, p}:
		case <-quit:
			return
		}
	}
}

// decode turns ERROR and ENDED frames into errors.
func decode(f frame) (frame, error) {
	switch f.typ {
	case wire.FrameError:
		var e wire.Error
		if err := wire.Unmarshal(f.payload, &e); err != nil {
			return frame{}, &RemoteError{Code: "unknown", Message: "unreadable ERROR frame"}
		}
		return frame{}, &RemoteError{Code: e.Code, Message: e.Message}
	case wire.FrameEnded:
		var e wire.Ended
		_ = wire.Unmarshal(f.payload, &e)
		return frame{}, &EndedError{Reason: e.Reason}
	}
	return f, nil
}

func (c *Client) recv(ctx context.Context, l *link) (frame, error) {
	select {
	case <-ctx.Done():
		return frame{}, ctx.Err()
	case f, ok := <-l.frames:
		if !ok {
			return frame{}, ErrLost
		}
		return decode(f)
	}
}

// poll checks, without blocking, for a frame the device sent on its own
// while the client is streaming (an ERROR aborting the transfer, ENDED).
func (c *Client) poll(l *link) error {
	select {
	case f, ok := <-l.frames:
		if !ok {
			return ErrLost
		}
		f, err := decode(f)
		if err != nil {
			return err
		}
		return fmt.Errorf("protocol error: unexpected frame 0x%02x while sending", f.typ)
	default:
		return nil
	}
}

// within is expect with a deadline; running into it means the link is dead.
func (c *Client) within(ctx context.Context, l *link, d time.Duration, what string, typ byte, v any) error {
	cctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	err := c.expect(cctx, l, typ, v)
	if err != nil && ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: no %s from the device within %s", ErrLost, what, d)
	}
	return err
}

func (c *Client) controlTimeout() time.Duration {
	if c.cfg.ControlTimeout > 0 {
		return c.cfg.ControlTimeout
	}
	return defaultControlTimeout
}

func (c *Client) applyTimeout() time.Duration {
	if c.cfg.ApplyTimeout > 0 {
		return c.cfg.ApplyTimeout
	}
	return defaultApplyTimeout
}

func (c *Client) expect(ctx context.Context, l *link, typ byte, v any) error {
	f, err := c.recv(ctx, l)
	if err != nil {
		return err
	}
	if f.typ != typ {
		return fmt.Errorf("protocol error: expected frame 0x%02x, got 0x%02x", typ, f.typ)
	}
	return wire.Unmarshal(f.payload, v)
}

// Connect dials, sends HELLO and waits for READY. It can be called again
// after a loss; the previous link is closed.
func (c *Client) Connect(ctx context.Context) (wire.Ready, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeLinkLocked()
	conn, err := c.cfg.Dial(ctx)
	if err != nil {
		return wire.Ready{}, err
	}
	st, err := conn.OpenStream(ctx)
	if err != nil {
		_ = conn.Close()
		return wire.Ready{}, fmt.Errorf("open control stream: %w", err)
	}
	l := &link{conn: conn, ctrl: st, frames: make(chan frame, 16), lost: make(chan struct{}), quit: make(chan struct{}), sent: map[string]bool{}}
	stop := context.AfterFunc(ctx, func() { _ = st.Close() })
	defer stop()
	hello := c.cfg.Hello
	hello.Session = c.session
	if err := c.send(l, wire.FrameHello, hello); err != nil {
		_ = conn.Close()
		return wire.Ready{}, err
	}
	go readLoop(st, l.frames, l.lost, l.quit)
	var rd wire.Ready
	wait := c.controlTimeout()
	if hello.Image != "" {
		wait = c.cfg.ReadyTimeout
		if wait <= 0 {
			wait = defaultReadyImage
		}
		if c.cfg.Notice != nil {
			after := c.cfg.PullNoteAfter
			if after <= 0 {
				after = defaultPullNoteAfter
			}
			if after < wait {
				note := time.AfterFunc(after, func() { c.cfg.Notice("pulling " + hello.Image + " on the device...") })
				defer note.Stop()
			}
		}
	}
	if err := c.within(ctx, l, wait, "READY", wire.FrameReady, &rd); err != nil {
		l.drop()
		return wire.Ready{}, err
	}
	c.link, c.ready = l, rd
	if rd.Session != "" {
		c.session = rd.Session
	}
	c.adoptBaselines(rd)
	c.emit(Event{Event: "ready", Session: c.session, Expires: rd.Expires.Format(time.RFC3339)})
	return rd, nil
}

// adoptBaselines decides, per mount, what the device holds: the manifest the
// client applied itself, else a persisted one with the hash READY reports.
func (c *Client) adoptBaselines(rd wire.Ready) {
	dev := map[string]string{}
	for _, m := range rd.Manifests {
		dev[m.Mount] = m.SHA256
	}
	empty := wire.ManifestHash(nil)
	for _, m := range c.cfg.Hello.Mounts {
		h, ok := dev[m.Dest]
		if !ok {
			h = empty
			if c.cfg.Synced != nil && c.cfg.Synced(m.Dest) {
				c.emit(Event{Event: "warning", Mount: m.Dest, Message: m.Dest + ": the device reports no manifest although this machine synced it before; uploading everything and deleting nothing"})
			}
		}
		if st := c.state[m.Dest]; st != nil && st.known && st.hash == h {
			continue
		}
		ns := &mountState{hash: h}
		switch {
		case h == empty:
			ns.known = true
		case c.cfg.Baseline != nil:
			if es, ok := c.cfg.Baseline(m.Dest, h); ok {
				ns.entries, ns.known = es, true
			}
		}
		c.state[m.Dest] = ns
	}
}

func (c *Client) closeLinkLocked() {
	if c.link != nil {
		c.link.drop()
		c.link = nil
	}
}

// Connected reports whether there is a live control stream.
func (c *Client) Connected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.link != nil && !c.link.dead()
}

// SetSession replaces the session id sent in the next HELLO.
func (c *Client) SetSession(id string) { c.mu.Lock(); c.session = id; c.mu.Unlock() }

// Close drops the connection without ending the session.
func (c *Client) Close() {
	c.mu.Lock()
	c.closeLinkLocked()
	c.mu.Unlock()
}

// SyncResult summarises one Sync.
type SyncResult struct {
	Mount     string
	Files     int64
	Bytes     int64
	Needed    int
	Skipped   bool // device already held this manifest
	Restarted bool
	Errors    []wire.OpError
}

// Sync makes the device's mount equal to tree: MANIFEST, NEED, BLOBs, APPLY.
// restart overrides the session restart policy for this batch. After any
// error that leaves the control stream in an unknown state the link is
// closed (Lost fires) so the owner reconnects with clean framing.
func (c *Client) Sync(ctx context.Context, mount string, tree *Tree, restart string) (SyncResult, error) {
	res, err := c.sync(ctx, mount, tree, restart)
	var re *RemoteError
	if errors.As(err, &re) && re.Code == wire.CodeMissingBlob {
		// The store lost an object: reconnect and resend the manifest once.
		if _, cerr := c.Connect(ctx); cerr != nil {
			return res, cerr
		}
		res, err = c.sync(ctx, mount, tree, restart)
	}
	return res, err
}

func (c *Client) sync(ctx context.Context, mount string, tree *Tree, restart string) (SyncResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := c.link
	if l == nil {
		return SyncResult{Mount: mount}, ErrLost
	}
	if l.dead() {
		return SyncResult{Mount: mount}, ErrLost
	}
	res, err := c.syncLocked(ctx, l, mount, tree, restart)
	var clean cleanErr
	if err != nil && !errors.As(err, &clean) {
		l.drop()
	}
	return res, err
}

func (c *Client) syncLocked(ctx context.Context, l *link, mount string, tree *Tree, restart string) (SyncResult, error) {
	res := SyncResult{Mount: mount}
	st := c.state[mount]
	if st == nil {
		st = &mountState{hash: wire.ManifestHash(nil), known: true}
		c.state[mount] = st
	}
	if st.hash == tree.Hash && st.known && l.sent[mount] {
		res.Skipped = true
		return res, nil
	}
	parts := splitManifest(tree.Entries)
	for i, p := range parts {
		if err := c.send(l, wire.FrameManifest, wire.Manifest{Mount: mount, Entries: p, Partial: i < len(parts)-1}); err != nil {
			return res, err
		}
	}
	l.sent[mount] = true
	c.emit(Event{Event: "manifest", Mount: mount, Files: int64(len(tree.Entries))})
	// The device answers with one or more NEED frames, Last on the final one.
	var hashes []string
	seenNeed := map[string]bool{}
	for {
		var need wire.Need
		if err := c.within(ctx, l, c.applyTimeout(), "NEED", wire.FrameNeed, &need); err != nil {
			return res, err
		}
		for _, h := range need.Hashes {
			if !seenNeed[h] {
				seenNeed[h] = true
				hashes = append(hashes, h)
			}
		}
		if need.Last {
			break
		}
	}
	res.Needed = len(hashes)
	c.emit(Event{Event: "need", Mount: mount, Need: res.Needed})
	byHash := map[string]wire.Entry{}
	for _, e := range tree.Entries {
		if e.Kind == wire.KindFile {
			byHash[e.SHA256] = e
		}
	}
	for _, h := range hashes {
		if h == wire.EmptyFileSHA256 {
			continue
		}
		e, ok := byHash[h]
		if !ok {
			return res, fmt.Errorf("protocol error: device asked for unknown object %s", h)
		}
		if err := c.sendBlob(ctx, l, e, tree.source(e.Path)); err != nil {
			return res, err
		}
	}
	var ops []wire.Op
	if st.known {
		if st.hash == tree.Hash {
			res.Skipped = true
			c.emit(Event{Event: "applied", Mount: mount})
			return res, nil
		}
		ops = Diff(st.entries, tree.Entries)
	} else {
		ops = Diff(nil, tree.Entries) // unknown baseline: upload everything, delete nothing
	}
	batches := batchOps(ops)
	if len(batches) == 0 {
		batches = [][]wire.Op{nil} // directories only: the APPLY commits the manifest
	}
	c.apply.Lock()
	defer c.apply.Unlock()
	for i, b := range batches {
		c.batch++
		a := wire.Apply{Mount: mount, Batch: c.batch, Ops: b}
		if i == len(batches)-1 {
			a.Restart = restart
		}
		if err := c.send(l, wire.FrameApply, a); err != nil {
			return res, err
		}
		var ap wire.Applied
		if err := c.within(ctx, l, c.applyTimeout(), "APPLIED", wire.FrameApplied, &ap); err != nil {
			return res, err
		}
		res.Files += ap.Files
		res.Bytes += ap.Bytes
		res.Restarted = res.Restarted || ap.Restarted
		res.Errors = append(res.Errors, ap.Errors...)
	}
	e := Event{Event: "applied", Mount: mount, Files: res.Files, Bytes: res.Bytes}
	if len(res.Errors) > 0 {
		e.Message = fmt.Sprintf("%d error(s), first: %s %s %s", len(res.Errors), res.Errors[0].Path, res.Errors[0].Code, res.Errors[0].Msg)
	}
	c.emit(e)
	if len(res.Errors) == 0 {
		st.hash, st.entries, st.known = tree.Hash, tree.Entries, true
		if c.cfg.OnApplied != nil {
			c.cfg.OnApplied(mount, tree.Hash, tree.Entries)
		}
	}
	return res, nil
}

// sendBlob streams one file as BLOB pieces. The file is opened through the
// mount root and must still have the indexed size and mtime; it is verified
// against the indexed hash as it goes. The frame channel is checked after
// every piece so an ERROR from the device stops the transfer.
func (c *Client) sendBlob(ctx context.Context, l *link, e wire.Entry, src Source) error {
	changed := func() error { return cleanErr{fmt.Errorf("%s: %w", e.Path, ErrChanged)} }
	root, err := os.OpenRoot(src.Root)
	if err != nil {
		return changed()
	}
	defer root.Close()
	f, err := root.Open(src.Rel)
	if err != nil {
		return changed()
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() != src.Size || fi.ModTime().UnixNano() != src.Mtime {
		return changed()
	}
	cur, next := make([]byte, wire.BlobPiece), make([]byte, wire.BlobPiece)
	n, err := io.ReadFull(f, cur)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return err
	}
	var off int64
	h := newHasher()
	for {
		m, rerr := 0, error(nil)
		if n == len(cur) {
			m, rerr = io.ReadFull(f, next)
			if rerr != nil && rerr != io.ErrUnexpectedEOF && rerr != io.EOF {
				return rerr
			}
		}
		last := n < len(cur) || m == 0
		h.Write(cur[:n])
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := c.send(l, wire.FrameBlob, wire.Blob{Hash: e.SHA256, Offset: off, Data: cur[:n], Last: last}); err != nil {
			return err
		}
		off += int64(n)
		if err := c.poll(l); err != nil {
			return err
		}
		if last {
			break
		}
		cur, next, n = next, cur, m
	}
	if off != e.Size || h.Sum() != e.SHA256 {
		return fmt.Errorf("%s: %w", e.Path, ErrChanged)
	}
	return nil
}

// Renew extends the session.
func (c *Client) Renew(ctx context.Context) (time.Time, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := c.link
	if l == nil {
		return time.Time{}, ErrLost
	}
	if err := c.send(l, wire.FrameRenew, wire.Renew{Session: c.session}); err != nil {
		l.drop()
		return time.Time{}, err
	}
	var r wire.Renewed
	if err := c.within(ctx, l, c.controlTimeout(), "RENEWED", wire.FrameRenewed, &r); err != nil {
		l.drop()
		return time.Time{}, err
	}
	c.emit(Event{Event: "renewed", Expires: r.Expires.Format(time.RFC3339)})
	return r.Expires, nil
}

// End closes the session on the device and the connection.
func (c *Client) End(ctx context.Context, applyParked bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := c.link
	if l == nil {
		return "", ErrLost
	}
	defer c.closeLinkLocked()
	if err := c.send(l, wire.FrameEnd, wire.End{Session: c.session, ApplyParked: applyParked}); err != nil {
		return "", err
	}
	cctx, cancel := context.WithTimeout(ctx, c.controlTimeout())
	defer cancel()
	f, err := c.recvEnded(cctx, l)
	if err != nil && ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
		err = fmt.Errorf("%w: no ENDED from the device within %s", ErrLost, c.controlTimeout())
	}
	return f, err
}

// recvEnded waits for ENDED, which recv reports as an EndedError.
func (c *Client) recvEnded(ctx context.Context, l *link) (string, error) {
	_, err := c.recv(ctx, l)
	var ee *EndedError
	if errors.As(err, &ee) {
		return ee.Reason, nil
	}
	if err == nil {
		err = errors.New("protocol error: expected ENDED")
	}
	return "", err
}

// OpenRun opens a stream and sends RUN; the rest of the stream is the exec
// frame protocol. The caller closes it.
func (c *Client) OpenRun(ctx context.Context, r wire.Run) (io.ReadWriteCloser, error) {
	c.mu.Lock()
	l := c.link
	c.mu.Unlock()
	if l == nil {
		return nil, ErrLost
	}
	c.apply.RLock() // never while holding mu: Sync takes mu, then apply
	defer c.apply.RUnlock()
	st, err := l.conn.OpenStream(ctx)
	if err != nil {
		return nil, fmt.Errorf("open run stream: %w", err)
	}
	if err := wire.WriteFrame(st, wire.FrameRun, marshal(r)); err != nil {
		_ = st.Close()
		return nil, err
	}
	return st, nil
}

// Run sends RUN and proxies the exec frames through p (its Start is ignored).
func (c *Client) Run(ctx context.Context, r wire.Run, p execclient.Params) (execclient.Result, error) {
	st, err := c.OpenRun(ctx, r)
	if err != nil {
		return execclient.Result{}, err
	}
	p.Begin = func(io.Writer) error { return nil } // RUN is already sent
	return execclient.Run(ctx, st, p)
}

// Backoff is the reconnect delay after attempt failures (0-based): 1 s, 2 s,
// 4 s, ... capped at 30 s.
func Backoff(attempt int) time.Duration {
	d := time.Second << min(attempt, 5)
	return min(d, 30*time.Second)
}
