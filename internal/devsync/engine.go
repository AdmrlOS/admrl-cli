package devsync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/devsync/wire"
)

// MountSpec is one local directory mapped to a destination in the workload
// container (dev mode) or "volume:<name>" (files mode).
type MountSpec struct {
	Local string `json:"local"`
	Dest  string `json:"dest"`
}

// SessionFile is persisted in the device's state directory so that a new
// `start` after a killed daemon (and the daemonless commands) can rejoin the
// session instead of getting `busy`.
type SessionFile struct {
	Device      string      `json:"device"`
	Session     string      `json:"session"`
	Mounts      []MountSpec `json:"mounts"`
	Restart     string      `json:"restart,omitempty"`
	Image       string      `json:"image,omitempty"`
	Service     string      `json:"service,omitempty"`
	IgnoreFile  string      `json:"ignore_file,omitempty"`
	MaxFileSize int64       `json:"max_file_size,omitempty"`
	TTLSeconds  int         `json:"ttl_s,omitempty"`
	MaxLifeSecs int         `json:"max_life_s,omitempty"`
	Started     time.Time   `json:"started"`
}

// SessionFilePath is the session file in a device state directory.
func SessionFilePath(dir string) string { return filepath.Join(dir, "session.json") }

// LoadSession reads the session file; os.ErrNotExist if there is none.
func LoadSession(dir string) (*SessionFile, error) {
	b, err := os.ReadFile(SessionFilePath(dir)) // #nosec G304 -- our own state dir
	if err != nil {
		return nil, err
	}
	var s SessionFile
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", SessionFilePath(dir), err)
	}
	return &s, nil
}

// Save writes the session file atomically.
func (s *SessionFile) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := SessionFilePath(dir) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, SessionFilePath(dir))
}

// RemoveSession deletes the session file and the indexes (after `end`).
func RemoveSession(dir string) error {
	ents, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range ents {
		if n := e.Name(); n == "session.json" || filepath.Ext(n) == ".idx" {
			_ = os.Remove(filepath.Join(dir, n))
		}
	}
	return nil
}

// EngineConfig configures an Engine.
type EngineConfig struct {
	Dir    string // device state directory (indexes)
	Mounts []MountSpec
	Walk   WalkOptions
	Dial   Dialer
	Hello  wire.Hello // Mounts are filled from Mounts
	// Poll is the watch interval (default 1 s); Debounce the settle time
	// before a detected change is sent (default 100 ms); RenewEvery defaults
	// to min(60 s, ttl/3).
	Poll, Debounce, RenewEvery time.Duration
	// Backoff is the delay before the n-th (0-based) retry of a failed
	// reconnect or sync (default Backoff).
	Backoff func(attempt int) time.Duration
	Sink    func(Event)
	// Notice receives human-readable progress notes (image pull).
	Notice func(string)
	// ControlTimeout, ReadyTimeout and PullNoteAfter override the Client
	// defaults (tests).
	ControlTimeout, ReadyTimeout, PullNoteAfter time.Duration
}

// Engine owns the device connection and the local indexes of one session. It
// is used directly (sync, run, end without a daemon) and by the Daemon.
type Engine struct {
	cfg    EngineConfig
	Client *Client

	caches map[string]*Cache
	syncMu sync.Mutex
	mu     sync.Mutex
	last   map[string]string // dest -> hash of the tree last synced
	synced bool
	lastAt time.Time
	files  map[string]int
	errMsg string
	lastEv string // last error event text, to report a repeating error once
	scans  atomic.Int64
}

// NewEngine builds an engine; nothing is connected yet.
func NewEngine(cfg EngineConfig) *Engine {
	if cfg.Poll == 0 {
		cfg.Poll = time.Second
	}
	if cfg.Debounce == 0 {
		cfg.Debounce = 100 * time.Millisecond
	}
	if cfg.RenewEvery == 0 {
		cfg.RenewEvery = 60 * time.Second
		if ttl := time.Duration(cfg.Hello.TTLSeconds) * time.Second; ttl > 0 {
			cfg.RenewEvery = min(cfg.RenewEvery, ttl/3)
		}
	}
	if cfg.Backoff == nil {
		cfg.Backoff = Backoff
	}
	e := &Engine{cfg: cfg, caches: map[string]*Cache{}, last: map[string]string{}, files: map[string]int{}}
	for _, m := range cfg.Mounts {
		e.caches[m.Dest] = OpenCache(CachePath(cfg.Dir, m.Dest))
		cfg.Hello.Mounts = append(cfg.Hello.Mounts, wire.HelloMount{Dest: m.Dest, LocalHint: filepath.Base(m.Local)})
	}
	e.Client = NewClient(Config{
		Dial: cfg.Dial, Hello: cfg.Hello, Events: e.emit, Notice: cfg.Notice,
		ControlTimeout: cfg.ControlTimeout, ReadyTimeout: cfg.ReadyTimeout, PullNoteAfter: cfg.PullNoteAfter,
		Baseline: func(mount, hash string) ([]wire.Entry, bool) {
			if c := e.caches[mount]; c != nil {
				return c.Baseline(hash)
			}
			return nil, false
		},
		Synced: func(mount string) bool {
			c := e.caches[mount]
			return c != nil && c.Believes()
		},
		OnApplied: func(mount, hash string, es []wire.Entry) {
			if c := e.caches[mount]; c != nil {
				c.SetApplied(hash, es)
			}
		},
	})
	return e
}

func (e *Engine) emit(ev Event) {
	if e.cfg.Sink != nil {
		e.cfg.Sink(ev)
	}
}

// Connect performs HELLO/READY and forgets what was synced on the old link.
func (e *Engine) Connect(ctx context.Context) (wire.Ready, error) {
	rd, err := e.Client.Connect(ctx)
	if err == nil {
		e.mu.Lock()
		e.last = map[string]string{}
		e.synced = false
		e.mu.Unlock()
	}
	return rd, err
}

func (e *Engine) scan(m MountSpec) (*Tree, error) {
	e.scans.Add(1)
	w := e.cfg.Walk
	w.Cache = e.caches[m.Dest]
	if w.Warn == nil {
		w.Warn = func(s string) { e.emit(Event{Event: "warning", Message: s}) }
	}
	return BuildTree(m.Local, "", w)
}

// MountErrors are the per-path failures the device reported for one mount.
type MountErrors struct {
	Mount  string
	Errors []wire.OpError
}

// ApplyError means the device applied a manifest with per-path errors: the
// mount is not in sync.
type ApplyError struct{ Mounts []MountErrors }

func (e *ApplyError) Error() string {
	n := 0
	for _, m := range e.Mounts {
		n += len(m.Errors)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "the device could not apply %d change(s):", n)
	shown := 0
	for _, m := range e.Mounts {
		for _, oe := range m.Errors {
			if shown == 20 {
				fmt.Fprintf(&b, "\n  ... and %d more", n-shown)
				return b.String()
			}
			fmt.Fprintf(&b, "\n  %s%s: %s %s", m.Mount, "/"+strings.TrimPrefix(oe.Path, "/"), oe.Code, oe.Msg)
			shown++
		}
	}
	return b.String()
}

// SyncAll indexes every mount and sends what changed. restart overrides the
// restart policy for this sync. If the device reports per-path errors the
// result is an *ApplyError and nothing is recorded as synced.
func (e *Engine) SyncAll(ctx context.Context, restart string) ([]SyncResult, error) {
	return e.syncAll(ctx, restart, nil)
}

// syncAll syncs every mount; pre holds trees the caller has just indexed.
func (e *Engine) syncAll(ctx context.Context, restart string, pre map[string]*Tree) ([]SyncResult, error) {
	e.syncMu.Lock()
	defer e.syncMu.Unlock()
	var out []SyncResult
	var aerr ApplyError
	if !e.Client.Connected() { // dropped after an error: do not wait for the watch loop's backoff
		if _, err := e.Connect(ctx); err != nil {
			return nil, err
		}
	}
	for _, m := range e.cfg.Mounts {
		var res SyncResult
		var err error
		var tr *Tree
		for attempt := 0; attempt < 3; attempt++ { // a file changing mid-send is rescanned
			if tr = pre[m.Dest]; tr == nil || attempt > 0 {
				if tr, err = e.scan(m); err != nil {
					return out, err
				}
			}
			if res, err = e.Client.Sync(ctx, m.Dest, tr, restart); !errors.Is(err, ErrChanged) {
				break
			}
			if !e.Client.Connected() { // the failed blob left the stream unusable
				if _, err = e.Connect(ctx); err != nil {
					return out, err
				}
				err = ErrChanged
			}
		}
		if err != nil {
			return out, err
		}
		if len(res.Errors) > 0 {
			aerr.Mounts = append(aerr.Mounts, MountErrors{Mount: m.Dest, Errors: res.Errors})
		} else {
			e.mu.Lock()
			e.last[m.Dest] = tr.Hash
			e.files[m.Dest] = len(tr.Entries)
			e.mu.Unlock()
		}
		if c := e.caches[m.Dest]; c != nil {
			_ = c.Save()
		}
		out = append(out, res)
	}
	if len(aerr.Mounts) > 0 {
		e.mu.Lock()
		e.errMsg = aerr.Error()
		e.mu.Unlock()
		return out, &aerr
	}
	e.mu.Lock()
	e.synced, e.lastAt, e.errMsg, e.lastEv = true, time.Now(), "", ""
	e.mu.Unlock()
	var files, bytes int64
	for _, r := range out {
		files += r.Files
		bytes += r.Bytes
	}
	e.emit(Event{Event: "synced", Files: files, Bytes: bytes})
	return out, nil
}

// emitErr reports an error event unless it repeats the previous one.
func (e *Engine) emitErr(msg string) {
	e.mu.Lock()
	dup := e.lastEv == msg
	e.lastEv = msg
	e.mu.Unlock()
	if !dup {
		e.emit(Event{Event: "error", Message: msg})
	}
}

// changed indexes every mount and returns the trees if any differs from
// what was last synced (nil otherwise), so the sync can reuse them.
func (e *Engine) changed() map[string]*Tree {
	trees := map[string]*Tree{}
	diff, bad := false, false
	for _, m := range e.cfg.Mounts {
		tr, err := e.scan(m)
		if err != nil {
			bad = true
			e.emitErr(err.Error())
			continue
		}
		trees[m.Dest] = tr
		e.mu.Lock()
		same := e.last[m.Dest] == tr.Hash
		e.mu.Unlock()
		if !same {
			diff = true
		}
	}
	if !bad && !diff {
		e.mu.Lock()
		e.lastEv = ""
		e.mu.Unlock()
	}
	if !diff {
		return nil
	}
	return trees
}

// Watch keeps the mounts in sync until ctx ends or the device ends the
// session: it polls the index, renews the session every RenewEvery and
// reconnects with backoff when the stream is lost. A sync that keeps
// failing is retried with the same backoff, and an unchanged error is
// reported once.
func (e *Engine) Watch(ctx context.Context) error {
	poll := time.NewTicker(e.cfg.Poll)
	defer poll.Stop()
	renew := time.NewTicker(e.cfg.RenewEvery)
	defer renew.Stop()
	failures := 0
	var retryAt time.Time
	for {
		lost := e.Client.Lost()
		select {
		case <-ctx.Done():
			return nil
		case <-lost:
			if err := e.reconnect(ctx); err != nil {
				return err
			}
		case <-renew.C:
			if _, err := e.Client.Renew(ctx); err != nil {
				if fatal(err) {
					return err
				}
				e.emitErr("renew: " + err.Error())
			}
		case <-poll.C:
			if time.Now().Before(retryAt) {
				continue
			}
			trees := e.changed()
			if trees == nil {
				continue
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(e.cfg.Debounce):
			}
			if _, err := e.syncAll(ctx, "", trees); err != nil {
				if fatal(err) {
					return err
				}
				e.mu.Lock()
				e.errMsg = err.Error()
				e.mu.Unlock()
				e.emitErr(err.Error())
				retryAt = time.Now().Add(e.cfg.Backoff(failures))
				failures++
				continue
			}
			failures, retryAt = 0, time.Time{}
		}
	}
}

// ConnectRejoin connects with the session id configured in the HELLO, which
// may be a stored id to rejoin. If the device says it expired, the stored id
// is stale: it retries once with fresh (the credential's own session id),
// which starts a new session.
func (e *Engine) ConnectRejoin(ctx context.Context, fresh string) (wire.Ready, error) {
	rd, err := e.Connect(ctx)
	var re *RemoteError
	if err != nil && errors.As(err, &re) && re.Code == wire.CodeExpired && fresh != "" && e.Client.Session() != fresh {
		e.emit(Event{Event: "warning", Message: "the stored developer session has expired; starting a new one"})
		e.Client.SetSession(fresh)
		rd, err = e.Connect(ctx)
	}
	return rd, err
}

// fatal errors end the watch: the session is over or the device refuses us.
func fatal(err error) bool {
	var fe *FatalError
	if errors.As(err, &fe) {
		return true
	}
	var ee *EndedError
	if errors.As(err, &ee) {
		return true
	}
	var re *RemoteError
	if errors.As(err, &re) {
		switch re.Code {
		case "expired", "denied", "busy", "no_workload":
			return true
		}
	}
	return false
}

func (e *Engine) reconnect(ctx context.Context) error {
	e.emit(Event{Event: "disconnected"})
	for attempt := 0; ; attempt++ {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(e.cfg.Backoff(attempt)):
		}
		if attempt == 0 && e.Client.Connected() {
			return nil // a sync already rebuilt the link
		}
		_, err := e.Connect(ctx)
		if err == nil {
			_, err = e.SyncAll(ctx, "")
		}
		if err == nil {
			e.emit(Event{Event: "reconnected"})
			return nil
		}
		if fatal(err) {
			return err
		}
		e.emitErr("reconnect: " + err.Error())
	}
}

// MountStatus is one line of Status.
type MountStatus struct {
	Local string `json:"local"`
	Dest  string `json:"dest"`
	Files int    `json:"files"`
}

// Status is the daemon's answer to `dev status`.
type Status struct {
	Device    string        `json:"device"`
	Session   string        `json:"session"`
	Expires   time.Time     `json:"expires"`
	Connected bool          `json:"connected"`
	Synced    bool          `json:"synced"`
	LastSync  time.Time     `json:"last_sync,omitempty"`
	Error     string        `json:"error,omitempty"`
	Mounts    []MountStatus `json:"mounts"`
	Daemon    bool          `json:"daemon"`
}

// Status snapshots the engine.
func (e *Engine) Status(device string) Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := Status{Device: device, Session: e.Client.Session(), Expires: e.Client.Ready().Expires, Synced: e.synced, LastSync: e.lastAt, Error: e.errMsg}
	st.Connected = e.Client.Connected()
	for _, m := range e.cfg.Mounts {
		st.Mounts = append(st.Mounts, MountStatus{Local: m.Local, Dest: m.Dest, Files: e.files[m.Dest]})
	}
	return st
}
