package devsync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/devsync/wire"
	"github.com/qdynamicsco/admrl-cli/internal/execproto"
)

// fakeDevice implements the server side of the wire package. State (blob
// store, last applied manifests) outlives connections, like the real device.
type fakeDevice struct {
	t  *testing.T
	mu sync.Mutex

	hello      []wire.Hello
	readyDelay time.Duration
	ready      func(h wire.Hello) (wire.Ready, *wire.Error) // nil: echo session, report applied hashes
	store      map[string][]byte
	applied    map[string][]wire.Entry
	manifests  []wire.Manifest
	applies    []wire.Apply
	needFrames atomic.Int32
	renewHang  bool // never answer RENEW
	applyHang  bool // never answer APPLY
	needCount  int
	needChunk  int                                                    // hashes per NEED frame (0: all in one)
	blobErrors bool                                                   // answer every BLOB piece with an ERROR (device refusing the transfer)
	pieces     int                                                    // BLOB pieces received
	applyReply func(a wire.Apply, n int) (*wire.Applied, *wire.Error) // nil: success
	needReply  func(m string, missing []string) ([]string, *wire.Error)
	runs       []wire.Run
	runHandler func(r wire.Run, s io.ReadWriteCloser)
	ended      []wire.End
	renews     int
	conns      []*fakeConn
	dialErr    error
}

func newFakeDevice(t *testing.T) *fakeDevice {
	return &fakeDevice{t: t, store: map[string][]byte{}, applied: map[string][]wire.Entry{}}
}

type fakeConn struct {
	d       *fakeDevice
	mu      sync.Mutex
	streams []net.Conn
	n       int
	done    chan struct{}
	once    sync.Once
}

func (d *fakeDevice) dial(context.Context) (Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dialErr != nil {
		return nil, d.dialErr
	}
	c := &fakeConn{d: d, done: make(chan struct{})}
	d.conns = append(d.conns, c)
	return c, nil
}

func (c *fakeConn) OpenStream(context.Context) (io.ReadWriteCloser, error) {
	select {
	case <-c.done:
		return nil, errors.New("closed")
	default:
	}
	cl, sv := net.Pipe()
	c.mu.Lock()
	idx := c.n
	c.n++
	c.streams = append(c.streams, cl, sv)
	c.mu.Unlock()
	if idx == 0 {
		go c.d.serveControl(sv)
	} else {
		go c.d.serveRun(sv)
	}
	return cl, nil
}

func (c *fakeConn) Done() <-chan struct{} { return c.done }

func (c *fakeConn) Close() error {
	c.once.Do(func() {
		close(c.done)
		c.mu.Lock()
		for _, s := range c.streams {
			_ = s.Close()
		}
		c.mu.Unlock()
	})
	return nil
}

func (d *fakeDevice) manifestHashes() []wire.MountManifest {
	var out []wire.MountManifest
	for m, es := range d.applied {
		out = append(out, wire.MountManifest{Mount: m, SHA256: wire.ManifestHash(es)})
	}
	return out
}

func send(s io.Writer, typ byte, v any) {
	b, _ := wire.Marshal(v)
	_ = wire.WriteFrame(s, typ, b)
}

func sendErr(s io.Writer, e *wire.Error) { send(s, wire.FrameError, *e) }

func (d *fakeDevice) serveControl(s net.Conn) {
	defer s.Close()
	pending := map[string]*wire.Manifest{}
	blobs := map[string][]byte{}
	for {
		typ, p, err := wire.ReadFrame(s)
		if err != nil {
			return
		}
		d.mu.Lock()
		switch typ {
		case wire.FrameHello:
			var h wire.Hello
			_ = wire.Unmarshal(p, &h)
			d.hello = append(d.hello, h)
			if h.Session == "" {
				h.Session = "dv_fake"
			}
			rd := wire.Ready{Session: h.Session, Expires: time.Unix(2000000000, 0).UTC(), DeviceID: "dev1", Manifests: d.manifestHashes()}
			delay := d.readyDelay
			var e *wire.Error
			if d.ready != nil {
				rd, e = d.ready(h)
			}
			d.mu.Unlock()
			if e != nil {
				sendErr(s, e)
				return
			}
			time.Sleep(delay)
			send(s, wire.FrameReady, rd)
			continue
		case wire.FrameManifest:
			var m wire.Manifest
			_ = wire.Unmarshal(p, &m)
			acc := pending[m.Mount]
			if acc == nil {
				acc = &wire.Manifest{Mount: m.Mount}
				pending[m.Mount] = acc
			}
			acc.Entries = append(acc.Entries, m.Entries...)
			if !m.Partial {
				d.manifests = append(d.manifests, *acc)
				delete(pending, m.Mount)
				var missing []string
				seen := map[string]bool{}
				for _, e := range acc.Entries {
					if e.Kind == wire.KindFile && e.SHA256 != wire.EmptyFileSHA256 && !seen[e.SHA256] {
						seen[e.SHA256] = true
						if _, ok := d.store[e.SHA256]; !ok {
							missing = append(missing, e.SHA256)
						}
					}
				}
				d.needCount++
				var e *wire.Error
				if d.needReply != nil {
					missing, e = d.needReply(m.Mount, missing)
				}
				d.mu.Unlock()
				if e != nil {
					sendErr(s, e)
				} else {
					chunk := d.needChunk
					if chunk <= 0 {
						chunk = len(missing) + 1
					}
					for {
						n := min(chunk, len(missing))
						last := n == len(missing)
						d.needFrames.Add(1)
						send(s, wire.FrameNeed, wire.Need{Mount: m.Mount, Hashes: missing[:n], Last: last})
						missing = missing[n:]
						if last {
							break
						}
					}
				}
				continue
			}
		case wire.FrameBlob:
			var b wire.Blob
			_ = wire.Unmarshal(p, &b)
			d.pieces++
			if d.blobErrors {
				d.mu.Unlock()
				sendErr(s, &wire.Error{Code: wire.CodeENOSPC, Message: "no room"})
				d.mu.Lock()
			}
			blobs[b.Hash] = append(blobs[b.Hash], b.Data...)
			if b.Last {
				sum := sha256.Sum256(blobs[b.Hash])
				if hex.EncodeToString(sum[:]) == b.Hash {
					d.store[b.Hash] = blobs[b.Hash]
				}
				delete(blobs, b.Hash)
			}
		case wire.FrameApply:
			var a wire.Apply
			_ = wire.Unmarshal(p, &a)
			d.applies = append(d.applies, a)
			var ap *wire.Applied
			var e *wire.Error
			if d.applyReply != nil {
				ap, e = d.applyReply(a, len(d.applies))
			}
			if ap == nil && e == nil {
				ap = &wire.Applied{Mount: a.Mount, Batch: a.Batch}
				for _, o := range a.Ops {
					if o.Op == wire.OpPut {
						ap.Files++
						ap.Bytes += int64(len(d.store[o.Hash]))
						if _, ok := d.store[o.Hash]; !ok && o.Hash != wire.EmptyFileSHA256 {
							e = &wire.Error{Code: wire.CodeMissingBlob, Message: o.Path}
						}
					}
				}
				if e == nil {
					d.applyOps(a)
				}
			}
			hang := d.applyHang
			d.mu.Unlock()
			if hang {
				continue
			}
			if e != nil {
				sendErr(s, e)
			} else {
				send(s, wire.FrameApplied, *ap)
			}
			continue
		case wire.FrameRenew:
			d.renews++
			hang := d.renewHang
			d.mu.Unlock()
			if hang {
				continue
			}
			send(s, wire.FrameRenewed, wire.Renewed{Expires: time.Unix(2000003600, 0).UTC()})
			continue
		case wire.FrameEnd:
			var e wire.End
			_ = wire.Unmarshal(p, &e)
			d.ended = append(d.ended, e)
			d.mu.Unlock()
			send(s, wire.FrameEnded, wire.Ended{Reason: "user"})
			return
		}
		d.mu.Unlock()
	}
}

// applyOps keeps the device's last applied manifest in step with the ops
// (the manifest it was last sent, which the client's diff is relative to).
func (d *fakeDevice) applyOps(a wire.Apply) {
	if m := d.lastManifest(a.Mount); m != nil {
		d.applied[a.Mount] = m
	}
}

func (d *fakeDevice) lastManifest(mount string) []wire.Entry {
	for i := len(d.manifests) - 1; i >= 0; i-- {
		if d.manifests[i].Mount == mount {
			return d.manifests[i].Entries
		}
	}
	return nil
}

func (d *fakeDevice) serveRun(s net.Conn) {
	defer s.Close()
	typ, p, err := wire.ReadFrame(s)
	if err != nil || typ != wire.FrameRun {
		return
	}
	var r wire.Run
	_ = wire.Unmarshal(p, &r)
	d.mu.Lock()
	d.runs = append(d.runs, r)
	h := d.runHandler
	d.mu.Unlock()
	go func() { _, _ = io.Copy(io.Discard, s) }() // stdin frames
	if h != nil {
		h(r, s)
	}
}

func execFrame(w io.Writer, typ byte, v any) {
	var b []byte
	switch x := v.(type) {
	case []byte:
		b = x
	default:
		b, _ = json.Marshal(v)
	}
	_ = execproto.Write(w, typ, b)
}
