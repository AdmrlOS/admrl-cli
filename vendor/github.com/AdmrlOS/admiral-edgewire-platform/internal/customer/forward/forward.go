// Package forward connects session streams and flows to local targets on the
// device (tcp, udp, unix) and exposes local listeners on the client.
package forward

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/observation"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/session"
)

// Kind of a device target.
type Kind string

const (
	KindTCP  Kind = "tcp"
	KindUDP  Kind = "udp"
	KindUnix Kind = "unix"
)

// Target is one entry of the device allowlist (RFC section 9).
type Target struct {
	ID      string
	Kind    Kind
	Address string
	// Dial is the caller-owned container-scoped service dialer. When supplied,
	// it is used exclusively; failure never falls back to host address dialing.
	Dial func(context.Context) (net.Conn, error)
	// AllowLAN permits non-loopback tcp/udp addresses. Without it the dial is
	// refused even if DNS later resolves the name elsewhere.
	AllowLAN bool
}

// Targets is the device allowlist keyed by target id. Absent means denied.
type Targets map[string]Target

// Validate checks every entry.
func (ts Targets) Validate() error {
	for id, t := range ts {
		if id != t.ID {
			return fmt.Errorf("forward: target key %q != id %q", id, t.ID)
		}
		if err := t.validate(); err != nil {
			return fmt.Errorf("forward: target %q: %w", id, err)
		}
	}
	return nil
}

func (t Target) validate() error {
	switch t.Kind {
	case KindTCP, KindUDP:
		host, port, err := net.SplitHostPort(t.Address)
		if err != nil || port == "" {
			return errors.New("address must be host:port")
		}
		if !t.AllowLAN && !isLoopbackHost(host) {
			return errors.New("non-loopback address requires allow_lan")
		}
	case KindUnix:
		if !filepath.IsAbs(t.Address) {
			return errors.New("unix address must be absolute")
		}
	default:
		return fmt.Errorf("unknown kind %q", t.Kind)
	}
	return nil
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// Allow adapts the allowlist (intersected with the grant's targets by the
// server) to session.Config.Allow.
func (ts Targets) Allow(id string) bool { _, ok := ts[id]; return ok }

func (t Target) connect(ctx context.Context) (net.Conn, error) {
	if t.Dial != nil {
		return t.Dial(ctx)
	}
	return t.dialer().DialContext(ctx, string(t.Kind), t.Address)
}

func (t Target) dialer() *net.Dialer {
	d := &net.Dialer{Timeout: 5 * time.Second}
	if !t.AllowLAN {
		d.Control = func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil || !isLoopbackHost(host) {
				return fmt.Errorf("forward: %s is not loopback", address)
			}
			return nil
		}
	}
	return d
}

// Serve accepts streams and flows from a device-side session until it ends.
// ctx cancellation stops accepting; in-flight streams run to completion.
func Serve(ctx context.Context, s session.Session, ts Targets) error {
	life := observation.New(ctx, nil, nil)
	owned := make(Targets, len(ts))
	for id, t := range ts {
		owned[id] = t
	}
	ts = owned
	for id, t := range ts {
		old := t
		t.Dial = func(ctx context.Context) (net.Conn, error) {
			c, e := old.connect(ctx)
			if e != nil {
				return nil, e
			}
			return life.Track(c)
		}
		ts[id] = t
	}
	var loops sync.WaitGroup
	loops.Add(2)
	go func() { defer loops.Done(); _ = serveStreams(life.Context(), s, ts, life) }()
	go func() { defer loops.Done(); _ = serveFlows(life.Context(), s, ts, life) }()
	<-ctx.Done()
	life.Finish()
	loops.Wait()
	return ctx.Err()
}

func serveStreams(ctx context.Context, s session.Session, ts Targets, life *observation.Lifecycle) error {
	for {
		c, id, err := s.AcceptStream(ctx)
		if err != nil {
			return err
		}
		life.Go(func() {
			t, ok := ts[id]
			if !ok {
				_ = session.Reject(c, session.TargetDenied)
				return
			}
			ServeStream(ctx, c, t)
		})
	}
}

// ServeStream connects an accepted stream to t and pipes until either ends.
func ServeStream(ctx context.Context, c net.Conn, t Target) {
	network := string(t.Kind)
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_ = network
	up, err := t.connect(dctx)
	if err != nil {
		_ = session.Reject(c, session.TargetUnreachable)
		return
	}
	if err := ack(c); err != nil {
		_ = up.Close()
		return
	}
	if ms, ok := c.(session.MessageStream); ok {
		PipeMessages(ms, up)
		return
	}
	Pipe(c, up)
}

func serveFlows(ctx context.Context, s session.Session, ts Targets, life *observation.Lifecycle) error {
	for {
		r, err := s.AcceptFlow(ctx)
		if err != nil {
			return err
		}
		life.Go(func() {
			t, ok := ts[r.Target]
			if !ok || t.Kind != KindUDP {
				_ = r.Reject(session.TargetDenied)
				return
			}
			up, err := t.connect(ctx)
			if err != nil {
				_ = r.Reject(session.TargetUnreachable)
				return
			}
			f, err := r.Accept()
			if err != nil {
				_ = up.Close()
				return
			}
			PipeFlow(ctx, f, up)
		})
	}
}

// PipeMessages relays a message stream to a connected UDP socket: one frame
// is one datagram each way, in order, never dropped (spec/reliability.md
// section 4). When the socket cannot take data the QUIC stream is not read, so
// the client is back-pressured; the sender side blocks in SendMessage.
func PipeMessages(ms session.MessageStream, up net.Conn) {
	delivered := session.ServiceDelivery(ms)
	defer ms.Close()
	defer up.Close()
	done := make(chan struct{})
	defer func() { _ = up.Close(); _ = ms.Close(); <-done }()
	go func() { // service -> client
		defer close(done)
		buf := make([]byte, 64<<10)
		for {
			n, err := up.Read(buf)
			if err != nil {
				return
			}
			if ms.SendMessage(buf[:n]) != nil {
				return
			}
		}
	}()
	go func() { <-done; _ = ms.Close() }()
	for { // client -> service
		p, err := ms.RecvMessage()
		if err != nil {
			if err == io.EOF {
				// UDP has no EOF: allow in-flight replies a short grace.
				select {
				case <-done:
				case <-time.After(time.Second):
				}
				_ = ms.CloseWrite()
			}
			return
		}
		n, err := up.Write(p)
		delivered(n)
		if err != nil {
			return
		}
	}
}

// PipeFlow copies datagrams between a flow and a connected UDP conn.
func PipeFlow(ctx context.Context, f session.Flow, up net.Conn) {
	defer up.Close()
	defer f.Close()
	delivered := session.ServiceDelivery(f)
	done := make(chan struct{})
	defer func() { _ = up.Close(); _ = f.Close(); <-done }()
	go func() {
		defer close(done)
		buf := make([]byte, 64<<10)
		for {
			n, err := up.Read(buf)
			if err != nil {
				return
			}
			_ = f.Send(buf[:n]) // too large or congested: dropped like UDP
		}
	}()
	go func() { <-done; _ = up.Close() }()
	for {
		p, err := f.Recv(ctx)
		if err != nil {
			return
		}
		n, err := up.Write(p)
		delivered(n)
		if err != nil {
			return
		}
	}
}

// Pipe copies both directions with half-close and closes both on return.
func Pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	delivered := session.ServiceDelivery(a)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		if src == a {
			_, _ = io.Copy(deliveryWriter{dst, delivered}, src)
		} else {
			_, _ = io.Copy(dst, src)
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	wg.Add(2)
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

type deliveryWriter struct {
	io.Writer
	delivered func(int)
}

func (w deliveryWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	w.delivered(n)
	return n, err
}

// Network returns the local listen network for an address: "unix" for
// absolute paths, otherwise "tcp".
func Network(addr string) string {
	if strings.HasPrefix(addr, "/") {
		return "unix"
	}
	return "tcp"
}

// ack confirms an accepted session stream; plain conns need no ack.
func ack(c net.Conn) error {
	if a, ok := c.(interface{ Ack() error }); ok {
		return a.Ack()
	}
	return nil
}
