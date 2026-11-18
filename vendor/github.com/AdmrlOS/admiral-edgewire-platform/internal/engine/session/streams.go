package session

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/quic-go"
)

// Stream is a data stream; it implements net.Conn plus half-close.
type Stream struct {
	qs     *quic.Stream
	c      *Conn
	target string
	// metered: this is a device-side stream whose payload is billed.
	metered  bool
	delivery deliveryMeter
	msg      bool // mode 1 (see MsgStream)

	ackOnce sync.Once
	ackErr  error
	server  bool
	closed  sync.Once

	prio Priority
	ent  schedEntry
	done chan struct{} // closed with the stream; wakes a Write waiting for budget
	wd   atomic.Int64  // write deadline, unix nanoseconds, 0 = none
}

func newStream(qs *quic.Stream, c *Conn, target string, server bool, p Priority) *Stream {
	s := &Stream{qs: qs, c: c, target: target, server: server, prio: p, metered: server,
		ent: schedEntry{w: p.Weight(), bulk: p < High}, done: make(chan struct{})}
	if server {
		c.smu.Lock()
		c.streams[s] = struct{}{}
		c.smu.Unlock()
	}
	return s
}

// streamErr maps a QUIC stream reset to the EdgeWire code carried in it
// (spec/wire.md section 9.2). Codes the receiver does not know become a
// generic INTERNAL stream error.
func streamErr(err error) error {
	var se *quic.StreamError
	if errors.As(err, &se) {
		code := Internal
		if v := uint64(se.ErrorCode); v <= uint64(RelUnsupported) || (v >= uint64(DeadlineExpired) && v <= uint64(ServiceClosed)) {
			code = ErrorCode(v) // #nosec G115 -- range checked above
		}
		return &Error{Code: code, Reason: "stream reset"}
	}
	return err
}

// abort resets the stream in both directions with code (STOP_SENDING and
// RESET_STREAM) and releases it.
func (s *Stream) abort(code ErrorCode) {
	s.qs.CancelRead(quic.StreamErrorCode(code))
	s.qs.CancelWrite(quic.StreamErrorCode(code))
	s.closeAll()
}

func (s *Stream) writeDeadline() time.Time {
	if v := s.wd.Load(); v != 0 {
		return time.Unix(0, v)
	}
	return time.Time{}
}

type addr string

func (a addr) Network() string { return "edgewire" }
func (a addr) String() string  { return string(a) }

func (s *Stream) ack() error {
	if !s.server {
		return nil
	}
	s.ackOnce.Do(func() {
		s.ackErr = WriteFrame(s.qs, StreamResult{OK: true})
	})
	return s.ackErr
}

// Ack confirms the stream to the client (done implicitly on first I/O).
func (s *Stream) Ack() error { return s.ack() }

// Reject refuses the stream with code and closes it.
func (s *Stream) Reject(code ErrorCode) error {
	var err error
	s.ackOnce.Do(func() {
		s.ackErr = errors.New("session: stream rejected")
		err = WriteFrame(s.qs, StreamResult{OK: false, Code: code})
	})
	s.closeAll()
	return err
}

// Reject refuses a stream returned by AcceptStream.
func Reject(c net.Conn, code ErrorCode) error {
	switch s := c.(type) {
	case *Stream:
		return s.Reject(code)
	case *MsgStream:
		return s.Reject(code)
	}
	return c.Close()
}

func (s *Stream) Read(b []byte) (int, error) {
	if err := s.ack(); err != nil {
		return 0, err
	}
	n, err := s.qs.Read(b)
	if s.metered && !s.delivery.service.Load() {
		s.c.count(false, n) // client to service: rx at the device
	}
	return n, streamErr(err)
}

func (s *Stream) Write(b []byte) (int, error) {
	if err := s.ack(); err != nil {
		return 0, err
	}
	n, err := s.c.sched.write(&s.ent, s.prio, b, s.qs.Write, s.done, s.writeDeadline)
	if s.metered {
		s.c.count(true, n) // service to client: tx at the device
	}
	return n, streamErr(err)
}

// CloseWrite finishes the send side, leaving the receive side open.
func (s *Stream) CloseWrite() error {
	if err := s.ack(); err != nil {
		return err
	}
	return s.qs.Close()
}

func (s *Stream) closeAll() {
	s.closed.Do(func() {
		_ = s.qs.Close()
		s.qs.CancelRead(0)
		close(s.done)
		s.c.open.Add(-1)
		if s.server {
			s.c.smu.Lock()
			delete(s.c.streams, s)
			s.c.smu.Unlock()
		}
	})
}

// Close ends both directions.
func (s *Stream) Close() error { s.closeAll(); return nil }

func (s *Stream) LocalAddr() net.Addr               { return addr("edgewire-local") }
func (s *Stream) RemoteAddr() net.Addr              { return addr("edgewire:" + s.target) }
func (s *Stream) SetReadDeadline(t time.Time) error { return s.qs.SetReadDeadline(t) }

func (s *Stream) SetDeadline(t time.Time) error {
	s.setWD(t)
	return s.qs.SetDeadline(t)
}

func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.setWD(t)
	return s.qs.SetWriteDeadline(t)
}

func (s *Stream) setWD(t time.Time) {
	if t.IsZero() {
		s.wd.Store(0)
		return
	}
	s.wd.Store(t.UnixNano())
}

// Priority is the sender-side scheduling priority of the stream.
func (s *Stream) Priority() Priority { return s.prio }

// OpenStream opens a reliable stream to target: one QUIC stream plus one
// round trip for the device's StreamResult.
func (c *Conn) OpenStream(ctx context.Context, target string, opts ...StreamOption) (net.Conn, error) {
	if c.role != identity.RoleClient {
		return nil, errors.New("session: OpenStream is client side")
	}
	so, err := buildStreamOpts(opts)
	if err != nil {
		return nil, err
	}
	qs, err := c.q.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { qs.CancelRead(0); qs.CancelWrite(0) })
	defer stop()
	fail := func(err error) (net.Conn, error) {
		qs.CancelRead(0)
		qs.CancelWrite(0)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if err := WriteFrame(qs, StreamOpen{Target: target, Prio: wirePrio(so.prio), Mode: so.mode}); err != nil {
		return fail(err)
	}
	var r StreamResult
	if err := ReadFrame(qs, &r, maxOpenMsg); err != nil {
		return fail(err)
	}
	if !r.OK {
		qs.CancelRead(0)
		_ = qs.Close()
		return nil, &Error{r.Code, "stream to " + target}
	}
	c.open.Add(1)
	c.total.Add(1)
	st := newStream(qs, c, target, false, so.prio)
	if so.mode == ModeMessageStream {
		return newMsgStream(st), nil
	}
	return st, nil
}

// acceptStreams reads StreamOpen off every new stream concurrently so a slow
// or hostile client cannot hold up the others.
func (c *Conn) acceptStreams() {
	for {
		qs, err := c.q.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go c.admitStream(qs)
	}
}

func (c *Conn) admitStream(qs *quic.Stream) {
	_ = qs.SetReadDeadline(time.Now().Add(10 * time.Second))
	var o StreamOpen
	if err := ReadFrame(qs, &o, maxOpenMsg); err != nil {
		qs.CancelRead(0)
		qs.CancelWrite(0)
		return
	}
	_ = qs.SetReadDeadline(time.Time{})
	reject := func(code ErrorCode) {
		_ = WriteFrame(qs, StreamResult{Code: code})
		_ = qs.Close()
		qs.CancelRead(0)
	}
	proto, ok := c.service(o.Target)
	if !ok {
		reject(TargetDenied)
		return
	}
	// LAN: the QUIC stream limit is set before the credential is known, so
	// the credential's limits.streams is enforced here (spec/lan.md 6.2).
	if c.cfg.AuthMode == AuthLAN && c.open.Load() >= c.params.MaxIncomingStreams {
		reject(LimitExceeded)
		return
	}
	// spec/wire.md section 7.1: byte streams (mode 0) carry tcp services,
	// message streams (mode 1) udp services; any other mode is refused.
	switch {
	case o.Mode != ModeByteStream && o.Mode != ModeMessageStream,
		o.Mode == ModeByteStream && proto == ProtoUDP,
		o.Mode == ModeMessageStream && proto != ProtoUDP:
		reject(RelUnsupported)
		return
	}
	s := newStream(qs, c, o.Target, true, peerPrio(o.Prio))
	s.msg = o.Mode == ModeMessageStream
	c.open.Add(1)
	c.total.Add(1)
	select {
	case c.accepted <- s:
	case <-c.done:
		s.closeAll()
	}
}

// Service protocols (spec/wire.md section 9.3). ProtoStdio is the internal
// rescue application's.
const (
	ProtoTCP   = "tcp"
	ProtoUDP   = "udp"
	ProtoStdio = "stdio"
)

// abortTargets aborts every stream and closes every flow bound to a removed
// service (spec/grant.md section 5, shrink): streams get STOP_SENDING and
// RESET_STREAM with TARGET_DENIED. It runs within the renewal that caused the
// shrink, well inside the 1 s bound.
func (c *Conn) abortTargets(removed []string) {
	gone := map[string]bool{}
	for _, t := range removed {
		gone[t] = true
	}
	c.smu.Lock()
	var doomed []*Stream
	for s := range c.streams {
		if gone[s.target] {
			doomed = append(doomed, s)
		}
	}
	c.smu.Unlock()
	for _, s := range doomed {
		s.abort(TargetDenied)
	}
	c.fmu.Lock()
	var flows []*flow
	for id, f := range c.flows {
		if gone[f.target] {
			flows = append(flows, f)
			delete(c.flows, id)
		}
	}
	c.fmu.Unlock()
	for _, f := range flows {
		f.shut()
		_ = c.writeCtrl(Msg{T: MsgFlowClose, FlowID: f.id})
	}
}

// AcceptStream returns the next stream whose target passed authorisation.
func (c *Conn) AcceptStream(ctx context.Context) (net.Conn, string, error) {
	if c.role != identity.RoleDevice {
		return nil, "", errors.New("session: AcceptStream is device side")
	}
	for {
		select {
		case s := <-c.accepted:
			if !c.granted(s.target) { // shrunk away while queued
				s.abort(TargetDenied)
				continue
			}
			if s.msg {
				return newMsgStream(s), s.target, nil
			}
			return s, s.target, nil
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case <-c.done:
			return nil, "", net.ErrClosed
		}
	}
}
