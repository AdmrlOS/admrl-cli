package edgewire

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AdmrlOS/edgewire/internal/session"
)

// Conn is a byte stream for Reliable TCP, and one message per Read/Write otherwise.
// It supports one concurrent reader and writer; writers are serialized.
type Conn struct {
	p           *pooled
	o           Options
	stream      net.Conn
	message     session.MessageStream
	flow        session.Flow
	mu          sync.Mutex
	wmu         sync.Mutex
	rd, wd      time.Time
	readChange  chan struct{}
	closed      bool
	done        chan struct{}
	recoveryMu  sync.Mutex
	recovering  chan struct{}
	replacement *Conn
	recoveryErr error
	dropped     uint64
	tx, rx      atomic.Uint64
}

var _ net.Conn = (*Conn)(nil)

func (p *pooled) open(ctx context.Context, o Options) (*Conn, error) {
	if err := p.change(ctx, o.Service); err != nil {
		return nil, err
	}
	p.update.Lock()
	protocol := p.services[o.Service]
	p.update.Unlock()
	if protocol == "" && p.lan != nil {
		// LAN carries no service list: a Reliable open tries a byte stream
		// and, refused as UDP, a message stream; others are UDP flows.
		if o.Reliability.class != 0 {
			protocol = "udp"
		} else {
			c, err := p.openAs(ctx, o, "tcp")
			var se *session.Error
			if !errors.As(err, &se) || se.Code != session.RelUnsupported {
				p.learn(o.Service, "tcp", err)
				return c, err
			}
			protocol = "udp"
		}
		c, err := p.openAs(ctx, o, protocol)
		p.learn(o.Service, protocol, err)
		return c, err
	}
	if protocol != "tcp" && protocol != "udp" {
		return nil, ErrServiceNotFound
	}
	return p.openAs(ctx, o, protocol)
}

// learn records a LAN service's protocol once a connection opened with it.
func (p *pooled) learn(service, protocol string, err error) {
	if err == nil {
		p.update.Lock()
		p.services[service] = protocol
		p.update.Unlock()
	}
}

func (p *pooled) openAs(ctx context.Context, o Options, protocol string) (*Conn, error) {
	if protocol == "tcp" && o.Reliability.class != 0 {
		return nil, ErrReliabilityUnsupported
	}
	c := &Conn{p: p, o: o, done: make(chan struct{}), readChange: make(chan struct{})}
	prio := session.Normal
	if o.Priority == Low {
		prio = session.Low
	} else if o.Priority == High {
		prio = session.High
	}
	var err error
	if o.Reliability.class == 0 {
		opts := []session.StreamOption{session.WithPriority(prio)}
		if protocol == "udp" {
			opts = append(opts, session.WithMessageMode())
		}
		c.stream, err = p.s.OpenStream(ctx, o.Service, opts...)
		if err == nil && protocol == "udp" {
			c.message = c.stream.(session.MessageStream)
		}
	} else {
		opts := []session.FlowOption{session.WithPriority(prio)}
		r := o.Reliability
		if r.class == 1 {
			tr := string(r.transport)
			if tr == "" {
				tr = "auto"
			}
			opts = append(opts, session.WithDeadline(r.duration, tr, 0))
		} else {
			if r.unordered {
				opts = append(opts, session.WithLossyUnordered(uint32(r.loss*1e6), r.duration, uint32(r.overhead*1e6), r.coder))
			} else {
				opts = append(opts, session.WithLossyCoder(uint32(r.loss*1e6), r.duration, uint32(r.overhead*1e6), r.coder))
			}
		}
		c.flow, err = p.s.OpenFlow(ctx, o.Service, opts...)
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}
func (c *Conn) state() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	select {
	case <-c.p.s.Done():
		return ErrSessionLost
	default:
		return nil
	}
}
func (c *Conn) terminalError() error {
	if s, ok := c.p.s.(interface{ TerminalError() *session.Error }); ok {
		if e := s.TerminalError(); e != nil {
			err := typed(e).(*Error)
			if e.Code == session.OK || e.Code == session.Internal {
				err.Kind = "session_lost"
			}
			return err
		}
	}
	return ErrSessionLost
}

func (c *Conn) Read(b []byte) (n int, err error) {
	defer func() {
		if n > 0 {
			c.rx.Add(uint64(n))
		}
	}()
	if c.o.Reliability.class != 0 {
		next, err := c.recoverConn(true)
		if err != nil {
			return 0, err
		}
		if next != nil {
			return next.Read(b)
		}
	}
	if err := c.state(); err != nil {
		if err == ErrSessionLost {
			return 0, c.terminalError()
		}
		return 0, err
	}
	if c.message == nil && c.flow == nil {
		n, err := c.stream.Read(b)
		if err != nil && c.state() == ErrSessionLost {
			return n, c.terminalError()
		}
		return n, typed(err)
	}
	var msg []byte
	if c.message != nil {
		msg, err = c.message.RecvMessage()
	} else {
		for {
			c.mu.Lock()
			rd, changed := c.rd, c.readChange
			c.mu.Unlock()
			ctx, cancel := context.WithCancel(context.Background())
			var expired bool
			stop := context.AfterFunc(c.p.client.ctx, cancel)
			done := make(chan struct{})
			go func() {
				select {
				case <-changed:
					cancel()
				case <-c.done:
					cancel()
				case <-done:
				}
			}()
			var end context.CancelFunc
			if !rd.IsZero() {
				ctx, end = context.WithDeadline(ctx, rd)
			}
			msg, err = c.flow.Recv(ctx)
			expired = ctx.Err() == context.DeadlineExceeded
			if end != nil {
				end()
			}
			cancel()
			stop()
			close(done)
			if err == nil {
				break
			}
			c.mu.Lock()
			current := c.rd
			c.mu.Unlock()
			if current != rd {
				continue
			}
			if expired {
				err = ErrTimeout
			}
			break
		}
	}
	if err != nil {
		if c.state() == ErrSessionLost {
			if c.o.Reliability.class != 0 {
				return c.Read(b)
			}
			return 0, ErrSessionLost
		}
		return 0, typed(err)
	}
	n = copy(b, msg)
	if n < len(msg) {
		return n, ErrShortBuffer
	}
	return n, nil
}
func (c *Conn) Write(b []byte) (n int, err error) {
	defer func() {
		if n > 0 {
			c.tx.Add(uint64(n))
		}
	}()
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.o.Reliability.class != 0 {
		next, err := c.recoverConn(false)
		if err != nil {
			return 0, err
		}
		if next != nil {
			return next.Write(b)
		}
		if c.state() == ErrSessionLost {
			c.recoveryMu.Lock()
			c.dropped++
			c.recoveryMu.Unlock()
			return len(b), nil
		}
	}
	if err := c.state(); err != nil {
		if err == ErrSessionLost {
			return 0, c.terminalError()
		}
		return 0, err
	}
	c.mu.Lock()
	wd := c.wd
	c.mu.Unlock()
	if !wd.IsZero() && !time.Now().Before(wd) {
		return 0, ErrTimeout
	}
	if c.message == nil && c.flow == nil {
		n, err := c.stream.Write(b)
		if err != nil && c.state() == ErrSessionLost {
			return n, c.terminalError()
		}
		return n, typed(err)
	}
	if len(b) > c.MaxMessageSize() {
		return 0, ErrMessageTooLarge
	}
	if c.message != nil {
		err = c.message.SendMessage(b)
	} else {
		err = c.flow.Send(b)
	}
	if err != nil {
		return 0, typed(err)
	}
	return len(b), nil
}
func (c *Conn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	close(c.done)
	c.mu.Unlock()
	c.recoveryMu.Lock()
	replacement := c.replacement
	c.recoveryMu.Unlock()
	if replacement != nil {
		_ = replacement.Close()
	}
	var err error
	if c.stream != nil {
		err = c.stream.Close()
	} else {
		err = c.flow.Close()
	}
	c.p.release()
	return typed(err)
}
func (c *Conn) CloseWrite() error {
	if c.message != nil || c.flow != nil {
		return ErrReliabilityUnsupported
	}
	if err := c.state(); err != nil {
		return err
	}
	if w, ok := c.stream.(interface{ CloseWrite() error }); ok {
		return typed(w.CloseWrite())
	}
	return ErrReliabilityUnsupported
}
func (c *Conn) MaxMessageSize() int {
	c.recoveryMu.Lock()
	next := c.replacement
	c.recoveryMu.Unlock()
	if next != nil {
		return next.MaxMessageSize()
	}
	if c.message != nil {
		return session.MaxMessage
	}
	if f, ok := c.flow.(interface{ MaxMessageSize() int }); ok {
		return f.MaxMessageSize()
	}
	return 0
}
func (c *Conn) Path() PathInfo {
	c.recoveryMu.Lock()
	next := c.replacement
	c.recoveryMu.Unlock()
	if next != nil {
		return next.Path()
	}
	return c.p.s.Path()
}
func (c *Conn) Stats() Stats {
	c.recoveryMu.Lock()
	next, dropped := c.replacement, c.dropped
	c.recoveryMu.Unlock()
	var s Stats
	if next != nil {
		s = next.Stats()
	} else {
		s = c.p.s.Stats()
	}
	s.DatagramsDropped += dropped
	// Application counters belong to this stable handle, including replacements.
	s.AppTx, s.AppRx = c.tx.Load(), c.rx.Load()
	return s
}

type addr string

func (a addr) Network() string { return "edgewire" }
func (a addr) String() string  { return string(a) }
func (c *Conn) LocalAddr() net.Addr {
	if c.stream != nil {
		return c.stream.LocalAddr()
	}
	return addr("client")
}
func (c *Conn) RemoteAddr() net.Addr { return addr(c.o.DeviceID + "/" + c.o.Service) }
func (c *Conn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}
func (c *Conn) SetReadDeadline(t time.Time) error {
	c.recoveryMu.Lock()
	next := c.replacement
	c.recoveryMu.Unlock()
	if next != nil {
		return next.SetReadDeadline(t)
	}
	c.mu.Lock()
	c.rd = t
	close(c.readChange)
	c.readChange = make(chan struct{})
	c.mu.Unlock()
	if c.stream != nil {
		return typed(c.stream.SetReadDeadline(t))
	}
	return nil
}
func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.recoveryMu.Lock()
	next := c.replacement
	c.recoveryMu.Unlock()
	if next != nil {
		return next.SetWriteDeadline(t)
	}
	c.mu.Lock()
	c.wd = t
	c.mu.Unlock()
	if c.stream != nil {
		return typed(c.stream.SetWriteDeadline(t))
	}
	return nil
}

var _ = io.EOF
