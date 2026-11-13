package natspath

import (
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/path"
	"net"
	"sync"
	"time"
)

// SwitchConn lets the path.PathConn under QUIC be replaced while QUIC keeps its
// connection (the remote address QUIC sees is fixed). The ICE restart test
// showed ice.Conn survives Agent.Restart, so the switch is used for the NATS
// fallback and for any future path replacement.
type SwitchConn struct {
	mu      sync.Mutex
	cur     path.PathConn
	rd      time.Time
	wd      time.Time
	closed  bool
	events  chan path.Event
	done    chan struct{}
	observe func(path.Event)
}

// NewSwitch starts with cur.
func NewSwitch(cur path.PathConn, observers ...func(path.Event)) *SwitchConn {
	s := &SwitchConn{events: make(chan path.Event, 32), done: make(chan struct{})}
	if len(observers) > 0 {
		s.observe = observers[0]
	}
	s.install(cur)
	return s
}

func (s *SwitchConn) install(c path.PathConn) {
	s.cur = c
	go func() {
		for {
			select {
			case <-s.done:
				return
			case e, ok := <-c.Events():
				if !ok {
					return
				}
				if s.observe != nil {
					s.observe(e)
				}
				s.Notify(e)
			}
		}
	}()
}

// Swap replaces the underlying conn; the caller closes the old one. A blocked reader
// is woken by an expired read deadline on the old conn and retries on the new.
func (s *SwitchConn) Swap(next path.PathConn) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = next.Close()
		return
	}
	old := s.cur
	s.install(next)
	_ = next.SetReadDeadline(s.rd)
	_ = next.SetWriteDeadline(s.wd)
	s.mu.Unlock()
	_ = old.SetReadDeadline(time.Unix(1, 0))
	s.Notify(path.Event{Type: path.EventPathChanged, Info: next.Path()})
}

// Notify delivers an event on the switch's event channel, for transitions
// the owner knows about but the underlying conns do not report (the NATS
// fallback is a Degraded event with the reason).
func (s *SwitchConn) Notify(e path.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	select {
	case s.events <- e:
	default:
	}
}

func (s *SwitchConn) current() path.PathConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur
}

func (s *SwitchConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		c := s.current()
		n, a, err := c.ReadFrom(b)
		if err == nil {
			return n, a, nil
		}
		s.readFailed(err)
		s.mu.Lock()
		swapped, closed := s.cur != c, s.closed
		s.mu.Unlock()
		if closed {
			return 0, nil, net.ErrClosed
		}
		if !swapped {
			return 0, nil, err
		}
	}
}

func (s *SwitchConn) readFailed(err error) {
	if n, ok := err.(net.Error); ok && n.Timeout() {
		return
	}
	if s.observe != nil {
		s.observe(path.Event{Type: path.EventDegraded, Reason: "ice transport failed"})
	}
}

func (s *SwitchConn) WriteTo(b []byte, a net.Addr) (int, error) {
	for i := 0; ; i++ {
		c := s.current()
		n, err := c.WriteTo(b, a)
		if err == nil || i > 0 {
			return n, err
		}
		if s.current() == c {
			return n, err
		}
	}
}

func (s *SwitchConn) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.events)
	c := s.cur
	s.mu.Unlock()
	close(s.done)
	return c.Close()
}

func (s *SwitchConn) LocalAddr() net.Addr       { return path.VirtualLocal() }
func (s *SwitchConn) Path() path.Info           { return s.current().Path() }
func (s *SwitchConn) Events() <-chan path.Event { return s.events }

func (s *SwitchConn) SetDeadline(t time.Time) error {
	_ = s.SetWriteDeadline(t)
	return s.SetReadDeadline(t)
}

func (s *SwitchConn) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.rd = t
	c := s.cur
	s.mu.Unlock()
	return c.SetReadDeadline(t)
}

func (s *SwitchConn) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.wd = t
	c := s.cur
	s.mu.Unlock()
	return c.SetWriteDeadline(t)
}
