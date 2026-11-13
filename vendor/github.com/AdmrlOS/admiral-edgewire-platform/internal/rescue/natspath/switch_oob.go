package natspath

import (
	"context"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/path"
	quic "github.com/AdmrlOS/quic-go"
	"golang.org/x/net/ipv4"
	"net"
	"sync"
	"syscall"
	"time"
)

type switchOOB struct {
	*SwitchConn
	anchor quic.OOBCapablePacketConn
	mu     sync.Mutex
	conns  map[path.PathConn]net.PacketConn
}

func (s *SwitchConn) QUICPacketConn(ctx context.Context) net.PacketConn {
	c := s.current()
	if ice, ok := c.(*path.ICEPath); ok {
		deadline := time.NewTimer(10 * time.Second)
		defer deadline.Stop()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for !ice.Connected() {
			if s.current() != c {
				return s
			}
			select {
			case <-ctx.Done():
				return s
			case <-s.done:
				return s
			case <-deadline.C:
				return s
			case <-tick.C:
			}
		}
	}
	pc := path.QUICPacketConnContext(ctx, path.NewMeter(c))
	oob, ok := pc.(quic.OOBCapablePacketConn)
	if !ok {
		return s
	}
	return &switchOOB{SwitchConn: s, anchor: oob, conns: map[path.PathConn]net.PacketConn{c: pc}}
}
func (s *switchOOB) target(c path.PathConn) net.PacketConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	if pc := s.conns[c]; pc != nil {
		return pc
	}
	pc := path.QUICPacketConn(path.NewMeter(c))
	s.conns[c] = pc
	return pc
}
func (s *switchOOB) SyscallConn() (syscall.RawConn, error) { return s.anchor.SyscallConn() }
func (s *switchOOB) SetReadBuffer(n int) error             { return s.anchor.SetReadBuffer(n) }
func (s *switchOOB) ReadMsgUDP(b, oob []byte) (int, int, int, *net.UDPAddr, error) {
	for {
		c := s.current()
		pc := s.target(c)
		var n, nn, flags int
		var err error
		if q, ok := pc.(quic.OOBCapablePacketConn); ok {
			n, nn, flags, _, err = q.ReadMsgUDP(b, oob)
		} else {
			n, _, err = pc.ReadFrom(b)
		}
		if err == nil {
			return n, nn, flags, path.VirtualRemote().(*net.UDPAddr), nil
		}
		s.readFailed(err)
		s.SwitchConn.mu.Lock()
		changed, closed := s.cur != c, s.closed
		s.SwitchConn.mu.Unlock()
		if closed {
			return 0, 0, 0, nil, net.ErrClosed
		}
		if !changed {
			return n, nn, flags, nil, err
		}
	}
}
func (s *switchOOB) ReadBatch(ms []ipv4.Message, _ int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	m := &ms[0]
	n, nn, f, a, e := s.ReadMsgUDP(m.Buffers[0], m.OOB)
	if e != nil {
		return 0, e
	}
	m.N, m.NN, m.Flags, m.Addr = n, nn, f, a
	return 1, nil
}
func (s *switchOOB) WriteMsgUDP(b, oob []byte, a *net.UDPAddr) (int, int, error) {
	pc := s.target(s.current())
	if q, ok := pc.(quic.OOBCapablePacketConn); ok {
		return q.WriteMsgUDP(b, oob, a)
	}
	n, e := path.WriteUDPSegments(b, oob, pc.WriteTo)
	return n, 0, e
}
func (s *switchOOB) WriteBatch(ms []ipv4.Message, flags int) (int, error) {
	pc := s.target(s.current())
	if writer, ok := pc.(interface {
		WriteBatch([]ipv4.Message, int) (int, error)
	}); ok {
		return writer.WriteBatch(ms, flags)
	}
	for i, m := range ms {
		if _, _, e := s.WriteMsgUDP(m.Buffers[0], m.OOB, nil); e != nil {
			return i, e
		}
	}
	return len(ms), nil
}
func (s *switchOOB) ReadFrom(b []byte) (int, net.Addr, error) {
	n, _, _, a, e := s.ReadMsgUDP(b, nil)
	return n, a, e
}
func (s *switchOOB) WriteTo(b []byte, _ net.Addr) (int, error) {
	n, _, e := s.WriteMsgUDP(b, nil, nil)
	return n, e
}

// Deadlines belong to the switch, not the retired capability anchor.
func (s *switchOOB) SetDeadline(t time.Time) error { return s.SwitchConn.SetDeadline(t) }
