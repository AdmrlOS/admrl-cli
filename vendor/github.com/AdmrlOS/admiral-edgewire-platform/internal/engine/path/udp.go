package path

import (
	"context"
	"errors"
	"net"
	"sync"
	"syscall"
	"time"
)

// UDPPath is a PathConn over one connected *net.UDPConn with a real peer
// address (spec/lan.md section 6.2: no ICE, STUN, TURN or signalling). Its
// Kind is Direct. QUICPacketConn exposes the socket as an OOB-capable conn so
// QUIC takes the batching/GSO fast path (QUICPacketConnContext).
type UDPPath struct {
	c      *net.UDPConn
	remote *net.UDPAddr
	events chan Event
	once   sync.Once
}

// NewUDP wraps a connected UDP socket; the path owns and closes it.
func NewUDP(c *net.UDPConn) (*UDPPath, error) {
	r, ok := c.RemoteAddr().(*net.UDPAddr)
	if !ok || r == nil {
		return nil, errors.New("path: UDP socket is not connected")
	}
	return &UDPPath{c: c, remote: r, events: make(chan Event)}, nil
}

// DialUDP connects a UDP socket to raddr and wraps it.
func DialUDP(ctx context.Context, raddr *net.UDPAddr) (*UDPPath, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", raddr.String())
	if err != nil {
		return nil, err
	}
	p, err := NewUDP(c.(*net.UDPConn))
	if err != nil {
		_ = c.Close()
	}
	return p, err
}

// RemoteAddr is the peer's real address.
func (p *UDPPath) RemoteAddr() *net.UDPAddr { return p.remote }

// ReadFrom reports the real peer address: QUIC sees it (spec/lan.md 6.2).
func (p *UDPPath) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := p.c.Read(b)
	return n, p.remote, err
}

// WriteTo ignores a: the socket is connected (an explicit destination on a
// connected socket fails with EISCONN on BSDs).
func (p *UDPPath) WriteTo(b []byte, _ net.Addr) (int, error) { return p.c.Write(b) }

func (p *UDPPath) Close() error {
	p.once.Do(func() { close(p.events) })
	return p.c.Close()
}

func (p *UDPPath) LocalAddr() net.Addr                           { return p.c.LocalAddr() }
func (p *UDPPath) SetDeadline(t time.Time) error                 { return p.c.SetDeadline(t) }
func (p *UDPPath) SetReadDeadline(t time.Time) error             { return p.c.SetReadDeadline(t) }
func (p *UDPPath) SetWriteDeadline(t time.Time) error            { return p.c.SetWriteDeadline(t) }
func (p *UDPPath) Events() <-chan Event                          { return p.events }
func (p *UDPPath) QUICPacketConn(context.Context) net.PacketConn { return udpOOB{p} }

func (p *UDPPath) Path() Info {
	return Info{Kind: Direct, LocalType: "host", RemoteType: "host", Local: p.c.LocalAddr().String(), Remote: p.remote.String()}
}

// udpOOB is the OOB view of a UDPPath (quic.OOBCapablePacketConn plus
// net.Conn, so quic-go can batch reads on the descriptor).
type udpOOB struct{ *UDPPath }

func (u udpOOB) SyscallConn() (syscall.RawConn, error) { return u.c.SyscallConn() }
func (u udpOOB) SetReadBuffer(n int) error             { return u.c.SetReadBuffer(n) }
func (u udpOOB) SetWriteBuffer(n int) error            { return u.c.SetWriteBuffer(n) }
func (u udpOOB) Read(b []byte) (int, error)            { return u.c.Read(b) }
func (u udpOOB) Write(b []byte) (int, error)           { return u.c.Write(b) }
func (u udpOOB) RemoteAddr() net.Addr                  { return u.remote }
func (u udpOOB) ReadMsgUDP(b, oob []byte) (int, int, int, *net.UDPAddr, error) {
	n, nn, flags, _, err := u.c.ReadMsgUDP(b, oob)
	return n, nn, flags, u.remote, err
}
func (u udpOOB) WriteMsgUDP(b, oob []byte, _ *net.UDPAddr) (int, int, error) {
	return u.c.WriteMsgUDP(b, oob, nil)
}

// RemoteOf is the address QUIC dials for c: the real peer of a UDPPath
// (possibly under meter and rate wrappers), else the fixed virtual remote.
func RemoteOf(c PathConn) net.Addr {
	for {
		switch w := c.(type) {
		case *MeterConn:
			c = w.PathConn
		case *RateConn:
			c = w.PathConn
		case *sendRateConn:
			c = w.PathConn
		case *UDPPath:
			return w.remote
		default:
			return virtualRemote
		}
	}
}
