package path

import (
	quic "github.com/AdmrlOS/quic-go"
	"golang.org/x/net/ipv4"
	"net"
	"time"
)

// policyOOB preserves the outer meter and token buckets around a transport
// which supplies its own OOB reader (not a second reader of its socket FD).
type policyOOB struct {
	PathConn
	quic.OOBCapablePacketConn
	meter         *MeterConn
	send, receive []*RateConn
}

func (p *policyOOB) SetDeadline(t time.Time) error      { return p.PathConn.SetDeadline(t) }
func (p *policyOOB) SetReadDeadline(t time.Time) error  { return p.PathConn.SetReadDeadline(t) }
func (p *policyOOB) SetWriteDeadline(t time.Time) error { return p.PathConn.SetWriteDeadline(t) }
func (p *policyOOB) Close() error                       { return p.PathConn.Close() }
func (p *policyOOB) LocalAddr() net.Addr                { return p.PathConn.LocalAddr() }
func (p *policyOOB) ReadFrom(b []byte) (int, net.Addr, error) {
	n, _, _, a, e := p.ReadMsgUDP(b, nil)
	return n, a, e
}
func (p *policyOOB) WriteTo(b []byte, a net.Addr) (int, error) {
	n, _, e := p.WriteMsgUDP(b, nil, nil)
	return n, e
}
func (p *policyOOB) ReadMsgUDP(b, oob []byte) (int, int, int, *net.UDPAddr, error) {
	for {
		n, nn, flags, a, err := p.OOBCapablePacketConn.ReadMsgUDP(b, oob)
		if err != nil {
			return n, nn, flags, a, err
		}
		allowed := true
		for _, r := range p.receive {
			if !r.admit(float64(n)) {
				r.dropped.Add(1)
				allowed = false
				break
			}
		}
		if !allowed {
			continue
		}
		if p.meter != nil {
			p.meter.n[p.Path().Kind][1].Add(uint64(n))
		}
		return n, nn, flags, a, nil
	}
}
func (p *policyOOB) ReadBatch(ms []ipv4.Message, _ int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	m := &ms[0]
	n, nn, f, a, e := p.ReadMsgUDP(m.Buffers[0], m.OOB)
	if e != nil {
		return 0, e
	}
	m.N, m.NN, m.Flags, m.Addr = n, nn, f, a
	return 1, nil
}
func (p *policyOOB) WriteMsgUDP(b, oob []byte, a *net.UDPAddr) (int, int, error) {
	for _, r := range p.send {
		if e := r.wait(len(b)); e != nil {
			return 0, 0, e
		}
	}
	n, nn, e := p.OOBCapablePacketConn.WriteMsgUDP(b, oob, a)
	if p.meter != nil && n > 0 {
		p.meter.n[p.Path().Kind][0].Add(uint64(n))
	}
	return n, nn, e
}

func (p *policyOOB) WriteBatch(ms []ipv4.Message, flags int) (int, error) {
	for _, m := range ms {
		for _, r := range p.send {
			if err := r.wait(len(m.Buffers[0])); err != nil {
				return 0, err
			}
		}
	}
	var n int
	var err error
	if writer, ok := p.OOBCapablePacketConn.(interface {
		WriteBatch([]ipv4.Message, int) (int, error)
	}); ok {
		n, err = writer.WriteBatch(ms, flags)
	} else {
		for _, m := range ms {
			if _, _, err = p.OOBCapablePacketConn.WriteMsgUDP(m.Buffers[0], m.OOB, m.Addr.(*net.UDPAddr)); err != nil {
				break
			}
			n++
		}
	}
	if p.meter != nil {
		for _, m := range ms[:n] {
			p.meter.n[p.Path().Kind][0].Add(uint64(len(m.Buffers[0])))
		}
	}
	return n, err
}

// WriteUDPSegments splits an offloaded packet before a basic/relay transport.
func WriteUDPSegments(b, oob []byte, write func([]byte, net.Addr) (int, error)) (int, error) {
	return writeSegments(b, udpSegmentSize(oob, false), write)
}
