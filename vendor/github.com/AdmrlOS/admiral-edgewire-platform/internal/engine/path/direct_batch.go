package path

import (
	"errors"
	"golang.org/x/net/ipv4"
	"net"
)

// WriteBatch reaches Linux sendmmsg through x/net without bypassing ICE's
// selected tuple, accounting or signed/local buckets. Other OSes use sendmsg.
func (d *directConn) WriteBatch(ms []ipv4.Message, flags int) (int, error) {
	s, a := d.p.selectedSocket()
	if s == nil {
		for i, m := range ms {
			if _, _, e := d.WriteMsgUDP(m.Buffers[0], m.OOB, nil); e != nil {
				return i, e
			}
		}
		return len(ms), nil
	}
	for _, m := range ms {
		for _, r := range d.sendRates {
			if e := r.wait(len(m.Buffers[0])); e != nil {
				return 0, e
			}
		}
	}
	out := make([]ipv4.Message, len(ms))
	copy(out, ms)
	for i := range out {
		out[i].Addr = a
	}
	n, e := ipv4.NewPacketConn(s.UDPConn).WriteBatch(out, flags)
	for _, m := range out[:n] {
		d.n[Direct][0].Add(uint64(len(m.Buffers[0])))
	}
	if e != nil {
		select {
		case <-d.p.closed:
		default:
			if droppedWhileRetiring(e) && (d.p.selectedSocketChanged(s) || !errors.Is(e, net.ErrClosed)) {
				return len(ms), nil
			}
		}
	}
	return n, e
}
func (p *ICEPath) selectedSocketChanged(old *iceSocket) bool {
	s, _ := p.selectedSocket()
	return s != old
}
