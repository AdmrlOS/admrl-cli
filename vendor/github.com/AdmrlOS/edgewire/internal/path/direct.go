package path

import (
	"context"
	quic "github.com/AdmrlOS/quic-go"
	"net"
	"time"
)

// QUICPacketConn preserves direct UDP capabilities and the wrapper policies.
func QUICPacketConn(c PathConn) net.PacketConn { return QUICPacketConnContext(context.Background(), c) }

func QUICPacketConnContext(ctx context.Context, c PathConn) net.PacketConn {
	base := c
	var m *MeterConn
	var send, receive []*RateConn
	for {
		switch w := base.(type) {
		case *MeterConn:
			m, base = w, w.PathConn
		case *RateConn:
			send = append(send, w)
			receive = append(receive, w)
			base = w.PathConn
		case *sendRateConn:
			send = append(send, w.sender)
			base = w.PathConn
		default:
			goto unwrapped
		}
	}
unwrapped:
	if provider, ok := base.(interface {
		QUICPacketConn(context.Context) net.PacketConn
	}); ok {
		if oob, ok := provider.QUICPacketConn(ctx).(quic.OOBCapablePacketConn); ok {
			return &policyOOB{PathConn: c, OOBCapablePacketConn: oob, meter: m, send: send, receive: receive}
		}
	}
	p, ok := base.(*ICEPath)
	if !ok || m == nil || p.sockets == nil {
		return c
	}
	if !p.wasConnected() && !p.useValidPair() {
		if err := p.WaitValid(ctx, 10*time.Second); err != nil {
			return c
		}
	}
	if q := p.directConn(m); q != nil {
		q.sendRates, q.receiveRates, q.fallback = send, receive, c
		return q
	}
	return c
}
