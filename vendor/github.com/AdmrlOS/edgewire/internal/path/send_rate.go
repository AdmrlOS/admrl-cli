package path

import "net"

// NewSendRate applies an additional local egress cap without lowering ingress.
func NewSendRate(c PathConn, mbps int) PathConn {
	if mbps <= 0 {
		return c
	}
	return &sendRateConn{PathConn: c, sender: NewRate(c, mbps).(*RateConn)}
}

type sendRateConn struct {
	PathConn
	sender *RateConn
}

func (c *sendRateConn) WriteTo(b []byte, a net.Addr) (int, error) { return c.sender.WriteTo(b, a) }
func (c *sendRateConn) Close() error                              { return c.sender.Close() }
