package path

import (
	"net"
	"sync/atomic"
)

// MeterConn counts QUIC packet bytes at the path boundary per path kind and direction, as diagnostics (wire_tx, wire_rx): these
// counts are never billed (spec/wire.md section 11.1). The kind is the
// one in force when the packet crossed, so a path change splits the totals.
type MeterConn struct {
	PathConn
	n [numKinds][2]atomic.Uint64 // [kind][0=tx,1=rx]
}

// NewMeter wraps c.
func NewMeter(c PathConn) *MeterConn { return &MeterConn{PathConn: c} }

func (m *MeterConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, err := m.PathConn.ReadFrom(b)
	if n > 0 {
		m.n[m.PathConn.Path().Kind][1].Add(uint64(n))
	}
	return n, a, err
}

func (m *MeterConn) WriteTo(b []byte, a net.Addr) (int, error) {
	n, err := m.PathConn.WriteTo(b, a)
	if n > 0 {
		m.n[m.PathConn.Path().Kind][0].Add(uint64(n))
	}
	return n, err
}

// Bytes returns the cumulative count for one kind and direction.
func (m *MeterConn) Bytes(k Kind, tx bool) uint64 {
	d := 1
	if tx {
		d = 0
	}
	return m.n[k][d].Load()
}
