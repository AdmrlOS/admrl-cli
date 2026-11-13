//go:build darwin || linux || freebsd

package quic

import (
	"net"
	"runtime"

	"github.com/AdmrlOS/quic-go/internal/protocol"
	"golang.org/x/net/ipv4"
)

type packetBatchWriter interface {
	WriteBatch([]ipv4.Message, int) (int, error)
}

// WriteBatch never unwraps an adapter's FD, which would bypass its policy.
func (c *sconn) WriteBatch(entries []queueEntry) error {
	oob, ok := c.rawConn.(*oobConn)
	if runtime.GOOS != "linux" || !ok || c.capabilities().GSO {
		return c.writeEntries(entries)
	}
	writer, ok := oob.OOBCapablePacketConn.(packetBatchWriter)
	if !ok {
		udp, raw := oob.OOBCapablePacketConn.(*net.UDPConn)
		if !raw {
			return c.writeEntries(entries)
		}
		writer = ipv4.NewPacketConn(udp)
	}
	ai := c.remoteAddrInfo.Load()
	ms := make([]ipv4.Message, len(entries))
	for i, e := range entries {
		if e.gsoSize != 0 {
			return c.writeEntries(entries)
		}
		control := append([]byte(nil), ai.oob...)
		if e.ecn != protocol.ECNUnsupported {
			if a, ok := ai.addr.(*net.UDPAddr); ok && a.IP.To4() != nil {
				control = appendIPv4ECNMsg(control, e.ecn)
			} else {
				control = appendIPv6ECNMsg(control, e.ecn)
			}
		}
		ms[i] = ipv4.Message{Buffers: [][]byte{e.buf.Data}, OOB: control, Addr: ai.addr}
	}
	for len(ms) > 0 {
		n, err := writer.WriteBatch(ms, 0)
		if n > 0 {
			ms = ms[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return c.writeEntries(entries[len(entries)-len(ms):])
		}
	}
	return nil
}

func (c *sconn) writeEntries(entries []queueEntry) error {
	for _, e := range entries {
		if err := c.Write(e.buf.Data, e.gsoSize, e.ecn); err != nil {
			return err
		}
	}
	return nil
}
