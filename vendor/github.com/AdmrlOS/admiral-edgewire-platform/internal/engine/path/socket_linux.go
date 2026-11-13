//go:build linux

package path

import (
	"encoding/binary"
	"golang.org/x/sys/unix"
	"net"
)

func configureDirectSocket(c *net.UDPConn) {
	raw, err := c.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVTOS, 1)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVTCLASS, 1)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 1)
	})
}

// GRO's ancillary segment size is uint16; the final segment may be short.
func udpSegmentSize(oob []byte, receive bool) int {
	typ := int32(unix.UDP_SEGMENT)
	if receive {
		typ = unix.UDP_GRO
	}
	for len(oob) >= unix.CmsgLen(0) {
		h, b, rest, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			return 0
		}
		oob = rest
		if h.Level == unix.IPPROTO_UDP && h.Type == typ && len(b) >= 2 {
			return int(binary.NativeEndian.Uint16(b))
		}
	}
	return 0
}
