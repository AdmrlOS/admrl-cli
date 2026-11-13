//go:build linux

package path

import (
	"golang.org/x/sys/unix"
	"net"
)

func socketBufferStats(c *net.UDPConn, out map[string]uint64) {
	raw, err := c.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		for name, opt := range map[string]int{"sndbuf": unix.SO_SNDBUF, "rcvbuf": unix.SO_RCVBUF} {
			n, e := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, opt)
			if e == nil && n > 0 {
				out[name] = uint64(n)
			}
		}
	})
}
