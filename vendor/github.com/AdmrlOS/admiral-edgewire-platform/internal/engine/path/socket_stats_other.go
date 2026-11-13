//go:build !linux

package path

import "net"

func socketBufferStats(*net.UDPConn, map[string]uint64) {}
