//go:build !linux && !darwin

package path

import "net"

func configureDirectSocket(c *net.UDPConn) {}
func udpSegmentSize([]byte, bool) int      { return 0 }
