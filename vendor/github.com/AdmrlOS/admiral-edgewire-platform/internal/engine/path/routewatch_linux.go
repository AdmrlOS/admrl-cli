//go:build linux

package path

import (
	"errors"
	"os"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// routeChanges subscribes to rtnetlink link and address notifications. The
// returned channel receives (coalesced) after each batch of messages and is
// closed if the socket fails; stop closes the socket. The socket sits in the
// Go netpoller, so an idle host costs no wakeups. nil when unavailable.
func routeChanges() (<-chan struct{}, func()) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, func() {}
	}
	groups := uint32(unix.RTMGRP_LINK | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		unix.Close(fd)
		return nil, func() {}
	}
	f := os.NewFile(uintptr(fd), "rtnetlink")
	out := make(chan struct{}, 1)
	var once sync.Once
	stop := func() { once.Do(func() { f.Close() }) }
	go func() {
		defer close(out)
		buf := make([]byte, 16<<10)
		for {
			if _, err := f.Read(buf); err != nil && !errors.Is(err, syscall.ENOBUFS) {
				return // closed by stop, or a socket failure: the caller polls
			}
			// ENOBUFS means notifications were dropped; re-read anyway.
			select {
			case out <- struct{}{}:
			default:
			}
		}
	}()
	return out, stop
}
