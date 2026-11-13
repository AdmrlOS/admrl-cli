package edgewire

import (
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
)

func fmtPort(p int) string { return strconv.Itoa(p) }
func listenLocal(address string) ([]net.Listener, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, ErrInvalidArgument
	}
	if !loopback(host) {
		l, e := net.Listen("tcp", address)
		if e != nil {
			return nil, e
		}
		return []net.Listener{l}, nil
	}
	a, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		return nil, err
	}
	port = fmtPort(a.Addr().(*net.TCPAddr).Port)
	b, err := net.Listen("tcp6", net.JoinHostPort("::1", port))
	if err != nil {
		a.Close()
		return nil, err
	}
	return []net.Listener{a, b}, nil
}

// Forward serves local TCP connections until ctx is cancelled. A loopback address
// binds both families atomically: an occupied IPv4 or IPv6 port fails the call.
func Forward(ctx context.Context, listen string, o Options) error {
	var err error
	o, err = defaults(o)
	if err != nil {
		return err
	}
	if strings.HasPrefix(listen, "udp://") {
		return forwardUDP(ctx, strings.TrimPrefix(listen, "udp://"), o)
	}
	ls, err := listenLocal(listen)
	if err != nil {
		return err
	}
	defer func() {
		for _, l := range ls {
			l.Close()
		}
	}()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	var mu sync.Mutex
	active := map[net.Conn]struct{}{}
	stop := context.AfterFunc(ctx, func() {
		for _, l := range ls {
			l.Close()
		}
		mu.Lock()
		defer mu.Unlock()
		for c := range active {
			c.Close()
		}
	})
	defer stop()
	errs := make(chan error, len(ls))
	for _, l := range ls {
		wg.Add(1)
		go func(l net.Listener) {
			defer wg.Done()
			for {
				local, e := l.Accept()
				if e != nil {
					errs <- e
					return
				}
				mu.Lock()
				active[local] = struct{}{}
				mu.Unlock()
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer local.Close()
					defer func() { mu.Lock(); delete(active, local); mu.Unlock() }()
					remote, e := Open(ctx, o)
					if e != nil {
						return
					}
					defer remote.Close()
					end := context.AfterFunc(ctx, func() { remote.Close() })
					defer end()
					done := make(chan struct{}, 1)
					go func() { io.Copy(local, remote); done <- struct{}{} }()
					io.Copy(remote, local)
					local.Close()
					remote.Close()
					<-done
				}()
			}
		}(l)
	}
	select {
	case <-ctx.Done():
		err = ctx.Err()
	case err = <-errs:
	}
	cancel()
	wg.Wait()
	return err
}
