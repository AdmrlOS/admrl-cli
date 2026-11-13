package forward

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/session"
)

// Listen accepts local tcp or unix connections and tunnels each over its own
// stream to target. It returns once listening; close the listener to stop.
func Listen(ctx context.Context, s session.Session, addr, target string) (net.Listener, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, Network(addr), addr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				up, err := s.OpenStream(ctx, target)
				if err != nil {
					_ = c.Close()
					return
				}
				Pipe(c, up)
			}()
		}
	}()
	return ln, nil
}

// Stdio tunnels in/out over one stream to target (ProxyCommand style).
func Stdio(ctx context.Context, s session.Session, target string, in io.Reader, out io.Writer) error {
	up, err := s.OpenStream(ctx, target)
	if err != nil {
		return err
	}
	defer up.Close()
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(up, in)
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() { _, _ = io.Copy(out, up); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	case <-s.Done():
	}
	return nil
}

// ListenUDP relays local UDP datagrams over one flow per local source
// address. Flows idle for idle (default 2 minutes) are closed.
func ListenUDP(ctx context.Context, s session.Session, addr, target string, idle time.Duration) (net.PacketConn, error) {
	if idle <= 0 {
		idle = 2 * time.Minute
	}
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	flows := map[string]session.Flow{}
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			key := from.String()
			mu.Lock()
			f := flows[key]
			mu.Unlock()
			if f == nil {
				if f, err = s.OpenFlow(ctx, target); err != nil {
					continue
				}
				mu.Lock()
				flows[key] = f
				mu.Unlock()
				go func() {
					defer func() { mu.Lock(); delete(flows, key); mu.Unlock(); _ = f.Close() }()
					for {
						rctx, cancel := context.WithTimeout(ctx, idle)
						p, err := f.Recv(rctx)
						cancel()
						if err != nil {
							return
						}
						_, _ = pc.WriteTo(p, from)
					}
				}()
			}
			_ = f.Send(buf[:n])
		}
	}()
	return pc, nil
}
