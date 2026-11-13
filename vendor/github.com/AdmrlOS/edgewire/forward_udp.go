package edgewire

import (
	"context"
	"net"
	"sync"
	"time"
)

// forwardUDP keeps one message connection per local peer. A bounded inbox
// drops overload like UDP instead of blocking every other peer.
func forwardUDP(ctx context.Context, address string, o Options) error {
	socket, err := net.ListenPacket("udp", address)
	if err != nil {
		return err
	}
	defer socket.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { socket.Close() })
	defer stop()
	type peer struct {
		inbox  chan []byte
		last   time.Time
		cancel context.CancelFunc
	}
	var mu sync.Mutex
	peers := map[string]*peer{}
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				mu.Lock()
				for key, p := range peers {
					if now.Sub(p.last) >= 60*time.Second {
						delete(peers, key)
						p.cancel()
					}
				}
				mu.Unlock()
			}
		}
	}()
	b := make([]byte, 65536)
	for {
		n, a, e := socket.ReadFrom(b)
		if e != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return e
		}
		key := a.String()
		mu.Lock()
		p := peers[key]
		if p == nil {
			peerctx, peercancel := context.WithCancel(ctx)
			p = &peer{inbox: make(chan []byte, 64), cancel: peercancel}
			peers[key] = p
			wg.Add(1)
			go func(p *peer, a net.Addr, key string) {
				defer wg.Done()
				defer p.cancel()
				defer func() {
					mu.Lock()
					if peers[key] == p {
						delete(peers, key)
					}
					mu.Unlock()
				}()
				remote, e := Open(peerctx, o)
				if e != nil {
					return
				}
				defer remote.Close()
				if remote.MaxMessageSize() == 0 {
					return
				}
				closeRemote := context.AfterFunc(peerctx, func() { remote.Close() })
				defer closeRemote()
				received := make(chan struct{})
				go func() {
					defer close(received)
					defer p.cancel()
					buf := make([]byte, 65536)
					for {
						n, e := remote.Read(buf)
						if e != nil {
							return
						}
						if _, e = socket.WriteTo(buf[:n], a); e != nil {
							return
						}
					}
				}()
				defer func() { remote.Close(); <-received }()
				for {
					select {
					case <-peerctx.Done():
						return
					case msg := <-p.inbox:
						if _, e := remote.Write(msg); e != nil {
							return
						}
					}
				}
			}(p, a, key)
		}
		p.last = time.Now()
		select {
		case p.inbox <- append([]byte(nil), b[:n]...):
		default:
		}
		mu.Unlock()
	}
}
