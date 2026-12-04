package path

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/pion/stun/v4"

	"github.com/pion/ice/v4"
	"github.com/pion/transport/v5"
)

// PreparedCandidates owns host sockets opened before token/session exchange.
// Transfer installs those exact sockets in the grant-configured agent, so
// advertised ports stay usable. Close releases only sockets not transferred.
type PreparedCandidates struct {
	mu      sync.Mutex
	sockets []preparedSocket
	done    chan struct{}
	cancel  context.CancelFunc
}
type preparedSocket struct {
	conn transport.UDPConn
	cand ice.Candidate
}

func PrepareCandidates(ctx context.Context, cfg ICEConfig, stunURLs ...string) *PreparedCandidates {
	ctx, cancel := context.WithCancel(ctx)
	p := &PreparedCandidates{done: make(chan struct{}), cancel: cancel}
	go func() {
		defer close(p.done)
		n := cfg.Net
		if n == nil {
			var err error
			n, err = newFreshNet()
			if err != nil {
				return
			}
		}
		filter := cfg.InterfaceFilter
		if filter == nil {
			filter = DefaultInterfaceFilter
		}
		for _, ip := range localAddrsWithLoopback(n, filter, cfg.IncludeLoopback) {
			p.mu.Lock()
			full := len(p.sockets) >= maxRemoteCands
			p.mu.Unlock()
			if full {
				break
			}
			if ctx.Err() != nil {
				return
			}
			network := "udp4"
			if ip.Is6() {
				network = "udp6"
			}
			c, err := n.ListenUDP(network, &net.UDPAddr{IP: net.IP(ip.AsSlice())})
			if err != nil {
				continue
			}
			a := c.LocalAddr().(*net.UDPAddr)
			cand, err := ice.NewCandidateHost(&ice.CandidateHostConfig{Network: network, Address: ip.String(), Port: a.Port, Component: 1})
			if err != nil {
				_ = c.Close()
				continue
			}
			p.mu.Lock()
			p.sockets = append(p.sockets, preparedSocket{c, cand})
			p.mu.Unlock()
		}
		// STUN uses separate sockets; each mapping and its base port transfer
		// together. Only caller-configured unauthenticated STUN is permitted.
		var wg sync.WaitGroup
		for i, raw := range stunURLs {
			if i >= 4 {
				break
			}
			u, err := stun.ParseURI(raw)
			if err != nil || u.Scheme != stun.SchemeTypeSTUN {
				continue
			}
			wg.Add(1)
			go func() { defer wg.Done(); p.gatherSrflx(ctx, n, u) }()
		}
		wg.Wait()
	}()
	return p
}
func (p *PreparedCandidates) gatherSrflx(ctx context.Context, n transport.Net, u *stun.URI) {
	lookup, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	host := u.Host
	if net.ParseIP(host) == nil {
		ips, err := net.DefaultResolver.LookupNetIP(lookup, "ip4", host)
		if err != nil || len(ips) == 0 {
			return
		}
		host = ips[0].String()
	}
	addr, err := n.ResolveUDPAddr("udp4", net.JoinHostPort(host, fmt.Sprint(u.Port)))
	if err != nil {
		return
	}
	c, err := n.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		return
	}
	keep := false
	defer func() {
		if !keep {
			_ = c.Close()
		}
	}()
	deadline := time.Now().Add(750 * time.Millisecond)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	msg := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	if _, err = c.WriteTo(msg.Raw, addr); err != nil {
		return
	}
	buf := make([]byte, 1500)
	for {
		nr, from, e := c.ReadFrom(buf)
		if e != nil {
			return
		}
		if from.String() != addr.String() {
			continue
		}
		r := &stun.Message{Raw: append([]byte(nil), buf[:nr]...)}
		if r.Decode() != nil || r.TransactionID != msg.TransactionID || r.Type != stun.BindingSuccess {
			continue
		}
		var mapped stun.XORMappedAddress
		if mapped.GetFrom(r) != nil {
			return
		}
		// Like pion, signal no base (RFC 8839 section 5.1); Transfer records it locally.
		cand, e := ice.NewCandidateServerReflexive(&ice.CandidateServerReflexiveConfig{Network: "udp4", Address: mapped.IP.String(), Port: mapped.Port, Component: 1, RelAddr: "0.0.0.0", RelPort: 9})
		if e != nil || ctx.Err() != nil {
			return
		}
		if !stop() {
			return
		}
		_ = c.SetDeadline(time.Time{})
		p.mu.Lock()
		if len(p.sockets) >= maxRemoteCands {
			p.mu.Unlock()
			return
		}
		p.sockets = append(p.sockets, preparedSocket{c, cand})
		p.mu.Unlock()
		keep = true
		return
	}
}

func (p *PreparedCandidates) Candidates() []string {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, s := range p.sockets {
		if len(out) == maxRemoteCands {
			break
		}
		out = append(out, s.cand.Marshal())
	}
	return out
}

func (p *PreparedCandidates) Close() {
	if p == nil {
		return
	}
	p.cancel()
	<-p.done
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.sockets {
		_ = s.conn.Close()
	}
	p.sockets = nil
}

// Transfer waits only for local interface/socket work, never STUN or TURN.
// Grant-based policy and normal relay gathering are owned by the destination.
func (p *PreparedCandidates) Transfer(ctx context.Context, dst *ICEPath) error {
	if p == nil {
		return nil
	}
	// Stop optional outstanding discovery rather than putting its timeout on
	// the answer-to-QUIC critical path. Completed sockets are retained.
	p.cancel()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-p.done:
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(p.sockets) > 0 {
		s := p.sockets[0]
		p.sockets = p.sockets[1:]
		var c net.PacketConn = s.conn
		if dst.sockets != nil {
			c = dst.sockets.wrapUDP(s.conn)
			if is, ok := c.(*iceSocket); ok && s.cand.Type() == ice.CandidateTypeServerReflexive {
				if a, ok := candidateAddr(s.cand); ok {
					dst.sockets.setBase(a, is.LocalAddr().String())
				}
			}
		}
		if err := dst.agent.AddVirtualCandidate(s.cand, c); err != nil {
			_ = c.Close()
			return err
		}
	}
	return nil
}
