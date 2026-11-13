package path

import (
	"context"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/signal"
)

// genState is what a side keeps per ICE generation (spec/paths.md section 4):
// its own credentials, the peer's if received, and the bookkeeping for the
// unanswered-restart resend. Guarded by ICEPath.mu.
type genState struct {
	ownUfrag, ownPwd   string
	peerUfrag, peerPwd string
	peerSet            bool      // the peer's credentials for this generation are known
	selfStart          bool      // this side started the generation
	sends              int       // own restart frames sent for this generation (1 = the first)
	lastSend           time.Time // when the last one went out
	dupReplies         int       // answers to duplicate peer frames, bounded
	started            time.Time
	peerAt             time.Time // when the peer's credentials arrived (the answer, or the glare half)
}

// restartSendGrace bounds how long startGen waits for the restart frame to be
// handed to the signaller before it starts gathering regardless.
const restartSendGrace = 25 * time.Millisecond

// A lost signalling connection must not hold a Pion notifier indefinitely.
const restartSendTimeout = 3 * time.Second

type restartDelivery struct {
	done chan struct{}
	ctx  context.Context
	sent bool // published before closing done
}

// Generation returns the current ICE generation.
func (p *ICEPath) Generation() uint32 { return p.gen.Load() }

// Restarts is the number of agent restarts this path has performed (local and
// peer-initiated), for diagnostics and the failover measurements.
func (p *ICEPath) Restarts() int { return int(p.restarts.Load()) }

// announce sends the restart frame of the current generation with the given
// credentials followed by the candidates gathered so far. Used for the first
// announcement and for every resend; the credentials are never changed by a
// resend (spec/paths.md section 4.1 rule 4).
func (p *ICEPath) announce(ctx context.Context, local signal.ICEInfo) error {
	ctx, cancel := context.WithTimeout(ctx, restartSendTimeout)
	defer cancel()
	gen := p.gen.Load()
	out := p.restartOut.Load()
	p.mu.Lock()
	p.g.sends++
	p.g.lastSend = p.now()
	p.mu.Unlock()
	if err := p.sig.Send(ctx, signal.Frame{T: signal.TRestart, G: gen, Ufrag: local.Ufrag, Pwd: local.Pwd}); err != nil {
		return err
	}
	for _, c := range local.Candidates {
		if err := p.sig.Send(ctx, signal.Frame{T: signal.TCand, G: gen, Cand: c}); err != nil {
			return err
		}
	}
	// A successful replay opens trickle again only for this same generation.
	if p.gen.Load() == gen {
		p.restartOut.CompareAndSwap(out, nil)
	}
	return nil
}

// Resend repeats the own restart frame of the current generation with the
// same credentials. The owner calls it when the signalling connection was
// re-established, because the earlier frame may have been lost
// (spec/paths.md section 4.1 rule 4).
func (p *ICEPath) Resend() error {
	p.mu.Lock()
	sig := p.sig
	p.mu.Unlock()
	if sig == nil {
		return nil
	}
	local, err := p.Local()
	if err != nil {
		return err
	}
	return p.announce(context.Background(), local)
}

// admitRemoteRestart is the admission check for a peer-initiated restart
// (spec/paths.md section 4.1 rule 3): at most one per RemoteRestartInterval
// and at most remoteRestartsPer30s in 30 s. An unchecked restart tears down
// gathering and allocations, so a flood of frames would be a cheap denial of
// service.
func (p *ICEPath) admitRemoteRestart() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	keep := p.remoteAcc[:0]
	for _, t := range p.remoteAcc {
		if now.Sub(t) < 30*time.Second {
			keep = append(keep, t)
		}
	}
	p.remoteAcc = keep
	if n := len(keep); n > 0 && now.Sub(keep[n-1]) < RemoteRestartInterval {
		return false
	}
	if len(keep) >= remoteRestartsPer30s {
		return false
	}
	p.remoteAcc = append(p.remoteAcc, now)
	return true
}

// onRemoteCreds applies the glare-safe generation rules of spec/paths.md
// section 4.1 to a restart frame from the peer.
func (p *ICEPath) onRemoteCreds(ctx context.Context, f signal.Frame) {
	if f.Ufrag == "" || f.Pwd == "" {
		return
	}
	cur := p.gen.Load()
	switch {
	case uint64(f.G) == uint64(cur)+1:
		// The peer moved ahead of us. A side that already restarted for f.G
		// itself would be on f.G, so this is never a glare.
		if !p.admitRemoteRestart() {
			p.log.Warn("remote ice restart rate limited", "gen", f.G)
			return
		}
		if err := p.startGen(ctx, f.G, false, &f); err != nil {
			p.log.Warn("ice restart (remote)", "err", err)
		}
	case f.G == cur:
		p.mu.Lock()
		switch {
		case !p.g.peerSet:
			// First credentials of this generation: initial exchange, or the
			// peer's half of a glare. Never starts a restart.
			err := p.setRemoteLocked(f.Ufrag, f.Pwd)
			glare := p.g.selfStart && f.G > 0
			p.mu.Unlock()
			if err != nil {
				p.log.Warn("ice set remote", "err", err)
				return
			}
			if glare {
				// Both sides restarted for f.G: the peer's frame is not an
				// acknowledgement of ours, so repeat ours once
				// (spec/paths.md section 4.1 rule 2); it never starts a
				// restart.
				_ = p.Resend()
			}
			if !p.cfg.Controlling && f.G == 0 {
				// The device's late candidates may have been sent before the
				// client subscribed; replay them now that the client is
				// demonstrably there.
				if l, err := p.Local(); err == nil {
					for _, c := range l.Candidates {
						_ = p.sig.Send(ctx, signal.Frame{T: signal.TCand, G: 0, Cand: c})
					}
				}
			}
		case f.Ufrag == p.g.peerUfrag && f.Pwd == p.g.peerPwd:
			// Idempotent repeat: the peer lacks our credentials. Resend ours
			// without changing anything else; bounded so two sides answering
			// each other's repeats cannot loop.
			reply := p.g.dupReplies < 3 && p.now().Sub(p.g.lastSend) >= 200*time.Millisecond
			if reply {
				p.g.dupReplies++
			}
			p.mu.Unlock()
			if reply {
				_ = p.Resend()
			}
		default:
			p.mu.Unlock() // different credentials for a generation we know: ignore
		}
	default:
		// g < cur, or a skipped generation (g > cur+1): ignored. Accepting
		// (cur, cur+8] is permitted but unmeasured (spec/paths.md 4.1).
		if f.G > cur {
			p.log.Warn("ice restart generation skipped, ignored", "cur", cur, "got", f.G)
		}
	}
}

// Restart begins an ICE restart initiated locally (generation cur+1).
func (p *ICEPath) Restart() error {
	return p.startGen(context.Background(), p.gen.Load()+1, true, nil)
}

// startGen moves to generation gen with fresh credentials (spec/paths.md
// section 4.1 rule 1 and section 6.2 actions 1 and 2): the restart frame goes
// out before gathering starts, so every trickled candidate follows it. peer is
// the restart frame being answered, if any.
func (p *ICEPath) startGen(ctx context.Context, gen uint32, self bool, peer *signal.Frame) error {
	p.mu.Lock()
	if gen != 0 && gen <= p.gen.Load() {
		p.mu.Unlock()
		return nil
	}
	sendctx, cancel := context.WithTimeout(ctx, restartSendTimeout)
	out := &restartDelivery{done: make(chan struct{}), ctx: sendctx}
	p.restartOut.Store(out)
	p.gen.Store(gen)
	p.firstValidPair = time.Time{}
	p.remoteCnt = 0
	p.directTarget.Store(nil)
	p.forgetPair()
	if err := p.agent.Restart("", ""); err != nil {
		cancel()
		p.mu.Unlock()
		return err
	}
	p.restarts.Add(1)
	u, pw, err := p.agent.GetLocalUserCredentials()
	if err != nil {
		cancel()
		p.mu.Unlock()
		return err
	}
	p.g = genState{ownUfrag: u, ownPwd: pw, selfStart: self, started: p.now()}
	if peer != nil {
		if err := p.setRemoteLocked(peer.Ufrag, peer.Pwd); err != nil {
			cancel()
			p.mu.Unlock()
			return err
		}
	}
	p.mu.Unlock()
	p.selMu.Lock()
	p.selLocal = nil // the restart drops the selected pair
	p.selMu.Unlock()
	p.mu.Lock()
	p.g.sends++
	p.g.lastSend = p.now()
	p.mu.Unlock()
	// The frame must precede every candidate of its generation on the wire,
	// but not gathering: a device that changed address has its signalling
	// connection reconnecting over the new uplink, and nats.go holds the
	// connection lock for that whole handshake (0.8 s to 2.7 s measured at
	// 115 ms one-way), blocking Publish. Gather concurrently; onLocalCandidate
	// waits for this send, which keeps the order.
	sig := p.sig
	go func() {
		defer cancel()
		defer close(out.done)
		if err := sig.Send(sendctx, signal.Frame{T: signal.TRestart, G: gen, Ufrag: u, Pwd: pw}); err != nil {
			p.log.Debug("restart frame not sent; the resend loop retries", "err", err)
		} else {
			out.sent = true
		}
	}()
	// A healthy signaller takes microseconds: let the frame leave before
	// gathering, as before, and only give up waiting for a stalled one.
	t := time.NewTimer(restartSendGrace)
	select {
	case <-out.done:
	case <-t.C:
	}
	t.Stop()
	return p.gather()
}
