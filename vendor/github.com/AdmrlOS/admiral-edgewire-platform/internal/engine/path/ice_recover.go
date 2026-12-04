package path

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/pion/ice/v4"
)

// Failover (spec/paths.md section 6): trigger T1 (the selected pair's local
// address disappeared) and T2 (silence for the profile's ice_disconnected_ms
// plus the restart grace) start generation cur+1; an unanswered restart is
// resent with the same credentials.

// resendGap is the gap before the next resend of an unanswered restart:
// 1 s for the first three resends, then 3 s (spec/paths.md section 4.1 rule 4).
func resendGap(resends int) time.Duration {
	if resends < 3 {
		return time.Second
	}
	return 3 * time.Second
}

// answeredRetry is how long an answered generation (counted from the answer,
// which may arrive late after a signalling outage) may sit without a valid pair
// before the next one is started: the 3 s of connectivity checks of
// section 6.2 rule 4 plus 1 s of slack (pion accepts a relay pair 2 s after the
// first check succeeds). A shorter retry restarts while checks still run;
// a longer one leaves a path that came back after the checks gave up
// unused (measured: a 6 s blackhole took 7.8 s with a 6 s retry). The peer's
// 5-per-30-s ceiling bounds the rate; a refused restart is resent.
func (p *ICEPath) answeredRetry() time.Duration { return checkWindow + time.Second }

// kick wakes the recovery loop so a state change is acted on without waiting
// for the next tick.
func (p *ICEPath) kick() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// localRestart is the common action of the triggers (spec/paths.md section
// 6.2): start cur+1 now, unless the last restart of this side is still
// unanswered, in which case it is resent with the same credentials.
func (p *ICEPath) localRestart(reason string) {
	p.mu.Lock()
	gen := p.gen.Load()
	unanswered := gen > 0 && !p.g.peerSet && p.g.selfStart
	p.mu.Unlock()
	p.log.Debug("ice restart", "reason", reason, "gen", gen+1, "resend", unanswered)
	var err error
	if unanswered {
		err = p.Resend()
	} else {
		err = p.startGen(context.Background(), gen+1, true, nil)
	}
	if err != nil {
		p.log.Warn("ice restart", "reason", reason, "err", err)
	}
}

// recoverLoop runs from the first connection until the path is closed. It
// applies T2 and the resend cadence; T1 is netLoop.
func (p *ICEPath) recoverLoop() {
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	var discSince, lastNew time.Time
	var estimator silenceEstimator
	var pairID string
	var lastPacket time.Time
	grace := p.live.Grace()
	for {
		select {
		case <-p.closed:
			return
		case <-tick.C:
		case <-p.wake:
		}
		p.observeCurrentValidPairs()
		now := p.now()
		// Pion reports the minimum timeout; T2 is delayed only within signed
		// headroom. Include STUN/consent, not just application ReadFrom calls.
		if selected, ok := p.agent.GetSelectedCandidatePairStats(); ok {
			id := selected.LocalCandidateID + "/" + selected.RemoteCandidateID
			if id != pairID {
				estimator = silenceEstimator{}
				pairID = id
			}
			for _, pair := range p.agent.GetCandidatePairsStats() {
				if pair.LocalCandidateID != selected.LocalCandidateID || pair.RemoteCandidateID != selected.RemoteCandidateID {
					continue
				}
				lastPacket = pair.LastPacketReceivedTimestamp
				for _, at := range []time.Time{pair.LastResponseTimestamp, pair.LastRequestReceivedTimestamp} {
					if at.After(lastPacket) {
						lastPacket = at
					}
				}
				estimator.observe(lastPacket, p.live.Keepalive())
			}
		}
		p.silence.Store(int64(p.live.SilenceThreshold(estimator.loss())))
		p.mu.Lock()
		answered := p.g.peerSet
		p.mu.Unlock()
		p.selMu.Lock()
		retry := p.netRetry && answered
		if retry {
			p.netRetry = false
		}
		p.selMu.Unlock()
		if retry {
			p.regatherRestored()
			continue
		}
		if p.Connected() {
			discSince = time.Time{}
			continue
		}
		st := ice.ConnectionState(p.state.Load())
		p.mu.Lock()
		g, gen := p.g, p.gen.Load()
		p.mu.Unlock()
		if st == ice.ConnectionStateDisconnected {
			// T2: pion has seen no packet on the selected pair for
			// ice_disconnected_ms. After the grace, restart - unless packets
			// are still arriving, e.g. over a valid pair that nomination has
			// not caught up with: restarting would destroy a working path.
			if discSince.IsZero() {
				discSince = now
			}
			if now.Sub(discSince) >= grace && now.Sub(lastPacket) >= p.live.SilenceThreshold(estimator.loss())+grace && now.Sub(time.Unix(0, p.lastRx.Load())) >= time.Second {
				discSince = time.Time{}
				p.localRestart("silence")
			}
			continue
		}
		discSince = time.Time{}
		switch {
		case !g.peerSet && g.selfStart && gen > 0:
			// Unanswered: resend with the same credentials, never a new
			// generation.
			if now.Sub(g.lastSend) >= resendGap(g.sends-1) {
				if err := p.Resend(); err != nil {
					p.log.Debug("restart resend", "err", err)
				}
			}
		case g.peerSet && gen > 0 && now.Sub(g.peerAt) >= p.answeredRetry() && now.Sub(lastNew) >= p.answeredRetry():
			// Answered, but no pair became valid: try the next generation.
			lastNew = now
			p.localRestart("no valid pair")
		}
	}
}

// netLoop is trigger T1: interface addresses polled every <= 250 ms (or an
// injected notification source), events coalesced for 100 ms.
func (p *ICEPath) netLoop() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { <-p.closed; cancel() }()
	src := p.cfg.NetChange
	if src == nil {
		src = watchFrom(ctx, p.cfg.Net, p.filter(), WatchInterval, p.baseSig, p.cfg.IncludeLoopback)
	}
	const coalesce = 100 * time.Millisecond
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-src:
			if !ok {
				return
			}
		}
		time.Sleep(coalesce)
		select {
		case <-src:
		default:
		}
		p.onNetChange()
		p.nudgeUpgrade()
	}
}

// onNetChange follows both edges of a selected-base outage. Mere additions
// and repeated notifications must not break a working path.
func (p *ICEPath) onNetChange() {
	if !p.wasConnected() && p.Recovery().FirstValidPair.IsZero() {
		return
	}
	gone := p.selectedBaseGone()
	p.selMu.Lock()
	changed := gone != p.netDown
	if changed {
		p.netDown = gone
		if !gone {
			p.netRetry = true
		}
	}
	p.selMu.Unlock()
	if !changed {
		return
	}
	if f := p.cfg.OnNetChange; f != nil {
		go f() // re-establish signalling on both edges of a link bounce
	}
	if gone {
		p.localRestart("netchange")
	} else {
		// Never skip an unanswered generation. Once its answer arrives, the
		// recovery loop immediately regathers on the restored interface.
		_ = p.Resend()
		p.kick()
	}
}

// regatherRestored refreshes sockets without changing the wire generation or
// credentials. The down-edge gather had no interface; minting cur+1 here would
// race the peer's restart rate limit just after signalling reconnects.
func (p *ICEPath) regatherRestored() {
	p.mu.Lock()
	g := p.g
	remote, _ := p.agent.GetRemoteCandidates()
	p.forgetPair()
	err := p.agent.Restart(g.ownUfrag, g.ownPwd)
	if err == nil {
		err = p.agent.SetRemoteCredentials(g.peerUfrag, g.peerPwd)
	}
	if err == nil {
		for _, c := range remote {
			if e := p.agent.AddRemoteCandidate(c); e != nil {
				err = e
				break
			}
		}
	}
	p.mu.Unlock()
	if err == nil {
		err = p.gather()
	}
	if err == nil {
		err = p.Resend()
	}
	if err != nil {
		p.log.Warn("regather restored interface", "err", err)
	}
}

// selectedBaseGone reports whether the base (host) address behind the selected
// local candidate is no longer configured. Host pairs are exact; for
// server-reflexive and relayed pairs the base is the local socket the mapping
// or allocation was learnt on (socketNet.base), never the signalled related
// address; if that is unknown, any address removed since the pair was selected
// counts. Without a selected pair (mid-restart) the pair's base is unknown and
// a removed address since the restart began counts.
func (p *ICEPath) selectedBaseGone() bool {
	now := localAddrsWithLoopback(p.cfg.Net, p.filter(), p.cfg.IncludeLoopback)
	has := func(a netip.Addr) bool {
		for _, x := range now {
			if x == a {
				return true
			}
		}
		return false
	}
	p.selMu.Lock()
	sel, before := p.selLocal, p.selAddrs
	p.selMu.Unlock()
	if sel != nil {
		base := ""
		if sel.Type() == ice.CandidateTypeHost {
			base = sel.Address()
		} else if p.sockets != nil {
			base, _, _ = net.SplitHostPort(p.sockets.base(sel))
		}
		if a, err := netip.ParseAddr(base); err == nil && !a.IsUnspecified() {
			return !has(a.WithZone("").Unmap())
		}
	}
	for _, a := range before {
		if !has(a) {
			return true
		}
	}
	// Without a selected pair, only an actually removed baseline address is
	// evidence; an empty pair alone also occurs while the link comes back.
	return len(before) == 0 && sel == nil
}
