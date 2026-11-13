package path

import "time"

// RecoveryInfo reports the current local (signed-bound) liveness/recovery state.
type RecoveryInfo struct {
	FirstValidPair                 time.Time // local observation, resolution <=50ms during recovery
	Generation                     uint32
	Restarts                       int
	Recovering, AwaitingAnswer     bool
	Keepalive, Disconnected, Grace time.Duration
}

func (p *ICEPath) Recovery() RecoveryInfo {
	p.mu.Lock()
	awaiting := p.g.selfStart && !p.g.peerSet && p.gen.Load() > 0
	gen := p.gen.Load()
	first := p.firstValidPair
	p.mu.Unlock()
	return RecoveryInfo{FirstValidPair: first, Generation: gen, Restarts: p.Restarts(), Recovering: !p.Connected(), AwaitingAnswer: awaiting, Keepalive: p.live.Keepalive(), Disconnected: time.Duration(p.silence.Load()), Grace: p.live.Grace()}
}
