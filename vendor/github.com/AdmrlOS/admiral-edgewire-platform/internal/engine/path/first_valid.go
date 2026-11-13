package path

import "github.com/pion/ice/v4"

// useValidPair enables data without changing nomination policy. Pion Conn.Write
// already uses its best valid pair while selection is pending. Nomination keeps
// running, so a later higher-priority direct pair replaces an early relay.
func (p *ICEPath) useValidPair() bool {
	pairs := p.agent.GetCandidatePairsStats()
	locals, _ := p.agent.GetLocalCandidates()
	remotes, _ := p.agent.GetRemoteCandidates()
	var bestL, bestR ice.Candidate
	var best uint64
	for _, pair := range pairs {
		if pair.State != ice.CandidatePairStateSucceeded {
			continue
		}
		var l, r ice.Candidate
		for _, c := range locals {
			if c.ID() == pair.LocalCandidateID {
				l = c
				break
			}
		}
		for _, c := range remotes {
			if c.ID() == pair.RemoteCandidateID {
				r = c
				break
			}
		}
		if l == nil || r == nil {
			continue
		}
		if p.cfg.DirectOnly && (l.Type() == ice.CandidateTypeRelay || r.Type() == ice.CandidateTypeRelay || p.viaTURN(r)) {
			continue
		}
		// Same pair ordering as ICE: prioritise the lower priority, then the higher.
		a, b := uint64(l.Priority()), uint64(r.Priority())
		if a > b {
			a, b = b, a
		}
		priority := (a << 32) + 2*b
		if bestL == nil || priority > best {
			bestL, bestR, best = l, r, priority
		}
	}
	if bestL == nil {
		return false
	}
	p.observeValidPairs(pairs)
	p.storePair(bestL, bestR)
	p.recOnce.Do(func() { go p.recoverLoop(); go p.netLoop() })
	return true
}

// Pion exposes nomination callbacks, but no valid-pair callback. Sample the
// succeeded checklist independently: nomination can lag usable data by seconds.
func (p *ICEPath) observeCurrentValidPairs() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.observeValidPairsLocked(p.agent.GetCandidatePairsStats())
}

func (p *ICEPath) observeValidPairs(pairs []ice.CandidatePairStats) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.observeValidPairsLocked(pairs)
}

func (p *ICEPath) observeValidPairsLocked(pairs []ice.CandidatePairStats) {
	// Recovery may finish a sample after Close has retired the agent.
	select {
	case <-p.closed:
		return
	default:
	}
	if !p.firstValidPair.IsZero() {
		return
	}
	for _, pair := range pairs {
		if pair.State != ice.CandidatePairStateSucceeded {
			continue
		}
		p.firstValidPair = p.now()
		gen := p.gen.Load()
		emit(p.events, Event{Type: EventFirstValidPair, At: p.firstValidPair, Generation: gen})
		p.log.Debug("ice first valid pair", "event", "ice_first_valid_pair", "generation", gen, "at", p.firstValidPair)
		return
	}
}
