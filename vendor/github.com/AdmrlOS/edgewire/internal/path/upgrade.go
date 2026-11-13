package path

import (
	"sort"
	"time"

	"github.com/pion/ice/v4"
)

// Direct-path upgrade (spec/paths.md section 3.1). Once pion has selected a
// pair, its controlling selector only sends keepalives on that pair, so a
// session that started relayed (direct UDP blocked at setup, or the relay won
// the race) would never move to a direct path short of an ICE restart. While
// the selected pair is not host-host, the controlling agent therefore probes
// strictly better pairs itself and moves to the first one that answers,
// without a restart:
//
//   - preference: host-host (LAN) > other direct (srflx/prflx) > relay; relay
//     pairs are never probed, and a pair is only ever replaced by a better
//     class within a generation, so the loop cannot flap;
//   - a probe is a renomination request (draft-thatcher-ice-renomination,
//     pion's NOMINATION attribute 0xC001): the controlling agent switches when
//     the request is answered, the controlled agent ("last nomination wins")
//     when its own triggered check on the pair succeeds. Pion v4.4.7 handles
//     the attribute on the controlled side unconditionally, so a device without
//     this change follows too;
//   - probes are sequential, best pair first, so one upgrade is one
//     path-change event; a sweep that finds nothing renominates the current pair
//     so the controlled agent's last nomination is the pair both sides use;
//   - a sweep runs upgradeFirst after a pair is selected and every
//     upgradeFirst for upgradeHold; then the gap doubles up to upgradeMax while
//     nothing better answers. An interface change or a newly trickled
//     candidate restarts the schedule. On host-host nothing is probed at all.
//
// Pion's own automatic renomination is not used: it pings every non-failed
// pair on every keepalive tick forever (also on host-host and over the relay),
// never retries pairs that failed during setup, and can move a direct session
// onto a relay for a 10 ms RTT gain (pion agent.go shouldRenominate).
const (
	upgradeFirst    = 3 * time.Second
	upgradeHold     = 60 * time.Second
	upgradeMax      = 30 * time.Second
	upgradeMaxPairs = 8
	upgradeWaitMin  = 200 * time.Millisecond
	upgradeWaitMax  = time.Second
	upgradeTick     = 100 * time.Millisecond
)

// Pair classes in order of preference.
const (
	classRelay = iota + 1
	classDirect
	classHost
)

type pairRef struct {
	l, r  ice.Candidate
	id    string
	class int
	prio  uint64
	rtt   time.Duration
}

// upgradeEnabled: only the controlling agent nominates, and only the auto
// policy changes class (relay only never leaves the relay; direct only is
// never relayed and keeps its setup-time pair).
func (p *ICEPath) upgradeEnabled() bool {
	return p.cfg.Controlling && !p.cfg.RelayOnly && !p.cfg.DirectOnly && !p.cfg.NoDirectUpgrade
}

func (p *ICEPath) pairClass(l, r ice.Candidate) int {
	if l.Type() == ice.CandidateTypeRelay || r.Type() == ice.CandidateTypeRelay || p.viaTURN(r) {
		return classRelay
	}
	if l.Type() == ice.CandidateTypeHost && r.Type() == ice.CandidateTypeHost {
		return classHost
	}
	return classDirect
}

// pairSnapshot returns the selected pair and every checklist pair.
func (p *ICEPath) pairSnapshot() (cur pairRef, all []pairRef, ok bool) {
	sel, ok := p.agent.GetSelectedCandidatePairStats()
	if !ok {
		return cur, nil, false
	}
	stats := p.agent.GetCandidatePairsStats()
	locals, _ := p.agent.GetLocalCandidates()
	remotes, _ := p.agent.GetRemoteCandidates()
	byID := make(map[string]ice.Candidate, len(locals)+len(remotes))
	for _, c := range locals {
		byID["l"+c.ID()] = c
	}
	for _, c := range remotes {
		byID["r"+c.ID()] = c
	}
	ok = false
	for _, s := range stats {
		l, r := byID["l"+s.LocalCandidateID], byID["r"+s.RemoteCandidateID]
		if l == nil || r == nil {
			continue
		}
		g, d := uint64(l.Priority()), uint64(r.Priority())
		lo, hi := min(g, d), max(g, d)
		prio := lo<<32 + 2*hi
		if g > d {
			prio++
		}
		ref := pairRef{l: l, r: r, id: s.LocalCandidateID + "/" + s.RemoteCandidateID, class: p.pairClass(l, r), prio: prio,
			rtt: time.Duration(s.CurrentRoundTripTime * float64(time.Second))}
		if s.LocalCandidateID == sel.LocalCandidateID && s.RemoteCandidateID == sel.RemoteCandidateID {
			cur, ok = ref, true
			continue
		}
		all = append(all, ref)
	}
	return cur, all, ok
}

// upgradeTargets lists the pairs strictly better than cur, best first.
func upgradeTargets(cur pairRef, all []pairRef) []pairRef {
	var ts []pairRef
	for _, x := range all {
		if x.class > cur.class {
			ts = append(ts, x)
		}
	}
	sort.SliceStable(ts, func(i, j int) bool {
		if ts[i].class != ts[j].class {
			return ts[i].class > ts[j].class
		}
		return ts[i].prio > ts[j].prio
	})
	if len(ts) > upgradeMaxPairs {
		ts = ts[:upgradeMaxPairs]
	}
	return ts
}

// nudgeUpgrade restarts the probe schedule (interface change).
func (p *ICEPath) nudgeUpgrade() {
	select {
	case p.upNudge <- struct{}{}:
	default:
	}
}

func hasPair(all []pairRef, id string) bool {
	for _, x := range all {
		if x.id == id {
			return true
		}
	}
	return false
}

// renominate sends one renomination request on the pair. Pion's
// RenominateCandidate touches the checklist and pending transactions without
// taking the agent loop itself; UpdateOptions runs its arguments on that loop.
func (p *ICEPath) renominate(x pairRef) error {
	p.upProbes.Add(1)
	return p.agent.UpdateOptions(func(a *ice.Agent) error { return a.RenominateCandidate(x.l, x.r) })
}

func (p *ICEPath) upgradeLoop() {
	if !p.upgradeEnabled() {
		return
	}
	first, most := p.upFirst, p.upMax
	tick := time.NewTicker(upgradeTick)
	defer tick.Stop()
	var (
		started  bool
		gen      uint32
		sel      pairRef // the selected pair at the last check
		interval time.Duration
		due      time.Time
		reassert time.Time // renominate the selected pair once more (zero: none due)
		known    int       // targets seen at the last check
		late     string    // the worse-class move already reverted once
		since    time.Time // start of the current schedule
		pending  bool      // the last sweep left earlier probes outstanding
	)
	for {
		select {
		case <-p.closed:
			return
		case <-tick.C:
		case <-p.upNudge:
			// Interfaces changed: a new address may reach the peer directly.
			interval, due, since = first, time.Time{}, time.Now()
		}
		if !p.Connected() {
			continue
		}
		g := p.gen.Load()
		if k := p.Path(); started && g == gen && reassert.IsZero() && k.Kind == Direct && k.LocalType == "host" && k.RemoteType == "host" {
			continue // best class: no probing at all
		}
		cur, all, ok := p.pairSnapshot()
		if !ok {
			continue
		}
		now := time.Now()
		ts := upgradeTargets(cur, all)
		switch {
		case !started || g != gen:
			started, gen, sel, reassert, late, pending = true, g, cur, time.Time{}, "", false
			interval, due, known, since = first, now.Add(first), len(ts), now
		case cur.id != sel.id:
			// Within a generation only our renominations move the selected
			// pair. A move to a worse class is a late answer to a probe that
			// had already timed out: return to the better pair at once.
			if cur.class < sel.class && hasPair(all, sel.id) && late != sel.id+">"+cur.id {
				late = sel.id + ">" + cur.id
				p.log.Debug("ice upgrade: late probe answer, renominating", "pair", sel.id)
				_ = p.renominate(sel)
				continue
			}
			// If a stray answer is possible, make this pair the controlled
			// agent's last nomination once they have drained, so both agents
			// send on the pair this side reports.
			sel = cur
			if pending {
				pending, reassert = false, now.Add(upgradeWaitMax+upgradeTick)
			}
			// Not yet the best class: look for the rest at once.
			interval, due, known, since = first, now, len(ts), now
		}
		if !reassert.IsZero() && !now.Before(reassert) {
			reassert = time.Time{}
			_ = p.renominate(cur)
		}
		if cur.class == classHost || len(ts) == 0 {
			known = len(ts)
			continue
		}
		if len(ts) > known {
			// A candidate trickled in after selection: pion will not check it.
			interval, due, since = first, now, now
		}
		known = len(ts)
		if !due.IsZero() && now.Before(due) {
			continue
		}
		if changed, earlier := p.sweep(cur, ts); changed {
			if earlier {
				// An earlier probe may still be answered and move the peer:
				// renominate whatever is selected once answers have drained.
				pending = true
			}
			continue // the next tick sees the new pair
		}
		if time.Since(since) >= p.upHold {
			interval = min(2*interval, most)
		}
		due = time.Now().Add(interval)
	}
}

// sweep probes ts one at a time, best first, and reports whether the
// selected pair changed and whether an earlier probe of the sweep may still be
// answered late. The wait per probe is twice the selected pair's RTT, bounded.
func (p *ICEPath) sweep(cur pairRef, ts []pairRef) (changed, earlier bool) {
	wait := min(max(2*cur.rtt, upgradeWaitMin), upgradeWaitMax)
	gen := p.gen.Load()
	start := time.Now()
	moved := func() bool {
		sel, ok := p.agent.GetSelectedCandidatePairStats()
		return ok && sel.LocalCandidateID+"/"+sel.RemoteCandidateID != cur.id
	}
	for i, t := range ts {
		if p.gen.Load() != gen || !p.Connected() {
			return false, false
		}
		if err := p.renominate(t); err != nil {
			continue
		}
		end := time.Now().Add(wait)
		for time.Now().Before(end) {
			select {
			case <-p.closed:
				return false, false
			case <-time.After(10 * time.Millisecond):
			}
			if moved() {
				return true, i > 0
			}
		}
	}
	if moved() {
		return true, len(ts) > 1
	}
	// Nothing better answered. If the peer saw a probe (it answered with a
	// triggered check we could not complete), it may have switched to that
	// pair on the request alone: renominate the current pair so the peer's
	// last nomination is the pair this side sends on. Without such evidence
	// nothing reached the peer and nothing is sent.
	if p.gen.Load() == gen && p.Connected() && p.peerSawProbe(ts, start) {
		_ = p.renominate(cur)
	}
	return false, false
}

// peerSawProbe reports a binding request from the peer on one of ts since t.
func (p *ICEPath) peerSawProbe(ts []pairRef, t time.Time) bool {
	ids := make(map[string]bool, len(ts))
	for _, x := range ts {
		ids[x.id] = true
	}
	for _, s := range p.agent.GetCandidatePairsStats() {
		if ids[s.LocalCandidateID+"/"+s.RemoteCandidateID] && s.LastRequestReceivedTimestamp.After(t) {
			return true
		}
	}
	return false
}
