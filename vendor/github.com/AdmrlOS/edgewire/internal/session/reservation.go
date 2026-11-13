package session

import (
	"net"
	"os"
	"time"
)

type reservation struct {
	last      time.Time
	start     time.Time
	offered   int
	rate      int64
	next      time.Time
	admitNext time.Time
	deadline  bool
	duration  time.Duration
}

// Deadline source admission and retransmissions debit wire-sized credit.
// Do not wait on one timer per small packet: QUIC already owns wire pacing.
// Bulk consumes the remainder of the same reservation estimate.
func deadlineWireBytes(payload int) int { return payload + 80 }

func (s *sched) offer(e *schedEntry, n int) bool {
	return s.offerDeadline(e, n, 0)
}

func (s *sched) offerDeadline(e *schedEntry, n int, duration time.Duration) bool {
	return s.offerLatency(e, n, duration, 2*time.Millisecond)
}

// Lossy camera frames are bursts. Bound their admitted residence by a frame
// interval, not the command admission microburst budget.
func (s *sched) offerLossy(e *schedEntry, n int, duration time.Duration) bool {
	return s.offerLatency(e, n, duration, min(time.Second/30, duration/3))
}

func (s *sched) offerLatency(e *schedEntry, n int, duration, burst time.Duration) bool {
	if s == nil || s.bandwidth == nil {
		return true
	}
	s.paceMu.Lock()
	defer s.paceMu.Unlock()
	if s.reservations == nil {
		s.reservations = make(map[*schedEntry]*reservation)
	}
	r := s.reservations[e]
	now := time.Now()
	if r == nil {
		r = &reservation{start: now}
		s.reservations[e] = r
	}
	if now.Sub(r.start) >= 100*time.Millisecond {
		r.rate = int64(r.offered) * int64(time.Second) / int64(now.Sub(r.start))
		r.start = now
		r.offered = 0
	}
	r.deadline = true
	r.duration = duration
	r.last = now
	r.offered += n
	s.leaseLatency(now)
	rate, ok := s.bandwidth.AvailableBandwidth()
	if est, yes := s.bandwidth.(interface{ AdmissionRate() int64 }); yes && ok {
		rate = min(rate, est.AdmissionRate())
	}
	if !ok {
		rate = 600000
	}
	if observed, yes := s.bandwidth.(interface{ ObservedCapacity() (int64, bool) }); yes && s.bulkPolicy == CommandsFirst {
		if capacity, valid := observed.ObservedCapacity(); valid {
			rate = max(rate, capacity*9/10)
		}
	}
	weights := e.w
	bulk := false
	for x, v := range s.reservations {
		if x != e && (v.deadline || x.active.Load() > 0) && now.Sub(v.last) < schedIdle {
			weights += x.w
			if !v.deadline {
				bulk = true
			}
		}
	}
	if !bulk {
		return true
	}
	share := max(1, rate*int64(e.w)/int64(weights))
	if model, ok := s.bandwidth.(interface {
		AdmissionEstablished() bool
		BootstrapRate() int64
	}); ok && !model.AdmissionEstablished() {
		// Before a non-app-limited full-pipe sample, the estimate is demand,
		// not capacity. Latency has the bootstrap budget ahead of bulk.
		share = max(1, model.BootstrapRate())
	}
	if r.admitNext.After(now.Add(burst)) {
		return false
	}
	r.admitNext = maxTime(now, r.admitNext).Add(time.Duration(n) * time.Second / time.Duration(share))
	return true
}

// reserve paces each contender within its allocation. Bulk receives only the
// remainder after deadline demand (capped at its weighted share) is reserved.
func (s *sched) reserve(e *schedEntry, n int, done <-chan struct{}, deadline time.Time) error {
	if e.control {
		return nil
	}
	if s.bandwidth == nil {
		return nil
	}
	yielded := false
retry:
	select {
	case <-done:
		return net.ErrClosed
	case <-s.quit:
		return net.ErrClosed
	default:
	}
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return os.ErrDeadlineExceeded
	}
	rate, ok := s.bandwidth.AvailableBandwidth()
	if !e.control {
		if model, yes := s.bandwidth.(interface {
			Capacity() (int64, time.Duration, bool)
		}); yes {
			rate, _, ok = model.Capacity()
		}
	}
	sampled := ok
	if !ok || rate <= 0 {
		rate = 600000 // bounded bootstrap until data-sized ACKs establish capacity
	}
	if observed, yes := s.bandwidth.(interface{ ObservedCapacity() (int64, bool) }); yes && s.bulkPolicy == CommandsFirst {
		if capacity, valid := observed.ObservedCapacity(); valid {
			rate = max(rate, capacity*9/10)
		}
	}
	s.paceMu.Lock()
	if s.reservations == nil {
		s.reservations = make(map[*schedEntry]*reservation)
	}
	now := time.Now()
	s.leaseLatency(now)
	r := s.reservations[e]
	if r == nil {
		r = &reservation{}
		s.reservations[e] = r
	}
	r.last = now
	sum, bulkWeights, deadlines := 0, 0, 0
	for x, v := range s.reservations {
		idle := schedIdle
		if v.deadline {
			idle = 100 * time.Millisecond
		}
		if x != e && now.Sub(v.last) >= idle {
			delete(s.reservations, x)
			continue
		}
		sum += x.w
		if v.deadline {
			deadlines++
		} else {
			bulkWeights += x.w
		}
	}
	// Bulk is paced exclusively by QUIC's controller. The only SDK gate
	// is overload yield, never a rate clock derived from delivery estimates.
	if !r.deadline {
		var demand int64
		for _, v := range s.reservations {
			if v.deadline {
				demand += max(v.rate, int64(v.offered)*10, 7200)
			}
		}
		if model, ok := s.bandwidth.(interface {
			AdmissionEstablished() bool
			BootstrapRate() int64
		}); ok && sampled && !model.AdmissionEstablished() {
			// A control-only estimate is demand, not link capacity. Reuse
			// the controller's bounded acquisition allowance, not a link guess.
			rate = max(rate, model.BootstrapRate())
		}
		if s.bulkPolicy == CommandsFirst && demand >= rate*9/10 {
			s.paceMu.Unlock()
			if !yielded {
				s.mu.Lock()
				// Discard the unused round remainder and rejoin normally on
				// recovery; an overload waiter is not a runnable contender.
				delete(s.set, e)
				e.reg, e.credit = false, 0
				s.broadcast()
				s.mu.Unlock()
				yielded = true
			}
			delay := 2 * time.Millisecond
			if !deadline.IsZero() {
				delay = min(delay, max(0, time.Until(deadline)))
			}
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
				goto retry
			case <-done:
				timer.Stop()
				return net.ErrClosed
			case <-s.quit:
				timer.Stop()
				return net.ErrClosed
			}
		}
		s.paceMu.Unlock()
		return nil
	}
	// Deadline retries share source admission credit, without sleeping.
	if bulkWeights == 0 {
		s.paceMu.Unlock()
		return nil
	}
	allocation := max(1, rate*int64(e.w)/int64(max(1, sum)))
	if r.next.After(now.Add(2 * time.Millisecond)) {
		s.paceMu.Unlock()
		return errBudget
	}
	r.next = maxTime(now, r.next).Add(time.Duration(n) * time.Second / time.Duration(allocation))
	s.paceMu.Unlock()
	return nil
}

// deadlineActive reports whether a Deadline flow is currently contending for
// the send budget. Only then are bulk writes sliced and paced per MTU; a lone
// bulk writer hands QUIC full-size writes so its send queue never runs dry.
// MTU-sized writes leave the sender idle between calls, QUIC reports
// application-limited, and BBR never leaves STARTUP.
func (s *sched) deadlineActive() bool {
	if s.bulkPolicy == BulkFirst {
		return false
	}
	s.paceMu.Lock()
	defer s.paceMu.Unlock()
	if s.forceLatency {
		return true
	}
	now := time.Now()
	for _, v := range s.reservations {
		if v.deadline && now.Sub(v.last) < 100*time.Millisecond {
			return true
		}
	}
	return false
}
