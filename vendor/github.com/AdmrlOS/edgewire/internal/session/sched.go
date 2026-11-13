package session

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Priority orders streams and flows when they compete for the same path.
// quic-go has no stream priority API (its framer round-robins every stream
// with data), so the weights are enforced on the sending side, before the
// bytes reach QUIC. The scheduler only shapes what this endpoint sends;
// each endpoint schedules its own direction.
type Priority uint8

const (
	Low Priority = iota
	Normal
	High
	Critical
)

const numPriorities = 4

var prioWeights = [numPriorities]int{1, 4, 16, 64}

// Weight is the share of a scheduling round the priority receives.
func (p Priority) Weight() int {
	if p >= numPriorities {
		return prioWeights[Normal]
	}
	return prioWeights[p]
}

func (p Priority) String() string {
	switch p {
	case Low:
		return "low"
	case Normal:
		return "normal"
	case High:
		return "high"
	case Critical:
		return "critical"
	}
	return fmt.Sprintf("priority(%d)", uint8(p))
}

// Scheduler constants. A round hands out schedRound bytes split by weight
// among the writers that are competing; schedMinShare keeps a Low writer
// competing with a Critical one from degenerating into tiny writes.
const (
	schedRound    = 64 << 10
	schedMinShare = 2 << 10
	// schedChunk bounds one scheduled write so a large Write cannot overshoot
	// its share; schedFreeChunk bounds an unscheduled one so a contender that
	// appears mid-Write is noticed within a megabyte.
	schedChunk     = 64 << 10
	schedFreeChunk = 1 << 20
	// schedIdle is how long a writer that stopped writing still counts as
	// competing. A saturating application leaves a few microseconds between
	// Write calls; without the grace the other writer would see an empty
	// path and the weights would collapse towards equal shares.
	schedIdle = 10 * time.Millisecond
	// dgMaxWait caps how long a datagram waits for budget before it is
	// dropped, as a congested UDP link would.
	dgMaxWait = 25 * time.Millisecond
)

var errBudget = errors.New("session: datagram dropped by priority budget")

type schedEntry struct {
	bulk    bool // ordinary Reliable stream; never a datagram or control entry
	control bool
	active  atomic.Int32
	w       int
	credit  int
	inWrite int
	last    time.Time
	reg     bool
}

// sched is the per-connection weighted budget. All fields below mu are
// guarded by it; writers and slow are the lock-free fast path switches.
type sched struct {
	forceLatency bool
	bulkPolicy   BulkPolicy
	bulkShare    float64
	bandwidth    BandwidthEstimate
	paceMu       sync.Mutex
	paceNext     time.Time
	reservations map[*schedEntry]*reservation
	quit         <-chan struct{}

	// writers counts goroutines inside a scheduled Write or Send. slow is
	// set while more than one entry is registered. When writers is 1 and
	// slow is clear the data goes straight to QUIC: no lock, no time call.
	writers atomic.Int32
	slow    atomic.Bool

	mu   sync.Mutex
	set  map[*schedEntry]struct{}
	wake chan struct{}

	bytes     [numPriorities]atomic.Uint64
	contended atomic.Uint64 // chunks that took the slow path
	dgDropped atomic.Uint64
}

func newSched(quit <-chan struct{}) *sched {
	return &sched{quit: quit, set: map[*schedEntry]struct{}{}, wake: make(chan struct{})}
}

// ticket is one Write or Send call's registration with the scheduler.
type ticket struct {
	s           *sched
	e           *schedEntry
	in          bool
	bulkQuantum bool
}

func (s *sched) begin(e *schedEntry) ticket {
	s.writers.Add(1)
	e.active.Add(1)
	return ticket{s: s, e: e}
}

func (t *ticket) end() {
	t.s.writers.Add(-1)
	t.e.active.Add(-1)
	if !t.in {
		return
	}
	t.s.mu.Lock()
	t.e.inWrite--
	t.e.last = time.Now()
	t.s.broadcast()
	t.s.mu.Unlock()
}

func (s *sched) contendedNow() bool { return s.writers.Load() > 1 || s.slow.Load() }

func (s *sched) broadcast() {
	close(s.wake)
	s.wake = make(chan struct{})
}

// share is the credit entry e receives per round. Caller holds mu.
func (s *sched) share(e *schedEntry) int {
	sum := 0
	for x := range s.set {
		sum += x.w
	}
	if sum == 0 {
		sum = e.w
	}
	round := schedRound
	if s.bandwidth != nil {
		if rate, ok := s.bandwidth.AvailableBandwidth(); ok {
			// Keep a weighted round within 10 ms to bound bulk HOL delay.
			round = min(round, max(1200, int(rate/100)))
		}
	}
	n := round * e.w / sum
	if n < schedMinShare {
		n = schedMinShare
	}
	return n
}

// prune drops entries that stopped competing. Caller holds mu.
func (s *sched) prune(now time.Time) {
	for x := range s.set {
		if x.inWrite == 0 && now.Sub(x.last) >= schedIdle {
			delete(s.set, x)
			x.reg, x.credit = false, 0
		}
	}
	if len(s.set) <= 1 && s.writers.Load() <= 1 {
		s.slow.Store(false)
	}
}

// acquire grants up to n bytes of budget to the ticket's entry, blocking
// until a grant is possible. It returns the number of bytes granted (>0).
// wait > 0 bounds the blocking time (datagrams); dl is the caller's write
// deadline; done is the owner's closed channel.
func (s *sched) acquire(t *ticket, n int, done <-chan struct{}, dl time.Time, wait time.Duration) (int, error) {
	e := t.e
	var timeout <-chan time.Time
	if !dl.IsZero() {
		d := time.NewTimer(time.Until(dl))
		defer d.Stop()
		timeout = d.C
	}
	var budget <-chan time.Time
	if wait > 0 {
		b := time.NewTimer(wait)
		defer b.Stop()
		budget = b.C
	}
	s.mu.Lock()
	for {
		now := time.Now()
		if !t.in {
			t.in = true
			e.inWrite++
		}
		if !e.reg {
			e.reg = true
			s.set[e] = struct{}{}
			e.credit = s.share(e)
		}
		e.last = now
		s.prune(now)
		if len(s.set) > 1 || s.writers.Load() > 1 {
			s.slow.Store(true)
		}
		if t.bulkQuantum && e.bulk && !e.control {
			homogeneous := true
			for x := range s.set {
				if !x.bulk || x.control || x.w != e.w {
					homogeneous = false
					break
				}
			}
			if homogeneous {
				s.mu.Unlock()
				return min(n, schedFreeChunk), nil
			}
		}
		if e.credit > 0 {
			g := min(n, e.credit)
			e.credit -= g
			if e.credit == 0 {
				s.broadcast()
			}
			s.mu.Unlock()
			s.contended.Add(1)
			return g, nil
		}
		// Out of budget. Keep the share of writers between calls until
		// their idle grace expires, not merely while inWrite > 0. Otherwise
		// one flow can refill repeatedly while its competitor is returning
		// from Send, collapsing the weighted shares towards equal service.
		refill := true
		var idleAt time.Time
		for x := range s.set {
			if x.credit > 0 {
				refill = false
				if x.inWrite == 0 {
					expires := x.last.Add(schedIdle)
					if idleAt.IsZero() || expires.Before(idleAt) {
						idleAt = expires
					}
				}
			}
		}
		if refill {
			for x := range s.set {
				x.credit = s.share(x)
			}
			continue
		}
		ch := s.wake
		var idleTimer *time.Timer
		var idle <-chan time.Time
		if !idleAt.IsZero() {
			idleTimer = time.NewTimer(time.Until(idleAt))
			idle = idleTimer.C
		}
		s.mu.Unlock()
		var err error
		select {
		case <-ch:
		case <-idle:
		case <-done:
			err = net.ErrClosed
		case <-s.quit:
			err = net.ErrClosed
		case <-timeout:
			err = os.ErrDeadlineExceeded
		case <-budget:
			err = errBudget
		}
		if idleTimer != nil {
			idleTimer.Stop()
		}
		if err != nil {
			return 0, err
		}
		s.mu.Lock()
	}
}

// write sends b through w in scheduled chunks. With a single writer it
// is one call to w per schedFreeChunk bytes and nothing else.
func (s *sched) write(e *schedEntry, p Priority, b []byte, w func([]byte) (int, error), done <-chan struct{}, dl func() time.Time) (int, error) {
	if p >= High && !e.control {
		s.offer(e, len(b)+80)
	}
	t := s.begin(e)
	defer t.end()
	total := 0
	for len(b) > 0 {
		chunk := b
		// Yield bulk before taking this chunk's weighted grant. reserve may
		// remove a yielded entry; recovery must register and acquire anew.
		if e.bulk && s.bandwidth != nil && p < High {
			if err := s.reserve(e, len(chunk), done, dl()); err != nil {
				return total, err
			}
		}
		// Keep QUIC backlogged; latency caps belong to the controller.
		if s.contendedNow() {
			t.bulkQuantum = e.bulk
			limit := schedChunk
			if t.bulkQuantum {
				limit = schedFreeChunk
			}
			if len(chunk) > limit {
				chunk = chunk[:limit]
			}
			g, err := s.acquire(&t, len(chunk), done, dl(), 0)
			if err != nil {
				return total, err
			}
			chunk = chunk[:g]
		} else if len(chunk) > schedFreeChunk {
			chunk = chunk[:schedFreeChunk]
		}
		if !e.bulk && s.bandwidth != nil && p < High {
			if err := s.reserve(e, len(chunk), done, dl()); err != nil {
				return total, err
			}
		}
		n, err := w(chunk)
		total += n
		s.bytes[p].Add(uint64(n)) // #nosec G115 -- n >= 0
		if err != nil {
			return total, err
		}
		b = b[n:]
	}
	return total, nil
}

// admitDatagram charges n bytes against the budget when the path is
// contended. The caller must end the returned ticket after handing the
// datagram to QUIC: until then the flow counts as writing, which is what
// stops other flows from refilling the round behind its back. ok is false
// if the datagram has to be dropped.
func (s *sched) admitDatagram(e *schedEntry, p Priority, n int, done <-chan struct{}) (t ticket, ok bool) {
	t = s.begin(e)
	if s.contendedNow() {
		deadline := time.Now().Add(dgMaxWait)
		for left := n; left > 0; {
			g, err := s.acquire(&t, left, done, deadline, dgMaxWait)
			if err != nil {
				s.dgDropped.Add(1)
				return t, false
			}
			left -= g
		}
	}
	s.bytes[p].Add(uint64(n)) // #nosec G115 -- n >= 0
	return t, true
}

func (s *sched) byPriority() map[Priority]uint64 {
	m := make(map[Priority]uint64, numPriorities)
	for i := range s.bytes {
		m[Priority(i)] = s.bytes[i].Load() // #nosec G115 -- i < numPriorities
	}
	return m
}
