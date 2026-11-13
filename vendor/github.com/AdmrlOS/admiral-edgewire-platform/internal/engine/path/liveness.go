package path

import "time"

// Estimate inbound erasures from completed inter-arrival gaps only. Freezing
// during silence prevents an outage from moving its own detection deadline.
type silenceEstimator struct {
	last       time.Time
	missing    [32]int
	pos, count int
}

func (e *silenceEstimator) observe(at time.Time, keepalive time.Duration) {
	if at.IsZero() || !at.After(e.last) {
		return
	}
	if !e.last.IsZero() {
		e.missing[e.pos] = max(0, int(at.Sub(e.last)/keepalive)-1)
		e.pos = (e.pos + 1) % len(e.missing)
		e.count = min(e.count+1, len(e.missing))
	}
	e.last = at
}

func (e *silenceEstimator) loss() float64 {
	missing := 0
	for _, n := range e.missing {
		missing += n
	}
	if e.count == 0 {
		return 0
	}
	if missing == 0 {
		return 0
	}
	// A sparse idle window understates a recent loss step; retain a conservative
	// prior until 32 completed gaps contain no missing opportunities.
	return max(.18, float64(missing)/float64(missing+e.count))
}
