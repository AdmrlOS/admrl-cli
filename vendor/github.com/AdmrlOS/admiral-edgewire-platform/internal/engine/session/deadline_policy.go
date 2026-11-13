package session

import "time"

func deadlineRTO(srtt, rttvar time.Duration) time.Duration {
	return srtt + max(4*rttvar, 5*time.Millisecond) + 5*time.Millisecond
}

// Fixed-size time buckets bound rate-estimator memory independently of traffic.
// One millisecond buckets represent the trailing second, not a lifetime average.
type deadlineAuto struct {
	buckets [1000]struct {
		tick int64
		n    int
	}
	datagram   bool
	below      time.Time
	aboveUntil time.Time
}

func (a *deadlineAuto) choose(now time.Time, size, dgMax int) string {
	tick := now.UnixMilli()
	b := &a.buckets[tick%1000]
	if b.tick != tick {
		b.tick = tick
		b.n = 0
	}
	b.n++
	rate := 0
	for _, b := range a.buckets {
		if tick-b.tick < 1000 && tick >= b.tick {
			rate += b.n
		}
	}
	if rate >= 250 {
		// Without new submissions the rate crosses below 250 when the
		// 250th newest submission leaves the trailing-second window.
		n := 0
		for age := int64(0); age < 1000; age++ {
			at := tick - age
			b := a.buckets[at%1000]
			if b.tick == at {
				n += b.n
			}
			if n >= 250 {
				a.aboveUntil = time.UnixMilli(at + 1000)
				break
			}
		}
	}
	if rate >= 500 {
		a.datagram = true
		a.below = time.Time{}
	}
	if a.datagram {
		if rate < 250 {
			if a.below.IsZero() {
				a.below = a.aboveUntil
				if a.below.IsZero() {
					a.below = now
				}
			}
			if now.Sub(a.below) >= 2*time.Second {
				a.datagram = false
			}
		} else {
			a.below = time.Time{}
		}
	}
	if size <= dgMax && a.datagram {
		return "datagram"
	}
	return "stream"
}
