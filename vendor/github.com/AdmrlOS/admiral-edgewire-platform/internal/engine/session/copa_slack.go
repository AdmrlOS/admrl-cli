package session

import "time"

// queueTarget is called with paceMu held. Only recently active Deadline
// reservations constrain the queue, and propagation consumes half the min RTT.
func (s *sched) queueTarget(now time.Time, rtt time.Duration) time.Duration {
	target := 20 * time.Millisecond
	for _, r := range s.reservations {
		if r.deadline && r.duration > 0 && now.Sub(r.last) < 100*time.Millisecond {
			target = min(target, max(2*time.Millisecond, (r.duration-rtt/2)/3))
		}
	}
	return target
}
