package session

import "time"

// leaseLatency runs with paceMu held. Only the controller owns the rate clock.
func (s *sched) leaseLatency(now time.Time) {
	if s.bulkPolicy != CommandsFirst {
		return
	}
	model, ok := s.bandwidth.(interface {
		SetLatencyBudget(time.Duration)
		Capacity() (int64, time.Duration, bool)
	})
	if !ok {
		return
	}
	active := s.forceLatency
	for _, r := range s.reservations {
		active = active || (r.deadline && now.Sub(r.last) < 100*time.Millisecond)
	}
	if active {
		_, base, _ := model.Capacity()
		model.SetLatencyBudget(s.queueTarget(now, base))
	}
}
