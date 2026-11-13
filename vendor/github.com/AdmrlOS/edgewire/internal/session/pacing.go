package session

import (
	"net"
	"os"
	"time"
)

// pace shares the measured send budget between stream writes and datagrams.
// Keep at most one MTU of burst credit, rather than filling QUIC with bulk
// ahead of short-lived data. The weighted scheduler still decides shares.
func (s *sched) pace(n int, done <-chan struct{}, deadline time.Time) error {
	if s.bandwidth == nil {
		return nil
	}
	rate, ok := s.bandwidth.AvailableBandwidth()
	if e, yes := s.bandwidth.(interface{ AdmissionRate() int64 }); yes {
		rate = min(rate, e.AdmissionRate())
	}
	if !ok || rate <= 0 {
		return nil
	}
	s.paceMu.Lock()
	now := time.Now()
	due := maxTime(now, s.paceNext)
	duration := time.Duration(n) * time.Second / time.Duration(rate)
	if !deadline.IsZero() && !due.Add(duration).Before(deadline) {
		s.paceMu.Unlock()
		return os.ErrDeadlineExceeded
	}
	s.paceNext = due.Add(duration)
	s.paceMu.Unlock()
	timer := time.NewTimer(time.Until(due))
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-done:
		return net.ErrClosed
	case <-s.quit:
		return net.ErrClosed
	}
}
func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
