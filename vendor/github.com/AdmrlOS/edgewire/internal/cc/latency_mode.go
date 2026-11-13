package cc

import "time"

// SetLatencyBudget leases a queue cap while the scheduler has active latency traffic.
// Only atomics cross the application/controller goroutine boundary.
func (e *Estimate) SetLatencyBudget(q time.Duration) {
	e.latencyBudget.Store(int64(max(2*time.Millisecond, min(20*time.Millisecond, q))))
	e.latencyUntil.Store(time.Now().Add(150 * time.Millisecond).UnixNano())
}
func (e *Estimate) activeLatencyBudget() time.Duration {
	until := e.latencyUntil.Load()
	if until == 0 || time.Now().UnixNano() >= until {
		return 0
	}
	return time.Duration(e.latencyBudget.Load())
}
func (c *controller) syncLatency() { c.latencyQueue = c.estimate.activeLatencyBudget() }
