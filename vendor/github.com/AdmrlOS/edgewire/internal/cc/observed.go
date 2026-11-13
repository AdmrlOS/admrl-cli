package cc

import "time"

// ObservedCapacity is a two-second peak of delivered bytes per RTT-sized
// interval. Unlike BBR's app-limited max filter it includes delivered latency.
func (e *Estimate) ObservedCapacity() (int64, bool) {
	rate := e.observed.Load()
	return rate, rate > 0 && time.Now().UnixNano() < e.observedUntil.Load()
}
func (e *Estimate) DelaySample() time.Duration { return time.Duration(e.latest.Load()) }
func (c *controller) observe(bytes int64, at time.Time) {
	if c.observedAt.IsZero() {
		c.observedAt = at
	}
	c.observedBytes += bytes
	dt := at.Sub(c.observedAt)
	if dt < max(50*time.Millisecond, c.rtt.MinRTT()) {
		return
	}
	rate := c.observedBytes * int64(time.Second) / int64(dt)
	if at.UnixNano() >= c.estimate.observedUntil.Load() || rate >= c.estimate.observed.Load() {
		c.estimate.observed.Store(rate)
		c.estimate.observedUntil.Store(at.Add(2 * time.Second).UnixNano())
	}
	c.observedBytes = 0
	c.observedAt = at
}
func (c *controller) GetCongestionWindow() int64 {
	if q := c.estimate.activeLatencyBudget(); q > 0 && c.isAtFullBandwidth && c.estimate.sampled.Load() && c.bandwidthEstimate() > 0 {
		if c.mode == bbrModeProbeRtt {
			return max(c.minCongestionWindow, c.getTargetCongestionWindow(.5))
		}
		cap := max(c.minCongestionWindow, int64(float64(c.bandwidthEstimate()/8)*(c.getMinRtt()+q).Seconds()))
		return min(c.bbrSender.GetCongestionWindow(), cap)
	}
	return c.bbrSender.GetCongestionWindow()
}
func (c *controller) CanSend(flight int64) bool {
	if c.estimate.activeLatencyBudget() > 0 {
		return flight < c.GetCongestionWindow()
	}
	return c.bbrSender.CanSend(flight)
}
