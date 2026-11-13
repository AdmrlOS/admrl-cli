package session

import (
	"math"
	"time"
)

// lossyControl is owned by fecTx.mu. Feedback and group selection share that lock.
type lossyControl struct {
	fixed                                       FixedFEC
	feedbackReports                             uint64
	lastFeedback                                FlowStats
	parityDeniedBandwidth, parityDeniedOverhead uint64
	lastSize                                    int
	bandwidth                                   BandwidthEstimate
	open                                        FlowOpen
	p                                           float64
	burst                                       float64
	finalUnmet                                  bool
	interval                                    time.Duration
	lastData, zeroSince, changed, lastNotice    time.Time
	off                                         bool
	samples                                     []lossySample
}
type lossySample struct {
	at           time.Time
	data, parity int
}

func newLossyControl(o FlowOpen) *lossyControl {
	// Feedback trails source delivery by at least one RTT; start protected.
	return &lossyControl{open: o, p: 0.18, burst: 3}
}
func (c *lossyControl) feedback(s FlowStats) {
	c.feedbackReports++
	c.lastFeedback = s
	now := time.Now()
	denom := s.Observed
	if denom == 0 {
		denom = s.Rx + s.LostRaw
	} // peers without position windows
	if denom == 0 {
		return
	}
	if s.Rx+s.LostRaw > 0 {
		c.finalUnmet = float64(s.LostFinal)/float64(denom) > float64(c.open.LossPPM)/1e6
	}
	if s.LossRuns > 0 {
		b := max(1, float64(s.LostRaw)/float64(s.LossRuns))
		if b >= c.burst {
			c.burst = b
		} else {
			c.burst += (b - c.burst) / 8
		}
	}
	if s.LostRaw == 0 {
		if c.zeroSince.IsZero() {
			c.zeroSince = now
		}
		if now.Sub(c.zeroSince) >= 5*time.Second && !c.off && (c.changed.IsZero() || now.Sub(c.changed) >= 2*time.Second) {
			c.off = true
			c.changed = now
		}
	} else {
		c.zeroSince = time.Time{}
		if c.off {
			// Reactivation takes precedence over optional anti-flap spacing;
			// another off transition still requires five clean seconds.
			c.off = false
			c.changed = now
		}
	}
	observed := min(1, float64(s.LostRaw)/float64(denom))
	// Keep recent loss until the five-second clean interval completes. Sparse
	// losses often put the repaired gap and the received data in different reports.
	if observed > c.p || c.off {
		c.p = observed
	} else {
		c.p += (observed - c.p) / 8
	}
}
func (c *lossyControl) choose(size int) (int, bool) {
	if c.open.LossPPM == 1000000 || c.off {
		return 0, false
	}
	if c.interval <= 0 {
		return 0, false
	}
	maxK := min(255, 1+int(time.Duration(c.open.LatMs)*time.Millisecond/c.interval))
	strongest := 0
	chosen := 0
	for k := 2; k <= maxK; k++ {
		if float64(size+2) > float64(k*size)*float64(c.open.OvhPPM)/1e6 {
			continue
		}
		if strongest == 0 {
			strongest = k
		}
		if c.p*(1-math.Pow(1-c.p, float64(k))) <= float64(c.open.LossPPM)/1e6 {
			chosen = k
		}
	}
	if chosen != 0 {
		return chosen, false
	}
	return strongest, c.p > float64(c.open.LossPPM)/1e6
}
func (c *lossyControl) notice(unmet bool) bool {
	if !unmet || (!c.lastNotice.IsZero() && time.Since(c.lastNotice) < 10*time.Second) {
		return false
	}
	c.lastNotice = time.Now()
	return true
}
func (c *lossyControl) prune() {
	n := 0
	for n < len(c.samples) && time.Since(c.samples[n].at) >= time.Second {
		n++
	}
	c.samples = append(c.samples[:0], c.samples[n:]...)
}
func (c *lossyControl) recordData(n int) {
	c.lastSize = n
	now := time.Now()
	if !c.lastData.IsZero() {
		d := now.Sub(c.lastData)
		if c.interval == 0 {
			c.interval = d
		} else {
			c.interval = (7*c.interval + d) / 8
		}
	}
	c.lastData = now
	c.prune()
	c.samples = append(c.samples, lossySample{at: now, data: n})
	// Repair pacing can bunch subsequent source calls. Do not infer an
	// unsustainable source rate from that catch-up burst when sizing groups.
	var first time.Time
	count := 0
	for _, sample := range c.samples {
		if sample.data > 0 {
			if first.IsZero() {
				first = sample.at
			}
			count++
		}
	}
	if count > 1 {
		c.interval = max(c.interval, now.Sub(first)/time.Duration(count-1))
	}
}
func (c *lossyControl) allowParity(n int) bool {
	c.prune()
	data, parity := 0, n
	for _, s := range c.samples {
		data += s.data
		parity += s.parity
	}
	if c.bandwidth != nil {
		rate, ok := c.bandwidth.AvailableBandwidth()
		if ok && (float64(data+parity) > float64(rate) || (c.interval > 0 && c.lastSize > 0 && float64(c.lastSize)/c.interval.Seconds() > float64(rate))) {
			c.parityDeniedBandwidth++
			return false
		}
	}
	if float64(parity) > float64(data)*float64(c.open.OvhPPM)/1e6 {
		c.parityDeniedOverhead++
		return false
	}
	c.samples = append(c.samples, lossySample{at: time.Now(), parity: n})
	return true
}
