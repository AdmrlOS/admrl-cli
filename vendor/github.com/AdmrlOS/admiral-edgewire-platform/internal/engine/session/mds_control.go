package session

import "time"

func init() { RegisterCoder("cauchy", func(k int) (Coder, error) { return newCauchy(k, (k*3+4)/5) }) }

// Conditional on the source being lost, more than m-1 of the other k+m-1
// symbols must be lost to prevent MDS recovery.
func mdsResidual(p float64, k, m int) float64 {
	if p <= 0 {
		return 0
	}
	if p >= 1 {
		return 1
	}
	n := k + m - 1
	term := 1.0
	for i := 0; i < n; i++ {
		term *= 1 - p
	}
	cdf := term
	for i := 1; i < m; i++ {
		term *= float64(n-i+1) / float64(i) * p / (1 - p)
		cdf += term
	}
	return p * max(0, 1-cdf)
}
func (c *lossyControl) chooseMDS(size int) (int, int, bool) {
	if f := c.fixed; f != (FixedFEC{}) && c.open.LossPPM != 1000000 {
		if float64(f.M*(size+2)) > float64(f.K*size)*float64(c.open.OvhPPM)/1e6 || (c.interval > 0 && time.Duration(f.K-1)*c.interval > time.Duration(c.open.LatMs)*time.Millisecond-10*time.Millisecond) {
			return 0, 0, true
		}
		return f.K, f.M, c.finalUnmet
	}
	if c.open.LossPPM == 1000000 || c.off {
		return 0, 0, false
	}
	if c.interval <= 0 {
		// Unknown source rate: protect the first group using a conservative
		// 100 msg/s prior; pause flushing bounds an overestimated fill time.
		c.interval = 10 * time.Millisecond
	}
	// Reserve 10 ms for jitter and sender pacing; avoid the budget boundary.
	horizon := time.Duration(c.open.LatMs)*time.Millisecond - 10*time.Millisecond
	maxK := min(64, 1+int(horizon/c.interval))
	if horizon < 0 || maxK < 2 {
		return 0, 0, true
	}
	target := float64(c.open.LossPPM) / 1e6 / 4 // margin for estimation and finite-window uncertainty
	best := 2.0
	bestK, bestM := 0, 0
	strongK, strongM := 0, 0
	res := 1.0
	p := c.p
	for k := 2; k <= maxK; k++ {
		var burstTable []float64
		if c.burst > 1.5 && p > 0 {
			burstTable = burstResidualTable(p, c.burst, k, 64)
		}
		for m := 1; m <= 64; m++ {
			// Burst protection needs time for repairs as well as source fill. Leaving
			// no horizon emits an entire repair group in the same erasure burst.
			if c.burst > 1.5 && time.Duration(k+m-2)*c.interval > horizon {
				break
			}
			overhead := float64(m*(size+2)) / float64(k*size)
			if overhead > float64(c.open.OvhPPM)/1e6 {
				break
			}
			r := mdsResidual(p, k, m)
			if burstTable != nil {
				r = burstTable[m]
			}
			if r < res {
				res, strongK, strongM = r, k, m
			}
			if r <= target && overhead < best {
				best, bestK, bestM = overhead, k, m
			}
		}
	}
	// A fitted model that predicts success must not override observed failure.
	// Spend available headroom until finalized feedback meets the budget again.
	if c.finalUnmet {
		return strongK, strongM, true
	}
	if bestK != 0 {
		return bestK, bestM, false
	}
	return strongK, strongM, c.p > target
}
