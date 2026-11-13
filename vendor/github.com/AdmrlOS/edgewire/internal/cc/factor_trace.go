package cc

import (
	"fmt"
	"os"
	"time"
)

var factorTracing = os.Getenv("EW_FACTOR_TRACE") != ""

func (c *controller) returnPathTrace(at time.Time, flight int64) {
	fmt.Fprintf(os.Stderr, "RETURN_PATH ns=%d conn=%p round=%d mode=%d full=%t bw=%d cwnd=%d flight=%d latest_ns=%d min_ns=%d smooth_ns=%d budget_ns=%d\n", at.UnixNano(), c.bbrSender, c.roundTripCount, c.mode, c.isAtFullBandwidth, c.bandwidthEstimate(), c.GetCongestionWindow(), flight, c.rtt.LatestRTT(), c.getMinRtt(), c.rtt.SmoothedRTT(), c.estimate.activeLatencyBudget())
}

func (b *bbrSender) factorTrace(at time.Time, sample Bandwidth) {
	if !factorTracing {
		return
	}
	fmt.Fprintf(os.Stderr, "FACTOR_BBR ns=%d conn=%p round=%d mode=%d bw=%d sample=%d cwnd=%d flight=%d applim=%t pacing=%d gain=%.3f rtt_ns=%d\n", at.UnixNano(), b, b.roundTripCount, b.mode, b.bandwidthEstimate(), sample, b.congestionWindow, b.bytesInFlight, b.lastSampleIsAppLimited, b.PacingRate(), b.pacingGain, int64(b.getMinRtt()))
}
