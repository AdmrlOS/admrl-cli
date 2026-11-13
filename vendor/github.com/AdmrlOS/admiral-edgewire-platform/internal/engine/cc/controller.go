package cc

import (
	"sync/atomic"
	"time"

	quic "github.com/AdmrlOS/quic-go"
)

type ackedPacket struct {
	PacketNumber, BytesAcked int64
	ReceivedTime             time.Time
}
type lostPacket struct{ PacketNumber, BytesLost int64 }

// Estimate publishes the serialized controller model without reading its RTT
// provider from application goroutines. Rates are bytes per second.
type Estimate struct {
	bandwidth                       atomic.Int64
	pacing                          atomic.Uint64
	queueDelay                      atomic.Int64
	sampled                         atomic.Bool
	largeACKs                       atomic.Uint64
	minRTT                          atomic.Int64
	applicationPaced                atomic.Bool
	latencyBudget, latencyUntil     atomic.Int64
	established                     atomic.Bool
	bootstrap                       atomic.Int64
	observed, observedUntil, latest atomic.Int64
}

// SetApplicationPaced marks SDK pacing, which can leave data queued inside
// QUIC and therefore never reach QUIC's empty-packetizer notification.
func (e *Estimate) SetApplicationPaced(limited bool) { e.applicationPaced.Store(limited) }

// Capacity exposes BBR's max-bandwidth filter, not its gain-scaled pacing
// rate. In particular DRAIN and PROBE_RTT must not shrink the bulk budget.
func (e *Estimate) Capacity() (int64, time.Duration, bool) {
	return e.bandwidth.Load(), time.Duration(e.minRTT.Load()), e.sampled.Load() && e.bandwidth.Load() > 0
}

func (e *Estimate) AvailableBandwidth() (int64, bool) {
	if !e.sampled.Load() {
		return 0, false
	}
	rate := e.bandwidth.Load()
	if pace := e.pacing.Load(); pace > 0 {
		rate = min(rate, int64(pace))
	}
	// Reserve 10% for QUIC framing and control traffic.
	return rate * 9 / 10, rate > 0
}
func (e *Estimate) PacingRate() uint64 { return e.pacing.Load() }
func (e *Estimate) Factory(rtt quic.CongestionRTTStats, mtu int64) quic.CongestionController {
	// Conservative: the standard profile's 2.9x STARTUP gain tail-drops
	// interleaved packets for several rounds on a shallow buffer (100 Mbit/s,
	// 230 ms, 100 ms queue: ~2000 drops) and the stream receiver then aborts
	// the connection at 1000 reassembly gaps. Overshoot detection and lower
	// gains cut that loss ~3x without lowering steady-state goodput.
	b := NewBbrSender(DefaultClock{}, mtu, ProfileConservative)
	b.SetRTTStatsProvider(rtt)
	e.bootstrap.Store(int64(float64(b.initialCongestionWindow*4) / max(rtt.SmoothedRTT(), time.Millisecond).Seconds()))
	return &controller{bbrSender: b, estimate: e, rtt: rtt}
}

type controller struct {
	*bbrSender
	estimate      *Estimate
	rtt           quic.CongestionRTTStats
	observedAt    time.Time
	observedBytes int64
}

var _ quic.CongestionController = (*controller)(nil)

func (c *controller) OnPacketSent(at time.Time, flight, number, bytes int64, retransmittable bool) {
	c.syncLatency()
	if c.estimate.applicationPaced.Load() {
		c.sampler.OnAppLimited()
	}
	c.bbrSender.OnPacketSent(at, flight, number, bytes, retransmittable)
}

func (c *controller) publish() {
	c.estimate.minRTT.Store(int64(c.rtt.MinRTT()))
	c.estimate.queueDelay.Store(int64(max(0, c.rtt.SmoothedRTT()-c.rtt.MinRTT())))
	c.estimate.bandwidth.Store(int64(c.bandwidthEstimate()) / 8)
	c.estimate.pacing.Store(c.PacingRate())
}
func (c *controller) OnPacketAcked(n, bytes, flight int64, at time.Time) {
	c.syncLatency()
	c.observe(bytes, at)
	c.estimate.latest.Store(int64(c.rtt.LatestRTT()))
	if bytes >= 256 {
		if c.estimate.largeACKs.Add(1) >= 128 {
			c.estimate.sampled.Store(true)
		}
	}
	if (c.estimate.applicationPaced.Load() || c.estimate.activeLatencyBudget() > 0) && c.rtt.LatestRTT() <= c.rtt.MinRTT()+2*time.Millisecond {
		// SDK headroom has already drained the queue. Refresh the minimum
		// observation instead of forcing a four-packet PROBE_RTT stall.
		c.minRttTimestamp = at
	}
	previousRound := c.roundTripCount
	c.OnCongestionEventEx(flight, at, []ackedPacket{{PacketNumber: n, BytesAcked: bytes, ReceivedTime: at}}, nil)
	if factorTracing && c.roundTripCount != previousRound {
		c.returnPathTrace(at, flight)
	}
	if c.isAtFullBandwidth && !c.lastSampleIsAppLimited {
		c.estimate.established.Store(true)
	}
	c.publish()
}
func (c *controller) OnCongestionEvent(n, bytes, flight int64) {
	c.OnCongestionEventEx(flight, c.clock.Now(), nil, []lostPacket{{PacketNumber: n, BytesLost: bytes}})
	c.publish()
}
func (c *controller) OnPacketRetired(pn int64) {
	c.sampler.OnPacketNeutered(pn)
}

func (c *controller) OnSpuriousLoss(int64) {}
func (c *controller) OnAppLimited(flight int64) {
	// A short empty-packetizer interval is not app limitation when a full
	// modelled pipe remains outstanding. Marking every write boundary limited
	// prevents STARTUP from ever observing a bandwidth plateau.
	if flight < c.getTargetCongestionWindow(1) {
		c.sampler.OnAppLimited()
	}
}
func (c *controller) PacingRate() uint64 {
	rate := c.bbrSender.PacingRate()
	if q := c.estimate.activeLatencyBudget(); q > 0 && c.isAtFullBandwidth && c.estimate.sampled.Load() && c.bandwidthEstimate() > 0 {
		gain := 1.0
		if c.mode == bbrModeProbeBw {
			delta := min(.25, float64(q)/float64(c.getMinRtt()))
			// Drain-to-target can retain low gain after the cycle offset advances.
			if c.pacingGain > 1 {
				gain += delta
			}
			if c.pacingGain < 1 {
				gain -= delta
			}
		} else if c.mode == bbrModeDrain {
			gain = c.drainGain
		}
		return uint64(max(1, int64(float64(c.bandwidthEstimate()/8)*gain)))
	}
	// STARTUP must retain its acquisition gain, above the 25% growth threshold.
	// Outside STARTUP, bound pacing against the current bandwidth estimate.
	if estimate := c.bandwidthEstimate(); c.mode != bbrModeStartup && estimate > 0 && c.estimate.sampled.Load() {
		rate = min(rate, estimate*5/4)
	}
	return uint64(max(1, rate/8))
}

// AdmissionRate probes conservatively and drains excess queue delay before
// handing bulk and deadline payload to QUIC. QUIC retains its own BBR pacer.
func (e *Estimate) AdmissionRate() int64 {
	if !e.sampled.Load() {
		return 0
	}
	rate := e.bandwidth.Load()
	if rate <= 0 {
		return 0
	}
	if time.Duration(e.queueDelay.Load()) > 10*time.Millisecond {
		return rate * 8 / 10
	}
	return min(rate*11/10, int64(e.pacing.Load()))
}
