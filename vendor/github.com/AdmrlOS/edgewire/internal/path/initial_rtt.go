package path

import (
	"math"
	"time"
)

// InitialRTT returns a path's measured setup RTT, or zero when unknown.
// Wrappers forward this optional capability without expanding PathConn.
func InitialRTT(c PathConn) time.Duration {
	if source, ok := c.(interface{ InitialRTT() time.Duration }); ok {
		return source.InitialRTT()
	}
	return 0
}
func (m *MeterConn) InitialRTT() time.Duration    { return InitialRTT(m.PathConn) }
func (r *RateConn) InitialRTT() time.Duration     { return InitialRTT(r.PathConn) }
func (c *sendRateConn) InitialRTT() time.Duration { return InitialRTT(c.PathConn) }

// InitialRTT uses the selected ICE pair's STUN round-trip measurement. Missing
// samples (including a first-valid pair not yet nominated) keep QUIC's default.
func (p *ICEPath) InitialRTT() time.Duration {
	stats, ok := p.agent.GetSelectedCandidatePairStats()
	if !ok || math.IsNaN(stats.CurrentRoundTripTime) || stats.CurrentRoundTripTime <= 0 {
		return 0
	}
	seconds := min(2.0, max(.001, stats.CurrentRoundTripTime))
	return time.Duration(seconds * float64(time.Second))
}
