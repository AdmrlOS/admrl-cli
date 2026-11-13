package transportcfg

import (
	"fmt"
	"math"
	"time"
)

// ICEServer is a STUN or TURN server the peers may use.
type ICEServer struct {
	URLs       []string `cbor:"urls" json:"urls"`
	Username   string   `cbor:"username" json:"username"`
	Credential string   `cbor:"credential" json:"credential"`
}

// Liveness is the ICE liveness profile carried in the signed grant
// (spec/paths.md section 7.1). Milliseconds.
type Liveness struct {
	ICEKeepaliveMs       uint32 `cbor:"ice_keepalive_ms" json:"ice_keepalive_ms"`
	ICEDisconnectedMinMs uint32 `cbor:"ice_disconnected_min_ms" json:"ice_disconnected_min_ms"`
	ICEDisconnectedMaxMs uint32 `cbor:"ice_disconnected_max_ms" json:"ice_disconnected_max_ms"`
	RestartGraceMs       uint32 `cbor:"restart_grace_ms" json:"restart_grace_ms"`
}

// The two measured profiles (spec/paths.md section 7.1).
var (
	LivenessFast    = Liveness{ICEKeepaliveMs: 500, ICEDisconnectedMinMs: 1500, ICEDisconnectedMaxMs: 4000, RestartGraceMs: 250}
	LivenessEconomy = Liveness{ICEKeepaliveMs: 2000, ICEDisconnectedMinMs: 5000, ICEDisconnectedMaxMs: 15000, RestartGraceMs: 1000}
)

// Keepalive, Disconnected and Grace return the profile as durations.
func (l Liveness) Keepalive() time.Duration {
	return time.Duration(l.ICEKeepaliveMs) * time.Millisecond
}

// Disconnected is the silence that fires trigger T2.
func (l Liveness) Disconnected() time.Duration {
	return time.Duration(l.ICEDisconnectedMinMs) * time.Millisecond
}

// SilenceThreshold selects a bounded timeout for independent inbound erasures.
// The probability target is conditional on the loss estimate and available
// signed headroom; correlated bursts and a binding maximum cannot guarantee it.
func (l Liveness) SilenceThreshold(loss float64) time.Duration {
	n := 2.0
	if loss > 0 && loss < 1 {
		n = math.Ceil(math.Log(1e-4) / math.Log(loss))
	}
	if loss >= 1 || math.IsNaN(loss) {
		return time.Duration(l.ICEDisconnectedMaxMs) * time.Millisecond
	}
	ms := max(float64(l.ICEDisconnectedMinMs), min(float64(l.ICEDisconnectedMaxMs), n*float64(l.ICEKeepaliveMs)))
	return time.Duration(ms) * time.Millisecond
}

// Grace is the delay between T2 and the restart.
func (l Liveness) Grace() time.Duration { return time.Duration(l.RestartGraceMs) * time.Millisecond }

// Check validates the three numbers (spec/paths.md section 7.1). maxIdle is
// the resolved QUIC idle timeout.
func (l Liveness) Check(maxIdle time.Duration) error {
	switch {
	case l.ICEKeepaliveMs < 250 || l.ICEKeepaliveMs > 5000:
		return fmt.Errorf("liveness ice_keepalive_ms %d out of 250..5000", l.ICEKeepaliveMs)
	case l.ICEDisconnectedMinMs < 2*l.ICEKeepaliveMs || l.ICEDisconnectedMinMs > 15000:
		return fmt.Errorf("liveness ice_disconnected_ms %d out of range", l.ICEDisconnectedMinMs)
	case l.ICEDisconnectedMaxMs < l.ICEDisconnectedMinMs || l.ICEDisconnectedMaxMs > 15000:
		return fmt.Errorf("liveness disconnected bounds invalid")
	case l.RestartGraceMs > 2000:
		return fmt.Errorf("liveness restart_grace_ms %d out of 0..2000", l.RestartGraceMs)
	case time.Duration(l.ICEDisconnectedMaxMs)*time.Millisecond+l.Grace() > maxIdle/2:
		return fmt.Errorf("liveness disconnected+grace exceeds max_idle/2")
	}
	return nil
}
