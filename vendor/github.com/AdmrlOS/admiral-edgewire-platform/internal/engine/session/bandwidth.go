package session

import "time"

// BandwidthEstimate supplies available application-and-repair bytes per second,
// after reserving framing and competing traffic. Implementations must be safe
// for concurrent calls. Unknown estimates return ok=false, never a fake infinity.
type BandwidthEstimate interface {
	AvailableBandwidth() (bytesPerSecond int64, ok bool)
}

// bandwidthAllows is called with the queue lock held.
func (q *deadlineSendQueue) bandwidthAllows(e BandwidthEstimate, n int, remaining time.Duration) bool {
	if e == nil {
		return true
	}
	rate, ok := e.AvailableBandwidth()
	if !ok {
		return true
	} // retain the independently bounded cold-start queue
	if rate <= 0 || remaining <= 0 {
		return false
	}
	return float64(q.queuedBytes)+float64(n) <= float64(rate)*remaining.Seconds()
}
