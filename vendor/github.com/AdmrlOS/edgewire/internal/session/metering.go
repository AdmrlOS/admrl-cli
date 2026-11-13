package session

import "sync/atomic"

// deliveryMeter switches receive accounting from the low-level consumer handoff
// to successful service socket writes. Register before the first Read/Recv.
// Direct session consumers that are themselves the service retain handoff counts.
type deliveryMeter struct{ service atomic.Bool }

// ServiceDelivery binds receive metering to a service socket. Call the returned
// hook with each successful socket Write's byte count (including partial writes).
// Message/Deadline/Lossy receivers MUST call it only after recovery and duplicate
// suppression, never for headers, parity, acknowledgements or discarded messages.
// Deadline/Lossy senders use Conn.count(true, payloadLen) once after first send
// admission, never on resends; messages refused before transmission count nothing.
// Non-device endpoints return a no-op hook.
func ServiceDelivery(endpoint any) func(int) {
	var c *Conn
	switch s := endpoint.(type) {
	case *Stream:
		if s.metered {
			s.delivery.service.Store(true)
			c = s.c
		}
	case *MsgStream:
		if s.metered {
			s.delivery.service.Store(true)
			c = s.c
		}
	case *flow:
		if s.metered {
			s.delivery.service.Store(true)
			c = s.c
		}
	}
	return func(n int) {
		if c != nil {
			c.count(false, n)
		}
	}
}
