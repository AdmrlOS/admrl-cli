package congestion

import (
	"time"

	"github.com/AdmrlOS/quic-go/internal/monotime"
	"github.com/AdmrlOS/quic-go/internal/protocol"
	"github.com/AdmrlOS/quic-go/internal/utils"
)

// RTTStats provides read-only, live RTT estimates. Access only from controller callbacks.
type RTTStats interface {
	MinRTT() time.Duration
	LatestRTT() time.Duration
	SmoothedRTT() time.Duration
	MeanDeviation() time.Duration
}

// Controller implements congestion policy. All byte counts and packet numbers are
// int64. Callbacks are serialized on the connection goroutine; they must not block.
// PacingRate is bytes/second (minimum 1); quic-go retains its token-bucket pacer.
type Controller interface {
	OnPacketSent(time.Time, int64, int64, int64, bool)
	CanSend(int64) bool
	MaybeExitSlowStart()
	OnPacketAcked(int64, int64, int64, time.Time)
	OnCongestionEvent(int64, int64, int64)
	OnSpuriousLoss(int64)
	OnRetransmissionTimeout(bool)
	SetMaxDatagramSize(int64)
	InSlowStart() bool
	InRecovery() bool
	GetCongestionWindow() int64
	PacingRate() uint64
	OnAppLimited(int64)
}

// Factory is called once for each connection. Returning nil selects upstream Reno/Cubic.
type Factory func(RTTStats, int64) Controller

// PacketRetirementHandler optionally releases an outstanding send without
// crediting delivery or congestion loss. Callbacks are serialized and must not block.
type PacketRetirementHandler interface {
	OnPacketRetired(packetNumber int64)
}

// PacketRetirementHandlerFor exposes retirement only for external controllers.
func PacketRetirementHandlerFor(algorithm SendAlgorithmWithDebugInfos) PacketRetirementHandler {
	if c, ok := algorithm.(*external); ok {
		h, _ := c.controller.(PacketRetirementHandler)
		return h
	}
	return nil
}

type external struct {
	controller Controller
	pacer      *pacer
	mtu        protocol.ByteCount
}

func NewExternal(factory Factory, rtt *utils.RTTStats, mtu protocol.ByteCount) SendAlgorithmWithDebugInfos {
	c := factory(rtt, int64(mtu))
	if c == nil {
		return nil
	}
	p := newPacer()
	p.SetMaxDatagramSize(mtu)
	c.SetMaxDatagramSize(int64(mtu))
	return &external{controller: c, pacer: p, mtu: mtu}
}

func (c *external) rate() Bandwidth {
	// Clamp to prevent unit-conversion overflow and division by zero in the pacer.
	return Bandwidth(max(uint64(1), min(c.controller.PacingRate(), uint64(1<<60)))) * BytesPerSecond
}

func (c *external) TimeUntilSend(protocol.ByteCount) monotime.Time {
	return c.pacer.TimeUntilSend(c.rate())
}

func (c *external) HasPacingBudget(now monotime.Time) bool {
	return c.pacer.Budget(now, c.rate()) >= c.mtu
}

func (c *external) OnPacketSent(t monotime.Time, flight protocol.ByteCount, pn protocol.PacketNumber, size protocol.ByteCount, ack bool) {
	c.pacer.SentPacket(t, size, c.rate())
	c.controller.OnPacketSent(t.ToTime(), int64(flight), int64(pn), int64(size), ack)
}

func (c *external) CanSend(n protocol.ByteCount) bool { return c.controller.CanSend(int64(n)) }

func (c *external) MaybeExitSlowStart() { c.controller.MaybeExitSlowStart() }

func (c *external) OnPacketAcked(pn protocol.PacketNumber, size, flight protocol.ByteCount, t monotime.Time) {
	c.controller.OnPacketAcked(int64(pn), int64(size), int64(flight), t.ToTime())
}

func (c *external) OnCongestionEvent(pn protocol.PacketNumber, size, flight protocol.ByteCount) {
	c.controller.OnCongestionEvent(int64(pn), int64(size), int64(flight))
}

func (c *external) OnSpuriousLoss(pn protocol.PacketNumber) { c.controller.OnSpuriousLoss(int64(pn)) }

func (c *external) OnRetransmissionTimeout(b bool) { c.controller.OnRetransmissionTimeout(b) }

func (c *external) SetMaxDatagramSize(n protocol.ByteCount) {
	c.mtu = n
	c.pacer.SetMaxDatagramSize(n)
	c.controller.SetMaxDatagramSize(int64(n))
}

func (c *external) InSlowStart() bool { return c.controller.InSlowStart() }

func (c *external) InRecovery() bool { return c.controller.InRecovery() }

func (c *external) GetCongestionWindow() protocol.ByteCount {
	return protocol.ByteCount(c.controller.GetCongestionWindow())
}

func (c *external) OnAppLimited(n protocol.ByteCount) { c.controller.OnAppLimited(int64(n)) }
