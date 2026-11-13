package quic

import (
	"github.com/AdmrlOS/quic-go/internal/monotime"
	"github.com/AdmrlOS/quic-go/internal/protocol"
	"github.com/AdmrlOS/quic-go/internal/wire"
	"github.com/AdmrlOS/quic-go/qlog"
)

// maxMTUBlackholeRanges bounds the packet number ranges of large packets remembered
// between two ACKs. Dropping the oldest ranges only makes undoing a revalidation less likely.
const maxMTUBlackholeRanges = 32

// mtuBlackholeUndo is the path MTU state before a revalidation triggered by blackhole
// detection, kept until ACKs show whether the full-size packets were delivered.
type mtuBlackholeUndo struct {
	discoverer *mtuFinder
	generation uint8 // of discoverer after the revalidation
	finder     mtuFinder
	ranges     []wire.AckRange       // full-size non-probe packets sent before the revalidation
	probePN    protocol.PacketNumber // MTU probe in flight at the revalidation, if any
	firstPN    protocol.PacketNumber // first packet sent after the revalidation
}

// RevalidatePathMTU tells QUIC that the packet transport changed underneath its
// stable peer address. It asynchronously returns to 1200 bytes and reprobes.
// Calls are safe concurrently and coalesced; congestion state is preserved.
func (c *Conn) RevalidatePathMTU() {
	c.pathMTURevalidation.Store(true)
	c.scheduleSending()
}

func (c *Conn) applyPathMTURevalidation() {
	if !c.pathMTURevalidation.Swap(false) || c.mtuDiscoverer == nil {
		return
	}
	c.mtuBlackholeUndo = nil
	c.mtuDiscoverer.Reset(protocol.MinInitialPacketSize, c.maxMTU())
	c.maxPayloadSizeEstimate.Store(uint32(estimateMaxPayloadSize(protocol.MinInitialPacketSize)))
	if c.sentPacketHandler != nil {
		c.sentPacketHandler.SetMaxDatagramSize(protocol.MinInitialPacketSize)
	}
	if c.handshakeConfirmed && !c.config.DisablePathMTUDiscovery && c.conn.capabilities().DF {
		c.mtuDiscoverer.Start(monotime.Now())
	}
}

// revalidatePathMTUForBlackhole revalidates the path MTU after blackhole detection.
// Unlike an application request, this can be undone: timeouts can also be caused by
// delayed ACKs, see maybeUndoMTUBlackholeRevalidation.
func (c *Conn) revalidatePathMTUForBlackhole() {
	if c.pathMTURevalidation.Load() {
		// The application asked for a revalidation, which must not be undone.
		c.applyPathMTURevalidation()
		return
	}
	undo := &mtuBlackholeUndo{
		discoverer: c.mtuDiscoverer,
		finder:     *c.mtuDiscoverer,
		ranges:     c.mtuLargePacketRanges,
		probePN:    protocol.InvalidPacketNumber,
		firstPN:    protocol.InvalidPacketNumber,
	}
	if c.mtuDiscoverer.inFlight != protocol.InvalidByteCount {
		undo.probePN = c.mtuProbePN
	}
	c.mtuLargePacketRanges = nil
	c.RevalidatePathMTU()
	c.applyPathMTURevalidation()
	undo.generation = c.mtuDiscoverer.generation
	c.mtuBlackholeUndo = undo
}

// maybeUndoMTUBlackholeRevalidation is called for ACKs of 1-RTT packets after a
// revalidation triggered by blackhole detection. If one acknowledges a packet of the full
// previous path MTU (or the MTU probe in flight) sent before the revalidation, the path
// delivered it, so the revalidation was spurious and the previous path MTU is restored.
// Once the peer acknowledges a packet sent after the revalidation without that, the
// revalidation stands.
func (c *Conn) maybeUndoMTUBlackholeRevalidation(ack *wire.AckFrame) {
	undo := c.mtuBlackholeUndo
	if undo == nil {
		return
	}
	// The path MTU was reset in the meantime (e.g. on connection migration).
	if c.mtuDiscoverer != undo.discoverer || c.mtuDiscoverer.generation != undo.generation {
		c.mtuBlackholeUndo = nil
		return
	}
	probeAcked := undo.probePN != protocol.InvalidPacketNumber && ack.AcksPacket(undo.probePN)
	if !probeAcked && !ackFrameAcksAnyRange(ack, undo.ranges) {
		if undo.firstPN != protocol.InvalidPacketNumber && ack.LargestAcked() >= undo.firstPN {
			c.mtuBlackholeUndo = nil
		}
		return
	}
	c.mtuBlackholeUndo = nil
	// Ignore later ACKs and losses of probes sent before and after the revalidation.
	generation := c.mtuDiscoverer.generation + 1
	*c.mtuDiscoverer = undo.finder
	c.mtuDiscoverer.generation = generation
	if probeAcked {
		// The reset MTU discoverer ignored the ACK of the probe. This also logs the new MTU.
		(&mtuFinderAckHandler{mtuFinder: c.mtuDiscoverer, generation: generation}).OnAcked(nil)
	} else {
		c.mtuDiscoverer.inFlight = protocol.InvalidByteCount
		if c.qlogger != nil {
			c.qlogger.RecordEvent(qlog.MTUUpdated{Value: int(c.mtuDiscoverer.CurrentSize()), Done: c.mtuDiscoverer.done()})
		}
	}
	mtu := c.mtuDiscoverer.CurrentSize()
	c.maxPayloadSizeEstimate.Store(uint32(estimateMaxPayloadSize(mtu)))
	c.sentPacketHandler.SetMaxDatagramSize(mtu)
}

func ackFrameAcksAnyRange(ack *wire.AckFrame, ranges []wire.AckRange) bool {
	for _, a := range ack.AckRanges {
		for _, r := range ranges {
			if a.Smallest <= r.Largest && r.Smallest <= a.Largest {
				return true
			}
		}
	}
	return false
}

// noteLossDetectionTimeoutForMTU records a loss-detection timeout as possible
// evidence of a silent path MTU blackhole and reports whether the path MTU
// should be revalidated.
func (c *Conn) noteLossDetectionTimeoutForMTU(now monotime.Time) bool {
	if !c.handshakeConfirmed || c.mtuDiscoverer == nil || c.mtuDiscoverer.CurrentSize() <= protocol.MinInitialPacketSize {
		return false
	}
	if !c.mtuLargePacketSinceAck {
		return false
	}
	// Only count a timeout if the probes sent after the previous one had time to be
	// acknowledged. A run loop that was stalled (CPU starvation, VM pause) fires its
	// overdue timeouts back to back, which says nothing about the path.
	if c.mtuBlackholeTimeouts > 0 && now.Sub(c.mtuBlackholeLastTimeout) < c.rttStats.SmoothedRTT() {
		return false
	}
	c.mtuBlackholeLastTimeout = now
	c.mtuBlackholeTimeouts++
	if c.mtuBlackholeTimeouts < 2 {
		return false
	}
	c.mtuBlackholeTimeouts = 0
	c.mtuBlackholeLastTimeout = 0
	return true
}

// noteSentPacketSizeForMTU remembers that a packet larger than the base size, which is
// not an MTU or path probe, is waiting for an acknowledgement. Only the loss of such
// packets can indicate an MTU blackhole: if only small packets are outstanding,
// their loss says nothing about the packet size. The packet numbers of full-size
// packets are kept, so that a spurious revalidation can be undone.
func (c *Conn) noteSentPacketSizeForMTU(pn protocol.PacketNumber, size protocol.ByteCount, mtuProbe, pathProbe bool) {
	if c.mtuBlackholeUndo != nil && c.mtuBlackholeUndo.firstPN == protocol.InvalidPacketNumber {
		c.mtuBlackholeUndo.firstPN = pn
	}
	if mtuProbe {
		c.mtuProbePN = pn
	}
	if mtuProbe || pathProbe || size <= protocol.MinInitialPacketSize {
		return
	}
	c.mtuLargePacketSinceAck = true
	// Only a delivered full-size packet proves that the path supports the current MTU.
	if c.mtuDiscoverer == nil || size < c.mtuDiscoverer.CurrentSize() {
		return
	}
	if n := len(c.mtuLargePacketRanges); n > 0 && c.mtuLargePacketRanges[n-1].Largest+1 == pn {
		c.mtuLargePacketRanges[n-1].Largest = pn
		return
	}
	if len(c.mtuLargePacketRanges) >= maxMTUBlackholeRanges {
		c.mtuLargePacketRanges = c.mtuLargePacketRanges[1:]
	}
	c.mtuLargePacketRanges = append(c.mtuLargePacketRanges, wire.AckRange{Smallest: pn, Largest: pn})
}
