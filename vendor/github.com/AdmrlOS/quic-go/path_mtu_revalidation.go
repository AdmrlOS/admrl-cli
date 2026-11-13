package quic

import (
	"github.com/AdmrlOS/quic-go/internal/monotime"
	"github.com/AdmrlOS/quic-go/internal/protocol"
)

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
	c.mtuDiscoverer.Reset(protocol.MinInitialPacketSize, c.maxMTU())
	c.maxPayloadSizeEstimate.Store(uint32(estimateMaxPayloadSize(protocol.MinInitialPacketSize)))
	if c.sentPacketHandler != nil {
		c.sentPacketHandler.SetMaxDatagramSize(protocol.MinInitialPacketSize)
	}
	if c.handshakeConfirmed && !c.config.DisablePathMTUDiscovery && c.conn.capabilities().DF {
		c.mtuDiscoverer.Start(monotime.Now())
	}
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
// their loss says nothing about the packet size.
func (c *Conn) noteSentPacketSizeForMTU(size protocol.ByteCount, probe bool) {
	if !probe && size > protocol.MinInitialPacketSize {
		c.mtuLargePacketSinceAck = true
	}
}
