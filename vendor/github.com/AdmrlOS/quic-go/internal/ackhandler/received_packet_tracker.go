package ackhandler

import (
	"fmt"
	"time"

	"github.com/AdmrlOS/quic-go/internal/monotime"
	"github.com/AdmrlOS/quic-go/internal/protocol"
	"github.com/AdmrlOS/quic-go/internal/utils"
	"github.com/AdmrlOS/quic-go/internal/wire"
)

const reorderingThreshold = 1

// The receivedPacketTracker tracks packets for the Initial and Handshake packet number space.
// Every received packet is acknowledged immediately.
type receivedPacketTracker struct {
	ect0, ect1, ecnce uint64

	packetHistory receivedPacketHistory

	lastAck   *wire.AckFrame
	hasNewAck bool // true as soon as we received an ack-eliciting new packet
}

func newReceivedPacketTracker() *receivedPacketTracker {
	return &receivedPacketTracker{packetHistory: *newReceivedPacketHistory()}
}

func (h *receivedPacketTracker) ReceivedPacket(pn protocol.PacketNumber, ecn protocol.ECN, ackEliciting bool) error {
	if isNew := h.packetHistory.ReceivedPacket(pn); !isNew {
		return fmt.Errorf("receivedPacketTracker BUG: ReceivedPacket called for old / duplicate packet %d", pn)
	}

	//nolint:exhaustive // Only need to count ECT(0), ECT(1) and ECN-CE.
	switch ecn {
	case protocol.ECT0:
		h.ect0++
	case protocol.ECT1:
		h.ect1++
	case protocol.ECNCE:
		h.ecnce++
	}
	if !ackEliciting {
		return nil
	}
	h.hasNewAck = true
	return nil
}

func (h *receivedPacketTracker) GetAckFrame() *wire.AckFrame {
	if !h.hasNewAck {
		return nil
	}

	// This function always returns the same ACK frame struct, filled with the most recent values.
	ack := h.lastAck
	if ack == nil {
		ack = &wire.AckFrame{}
	}
	ack.Reset()
	ack.ECT0 = h.ect0
	ack.ECT1 = h.ect1
	ack.ECNCE = h.ecnce
	for r := range h.packetHistory.Backward() {
		ack.AckRanges = append(ack.AckRanges, wire.AckRange{Smallest: r.Start, Largest: r.End})
	}

	h.lastAck = ack
	h.hasNewAck = false
	return ack
}

func (h *receivedPacketTracker) IsPotentiallyDuplicate(pn protocol.PacketNumber) bool {
	return h.packetHistory.IsPotentiallyDuplicate(pn)
}

// MaxAckDelay is the maximum time by which we delay sending ACKs.
const MaxAckDelay = 25 * time.Millisecond

// number of ack-eliciting packets received before sending an ACK
const packetsBeforeAck = 2

// Defaults of the ACK frequency extension (draft-ietf-quic-ack-frequency), used until
// the peer sends an ACK_FREQUENCY frame.
const defaultAckElicitingThreshold = packetsBeforeAck - 1

// The appDataReceivedPacketTracker tracks packets received in the Application Data packet number space.
// It waits until at least 2 packets were received before queueing an ACK, or until the max_ack_delay was reached.
type appDataReceivedPacketTracker struct {
	receivedPacketTracker

	largestObservedRcvdTime monotime.Time

	largestObserved protocol.PacketNumber
	ignoreBelow     protocol.PacketNumber

	largestAckEliciting protocol.PacketNumber
	ackQueued           bool // true if we need send a new ACK

	// ACK frequency extension state (draft-ietf-quic-ack-frequency). Until the peer sends an
	// ACK_FREQUENCY frame, the fields hold the RFC 9000 defaults and ackFrequencyActive is false.
	ackFrequencyActive    bool
	ackFrequencySeq       uint64
	ackElicitingThreshold uint64 // an ACK is sent after receiving more than this many ack-eliciting packets
	maxAckDelay           time.Duration
	reorderingThreshold   protocol.PacketNumber
	immediateAck          bool // an IMMEDIATE_ACK frame was received since the last ACK
	lastPacketECNCE       bool

	ackElicitingPacketsReceivedSinceLastAck int
	firstPendingAckTime                     monotime.Time
	ackAlarm                                monotime.Time

	logger utils.Logger
}

func newAppDataReceivedPacketTracker(logger utils.Logger) *appDataReceivedPacketTracker {
	h := &appDataReceivedPacketTracker{
		receivedPacketTracker: *newReceivedPacketTracker(),
		logger:                logger,
		ackElicitingThreshold: defaultAckElicitingThreshold,
		maxAckDelay:           MaxAckDelay,
		reorderingThreshold:   reorderingThreshold,
	}
	return h
}

func (h *appDataReceivedPacketTracker) ReceivedPacket(pn protocol.PacketNumber, ecn protocol.ECN, rcvTime monotime.Time, ackEliciting bool) error {
	if err := h.receivedPacketTracker.ReceivedPacket(pn, ecn, ackEliciting); err != nil {
		return err
	}
	if pn >= h.largestObserved {
		h.largestObserved = pn
		h.largestObservedRcvdTime = rcvTime
	}
	ceTransition := ecn == protocol.ECNCE && !h.lastPacketECNCE
	h.lastPacketECNCE = ecn == protocol.ECNCE
	if !ackEliciting {
		return nil
	}
	h.largestAckEliciting = max(h.largestAckEliciting, pn)
	if h.ackElicitingPacketsReceivedSinceLastAck == 0 {
		h.firstPendingAckTime = rcvTime
	}
	h.ackElicitingPacketsReceivedSinceLastAck++
	isMissing := h.isMissing(pn)
	if !h.ackQueued && h.shouldQueueACK(pn, ecn, isMissing, ceTransition) {
		h.ackQueued = true
		h.ackAlarm = 0 // cancel the ack alarm
	}
	if !h.ackQueued {
		// No ACK queued, but we'll need to acknowledge the packet after max_ack_delay.
		// Once the extension is active, the timer is anchored at the first unacknowledged
		// ack-eliciting packet. A large Ack-Eliciting Threshold on a slow flow would otherwise
		// keep pushing the timer out and delay the ACK far beyond the requested max delay.
		if !h.ackFrequencyActive || h.ackAlarm.IsZero() {
			h.ackAlarm = rcvTime.Add(h.maxAckDelay)
			if h.logger.Debug() {
				h.logger.Debugf("\tSetting ACK timer to max ack delay: %s", h.maxAckDelay)
			}
		}
	}
	return nil
}

// SetAckFrequency processes an ACK_FREQUENCY frame. Frames that don't carry a sequence number
// larger than all previously processed ones are ignored (and false is returned).
func (h *appDataReceivedPacketTracker) SetAckFrequency(seq, ackElicitingThreshold uint64, maxAckDelay time.Duration, reorderingThreshold uint64) bool {
	if h.ackFrequencyActive && seq <= h.ackFrequencySeq {
		return false
	}
	h.ackFrequencyActive = true
	h.packetHistory.retainPrunedFloor = true
	h.packetHistory.deletedBelow = max(h.packetHistory.deletedBelow, h.packetHistory.prunedBelow)
	h.ackFrequencySeq = seq
	h.ackElicitingThreshold = ackElicitingThreshold
	if !h.ackAlarm.IsZero() {
		// Recompute from the first pending packet, never from a deadline that
		// might already have been capped by an earlier request.
		h.ackAlarm = min(h.ackAlarm, h.firstPendingAckTime.Add(maxAckDelay))
	}
	h.maxAckDelay = maxAckDelay
	h.reorderingThreshold = protocol.PacketNumber(min(reorderingThreshold, 1<<30))
	if h.logger.Debug() {
		h.logger.Debugf("\tACK frequency: threshold %d, max ack delay %s, reordering threshold %d", ackElicitingThreshold, maxAckDelay, reorderingThreshold)
	}
	return true
}

// RequestImmediateAck processes an IMMEDIATE_ACK frame.
// The packet containing the frame is ack-eliciting and is acknowledged right away.
func (h *appDataReceivedPacketTracker) RequestImmediateAck() {
	h.immediateAck = true
	if h.hasNewAck {
		h.ackQueued = true
		h.ackAlarm = 0
	}
}

// IgnoreBelow sets a lower limit for acknowledging packets.
// Packets with packet numbers smaller than p will not be acked.
func (h *appDataReceivedPacketTracker) IgnoreBelow(pn protocol.PacketNumber) {
	if pn <= h.ignoreBelow {
		return
	}
	h.ignoreBelow = pn
	h.packetHistory.DeleteBelow(pn)
	if h.logger.Debug() {
		h.logger.Debugf("\tIgnoring all packets below %d.", pn)
	}
}

// isMissing says if a packet was reported missing in the last ACK.
func (h *appDataReceivedPacketTracker) isMissing(p protocol.PacketNumber) bool {
	if h.lastAck == nil || p < h.ignoreBelow {
		return false
	}
	return p < h.lastAck.LargestAcked() && !h.lastAck.AcksPacket(p)
}

// smallestUnreportedMissing returns the smallest packet number that was not received, and that could not
// yet be declared lost by the peer based on the last ACK we sent (see section 6.2 of the draft).
func (h *appDataReceivedPacketTracker) smallestUnreportedMissing() (protocol.PacketNumber, bool) {
	reported := protocol.InvalidPacketNumber
	if h.lastAck != nil {
		reported = h.lastAck.LargestAcked() - h.reorderingThreshold
	}
	next := max(h.ignoreBelow, h.packetHistory.deletedBelow, reported+1)
	for _, r := range h.packetHistory.ranges {
		if next < r.Start {
			return next, true
		}
		next = max(next, r.End+1)
	}
	return 0, false
}

func (h *appDataReceivedPacketTracker) hasNewMissingPackets() bool {
	if h.reorderingThreshold == 0 {
		return false
	}
	if h.ackFrequencyActive {
		smallest, ok := h.smallestUnreportedMissing()
		return ok && h.largestAckEliciting-smallest >= h.reorderingThreshold
	}
	if h.lastAck == nil {
		return false
	}
	if h.largestObserved < reorderingThreshold {
		return false
	}
	highestMissing := h.packetHistory.HighestMissingUpTo(h.largestObserved - reorderingThreshold)
	if highestMissing == protocol.InvalidPacketNumber {
		return false
	}
	if highestMissing < h.lastAck.LargestAcked() {
		// the packet was already reported missing in the last ACK
		return false
	}
	return highestMissing > h.lastAck.LargestAcked()-reorderingThreshold
}

func (h *appDataReceivedPacketTracker) shouldQueueACK(pn protocol.PacketNumber, ecn protocol.ECN, wasMissing, ceTransition bool) bool {
	if h.immediateAck {
		return true
	}

	// Send an ACK if this packet was reported missing in an ACK sent before.
	// Ack decimation with reordering relies on the timer to send an ACK, but if
	// missing packets we reported in the previous ACK, send an ACK immediately.
	if wasMissing {
		if h.logger.Debug() {
			h.logger.Debugf("\tQueueing ACK because packet %d was missing before.", pn)
		}
		return true
	}

	// send an ACK every 2 ack-eliciting packets (or, with ACK_FREQUENCY, after more than the requested threshold)
	if h.ackElicitingPacketsReceivedSinceLastAck > int(min(h.ackElicitingThreshold, 1<<30)) {
		if h.logger.Debug() {
			h.logger.Debugf("\tQueueing ACK because %d packets were received after the last ACK (threshold: %d).", h.ackElicitingPacketsReceivedSinceLastAck, h.ackElicitingThreshold)
		}
		return true
	}

	// queue an ACK if there are new missing packets to report
	if h.hasNewMissingPackets() {
		h.logger.Debugf("\tQueuing ACK because there's a new missing packet to report.")
		return true
	}

	// queue an ACK if the packet was ECN-CE marked
	// With a threshold above 1, only a transition from non-CE to CE triggers an ACK (draft section 6.4).
	if ecn == protocol.ECNCE && (h.ackElicitingThreshold <= 1 || ceTransition) {
		h.logger.Debugf("\tQueuing ACK because the packet was ECN-CE marked.")
		return true
	}
	return false
}

func (h *appDataReceivedPacketTracker) GetAckFrame(now monotime.Time, onlyIfQueued bool) *wire.AckFrame {
	if onlyIfQueued && !h.ackQueued {
		if h.ackAlarm.IsZero() || h.ackAlarm.After(now) {
			return nil
		}
		if h.logger.Debug() && !h.ackAlarm.IsZero() {
			h.logger.Debugf("Sending ACK because the ACK timer expired.")
		}
	}
	ack := h.receivedPacketTracker.GetAckFrame()
	if ack == nil {
		return nil
	}
	ack.DelayTime = max(0, now.Sub(h.largestObservedRcvdTime))
	h.ackQueued = false
	h.ackAlarm = 0
	h.ackElicitingPacketsReceivedSinceLastAck = 0
	h.immediateAck = false
	return ack
}

func (h *appDataReceivedPacketTracker) GetAlarmTimeout() monotime.Time { return h.ackAlarm }
