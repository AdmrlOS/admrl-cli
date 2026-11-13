package quic

import (
	"time"

	"github.com/AdmrlOS/quic-go/internal/ackhandler"
	"github.com/AdmrlOS/quic-go/internal/monotime"
	"github.com/AdmrlOS/quic-go/internal/protocol"
	"github.com/AdmrlOS/quic-go/internal/wire"
	"github.com/AdmrlOS/quic-go/quicvarint"
)

// AckFrequencyRequest is what an endpoint asks its peer (the data receiver) to do,
// see the ACK_FREQUENCY frame in draft-ietf-quic-ack-frequency.
type AckFrequencyRequest struct {
	// AckElicitingThreshold is the number of ack-eliciting packets the peer may receive
	// without acknowledging them: it sends an ACK after receiving more than this many.
	// 1 is the RFC 9000 behavior (an ACK for every second packet), 0 acknowledges every packet.
	AckElicitingThreshold uint64
	// MaxAckDelay is the longest time the peer may hold back an ACK for an ack-eliciting packet.
	// A zero value means "no update": no ACK_FREQUENCY frame is sent.
	MaxAckDelay time.Duration
	// ReorderingThreshold is the packet number gap at which the peer sends an immediate ACK.
	// 1 is the RFC 9000 behavior, 0 disables immediate ACKs on reordering.
	// Set it to the loss detection packet threshold (3) to avoid ACKs that cannot cause a loss declaration.
	ReorderingThreshold uint64
}

// AckFrequencyState is the information handed to an AckFrequencyPolicy.
type AckFrequencyState struct {
	SmoothedRTT time.Duration
	MinRTT      time.Duration
	// CongestionWindow and MaxDatagramSize are in bytes.
	CongestionWindow int64
	MaxDatagramSize  int64
	InSlowStart      bool
	InRecovery       bool
	// PacketsSentPerRTT is the ack-eliciting packet sending rate over the last evaluation interval (about one RTT),
	// expressed in ack-eliciting packets per smoothed RTT. An endpoint that mostly receives has a large window but sends few packets.
	PacketsSentPerRTT int64
	// PeerMinAckDelay is the min_ack_delay advertised by the peer: MaxAckDelay must not be lower.
	PeerMinAckDelay time.Duration
	// Current contains the normalized request most recently sent (not necessarily
	// received by the peer). It is the zero value
	// as long as we didn't send an ACK_FREQUENCY frame.
	Current AckFrequencyRequest
}

// AckFrequencyPolicy decides which ACK frequency to request from the peer.
// It is called on the connection's goroutine, at most once per smoothed RTT, after the handshake is confirmed
// and while the peer advertises support for the extension. It must not block.
// Returning a request that equals the current one, or one with MaxAckDelay == 0, sends nothing.
// Thresholds are capped at the QUIC varint maximum (ack-eliciting) and 2^30
// (reordering); delay is clamped to the peer minimum and protocol maximum and
// truncated to microseconds. No new requests are sent after sequence exhaustion.
type AckFrequencyPolicy func(AckFrequencyState) AckFrequencyRequest

const (
	// Bounds of the number of packets per ACK chosen by DefaultAckFrequencyPolicy.
	defaultMinPacketsPerAck = 2
	defaultMaxPacketsPerAck = 16
	// maximum delay requested by DefaultAckFrequencyPolicy
	defaultMaxRequestedAckDelay = ackhandler.MaxAckDelay
	// loss detection packet threshold of RFC 9002, section 6.1.1
	ackFrequencyReorderingThreshold = 3
	// min_ack_delay advertised by this implementation (timer granularity)
	localMinAckDelay = protocol.TimerGranularity
	// Requested Max Ack Delay values of 2^14 ms and above are invalid (RFC 9000, section 18.2)
	maxRequestedAckDelay = (1<<14)*time.Millisecond - time.Microsecond
)

// DefaultAckFrequencyPolicy follows draft-ietf-quic-ack-frequency, section 8.1, and picoquic's
// choice (https://www.privateoctopus.com/2022/12/13/managing-quic-acks-in-picoquic.html):
// the peer should send an ACK every quarter of the congestion window (an eighth during slow start),
// but at least every second and at most every 16th packet, and at least every quarter (an eighth during
// slow start) of the smoothed RTT, but not more than 25 ms apart. The reordering threshold equals the
// loss detection packet threshold (section 6.3). During loss recovery the RFC 9000 cadence is requested,
// so loss feedback and delivery rate samples are not delayed.
func DefaultAckFrequencyPolicy(s AckFrequencyState) AckFrequencyRequest {
	if s.SmoothedRTT <= 0 || s.MaxDatagramSize <= 0 {
		return AckFrequencyRequest{}
	}
	div := int64(4)
	if s.InSlowStart {
		div = 8
	}
	inFlightPackets := min(s.CongestionWindow/s.MaxDatagramSize, s.PacketsSentPerRTT)
	packetsPerAck := min(max(inFlightPackets/div, defaultMinPacketsPerAck), defaultMaxPacketsPerAck)
	if s.InRecovery {
		packetsPerAck = defaultMinPacketsPerAck
	}
	if packetsPerAck <= defaultMinPacketsPerAck && s.Current == (AckFrequencyRequest{}) {
		// Nothing to decimate (e.g. a mostly receiving endpoint with a small window): keep the peer's default
		// behavior, and don't spend an ACK_FREQUENCY frame on it.
		return AckFrequencyRequest{}
	}
	delay := min(s.SmoothedRTT/time.Duration(div), defaultMaxRequestedAckDelay)
	req := AckFrequencyRequest{
		AckElicitingThreshold: uint64(packetsPerAck - 1),
		MaxAckDelay:           max(delay, s.PeerMinAckDelay),
		ReorderingThreshold:   ackFrequencyReorderingThreshold,
	}
	// hysteresis: don't send a new frame for changes of less than 25%
	if cur := s.Current; cur.MaxAckDelay > 0 && cur.ReorderingThreshold == req.ReorderingThreshold &&
		withinQuarter(float64(cur.AckElicitingThreshold), float64(req.AckElicitingThreshold)) &&
		withinQuarter(float64(cur.MaxAckDelay), float64(req.MaxAckDelay)) {
		return cur
	}
	return req
}

func withinQuarter(cur, next float64) bool { return next >= cur*0.75 && next <= cur*1.25 }

type congestionInfoer interface {
	CongestionInfo() ackhandler.CongestionInfo
}

// ackFrequencySender holds the state of the ACK_FREQUENCY frames we send.
type ackFrequencySender struct {
	received    bool
	receivedSeq uint64
	nextSeq     uint64
	last        AckFrequencyRequest
	lastSent    monotime.Time

	// evaluation interval, to measure the sending rate
	lastEval        monotime.Time
	lastEvalPackets uint64
}

// ackFrequencyNegotiated says if we may send ACK_FREQUENCY and IMMEDIATE_ACK frames to the peer:
// we enabled the extension, and the peer advertised min_ack_delay.
func (c *Conn) ackFrequencyNegotiated() bool {
	return c.config.EnableAckFrequency && c.handshakeConfirmed && c.peerParams != nil && c.peerParams.MinAckDelay != nil
}

// maybeUpdateAckFrequency asks the policy whether the peer's ACK behavior should change. Called when an ACK arrives.
func (c *Conn) maybeUpdateAckFrequency(now monotime.Time) {
	if !c.ackFrequencyNegotiated() || !c.rttStats.HasMeasurement() {
		return
	}
	srtt := c.rttStats.SmoothedRTT()
	var info ackhandler.CongestionInfo
	ci, hasCongestionInfo := c.sentPacketHandler.(congestionInfoer)
	if hasCongestionInfo {
		info = ci.CongestionInfo()
	}
	packetsSent := info.AckElicitingPacketsSent
	if c.ackFrequency.lastEval.IsZero() {
		c.ackFrequency.lastEval, c.ackFrequency.lastEvalPackets = now, packetsSent
		return
	}
	interval := now.Sub(c.ackFrequency.lastEval)
	if interval < srtt {
		return
	}
	sentPerRTT := int64(float64(packetsSent-c.ackFrequency.lastEvalPackets) * float64(srtt) / float64(interval))
	c.ackFrequency.lastEval, c.ackFrequency.lastEvalPackets = now, packetsSent
	policy := c.config.AckFrequencyPolicy
	if policy == nil {
		policy = DefaultAckFrequencyPolicy
	}
	state := AckFrequencyState{
		SmoothedRTT:     srtt,
		MinRTT:          c.rttStats.MinRTT(),
		MaxDatagramSize: int64(c.maxPacketSize()),
		PeerMinAckDelay: *c.peerParams.MinAckDelay,
		Current:         c.ackFrequency.last,

		PacketsSentPerRTT: sentPerRTT,
	}
	state.CongestionWindow, state.InSlowStart, state.InRecovery = int64(info.CongestionWindow), info.InSlowStart, info.InRecovery
	req := policy(state)
	if req.MaxAckDelay <= 0 {
		return
	}
	req.MaxAckDelay = min(max(req.MaxAckDelay, state.PeerMinAckDelay), maxRequestedAckDelay)
	req.MaxAckDelay = req.MaxAckDelay.Truncate(time.Microsecond)
	if req == c.ackFrequency.last {
		return
	}
	c.sendAckFrequency(req, now)
}

func (c *Conn) sendAckFrequency(req AckFrequencyRequest, now monotime.Time) {
	if c.ackFrequency.nextSeq > quicvarint.Max {
		return
	}
	req.AckElicitingThreshold = min(req.AckElicitingThreshold, quicvarint.Max)
	req.ReorderingThreshold = min(req.ReorderingThreshold, 1<<30)
	c.framer.QueueControlFrame(&wire.AckFrequencyFrame{
		SequenceNumber:        c.ackFrequency.nextSeq,
		AckElicitingThreshold: req.AckElicitingThreshold,
		RequestMaxAckDelay:    req.MaxAckDelay,
		ReorderingThreshold:   protocol.PacketNumber(min(req.ReorderingThreshold, 1<<30)),
	})
	c.ackFrequency.nextSeq++
	c.ackFrequency.last = req
	c.ackFrequency.lastSent = now
	// Loss detection must tolerate the peer's new delay. We never lower the max_ack_delay used for the PTO
	// and for capping ack delays: the draft (section 7) requires the larger of the old and the in-flight value
	// until the frame is acknowledged, and keeping the larger one is the conservative choice afterwards.
	if req.MaxAckDelay > c.rttStats.MaxAckDelay() {
		c.rttStats.SetMaxAckDelay(req.MaxAckDelay)
	}
}

// queueImmediateAckForProbe asks the peer to acknowledge a PTO probe right away (draft section 7).
func (c *Conn) queueImmediateAckForProbe() {
	if c.ackFrequencyNegotiated() {
		c.framer.QueueControlFrame(&wire.ImmediateAckFrame{})
	}
}
