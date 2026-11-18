package session

import (
	"encoding/binary"
	"errors"
	"io"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/lanauth"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sessionpolicy"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/wirecodec"
)

// Control message types.
const (
	MsgAuth       = "auth"
	MsgHello      = "hello"
	MsgRenew      = "renew"
	MsgFlowOpen   = "flow_open"
	MsgFlowResult = "flow_result"
	MsgFlowClose  = "flow_close"
	MsgPing       = "ping"
	MsgPong       = "pong"
	MsgStats      = "stats"
	MsgNotice     = "notice"
	MsgFlowStats  = "flow_stats"
	// MsgLANAuth is the first control message of a LAN session
	// (ALPN edgewire-lan, spec/lan.md section 4.4); never sent on edgewire.
	MsgLANAuth = "lan_auth"
)

// Notice kinds.
const (
	NoticeRevoked     = "revoked"
	NoticeExpiring    = "expiring"
	NoticeRenewed     = "renewed"
	NoticeRenewDenied = "renew_denied"
	NoticeBudgetUnmet = "budget_unmet"
)

// Stream modes (spec/wire.md section 7.1).
const (
	ModeByteStream    = 0
	ModeMessageStream = 1
)

// Reliability classes of a flow (spec/wire.md section 8.1).
const (
	RelLossy    = "lossy"
	RelDeadline = "deadline"
)

// Hello announces the library version and the optional features (caps).
// caps is empty in this revision (spec/wire.md section 6.2).
type Hello struct {
	LibVersion string   `cbor:"lib_version"`
	Caps       []string `cbor:"caps"`
}

// FlowOpen binds a datagram flow to a target.
type FlowOpen struct {
	FlowID uint64 `cbor:"flow_id"`
	Target string `cbor:"target"`
	Rel    string `cbor:"rel"`
	Prio   uint8  `cbor:"prio,omitempty"` // 0 normal, 1..4 low..critical
	// rel=deadline parameters (reliability.md section 5; phase 2).
	DlMs  uint32 `cbor:"dl_ms,omitempty"`
	DlTr  string `cbor:"dl_tr,omitempty"`
	DlWin uint32 `cbor:"dl_win,omitempty"`
	// rel=lossy budget (reliability.md section 6; phase 2).
	LossPPM uint32   `cbor:"loss_ppm,omitempty"`
	LatMs   uint32   `cbor:"lat_ms,omitempty"`
	OvhPPM  uint32   `cbor:"ovh_ppm,omitempty"`
	FEC     *FECSpec `cbor:"fec,omitempty"`
}

// FlowResult answers FlowOpen.
type FlowResult struct {
	FlowID uint64    `cbor:"flow_id"`
	OK     bool      `cbor:"ok"`
	Code   ErrorCode `cbor:"code"`
	Rel    string    `cbor:"rel,omitempty"` // echoed when the device accepts
	DlTr   string    `cbor:"dl_tr,omitempty"`
	DlWin  uint32    `cbor:"dl_win,omitempty"`
	FEC    *FECSpec  `cbor:"fec,omitempty"` // echoed when the device agreed to FEC
}

// FlowStats is the receiver report of a lossy flow (spec/wire.md section
// 6.6). Phase 1 parses and ignores it.
type FlowStats struct {
	FlowID    uint64 `cbor:"flow_id"`
	WindowMs  uint32 `cbor:"window_ms"`
	Rx        uint64 `cbor:"rx"`
	LostRaw   uint64 `cbor:"lost_raw"`
	LostFinal uint64 `cbor:"lost_final"`
	LossRuns  uint64 `cbor:"loss_runs,omitempty"`
	MaxBurst  uint64 `cbor:"max_burst,omitempty"`
	Observed  uint64 `cbor:"observed,omitempty"` // finalized original source positions
}

// PeerStats is the Stats message body.
type PeerStats struct {
	AppTx   uint64 `cbor:"app_tx"`
	AppRx   uint64 `cbor:"app_rx"`
	WireTx  uint64 `cbor:"wire_tx"`
	WireRx  uint64 `cbor:"wire_rx"`
	Streams uint64 `cbor:"streams"`
}

// Notice is an advisory from the device.
type Notice struct {
	Kind   string    `cbor:"kind"`
	Reason string    `cbor:"reason,omitempty"`
	Rev    uint64    `cbor:"rev,omitempty"`
	Code   ErrorCode `cbor:"code,omitempty"`
	FlowID uint64    `cbor:"flow_id,omitempty"`
}

// Msg is the control-stream envelope; exactly one body field is set.
type Msg struct {
	T          string                    `cbor:"t"`
	Seq        uint64                    `cbor:"seq,omitempty"`
	FlowID     uint64                    `cbor:"flow_id,omitempty"`
	Auth       *identity.Auth            `cbor:"auth,omitempty"`
	Hello      *Hello                    `cbor:"hello,omitempty"`
	Renew      *sessionpolicy.Credential `cbor:"renew,omitempty"`
	FlowOpen   *FlowOpen                 `cbor:"flow_open,omitempty"`
	FlowResult *FlowResult               `cbor:"flow_result,omitempty"`
	FlowStats  *FlowStats                `cbor:"flow_stats,omitempty"`
	Stats      *PeerStats                `cbor:"stats,omitempty"`
	Notice     *Notice                   `cbor:"notice,omitempty"`
	LANAuth    *lanauth.LANAuth          `cbor:"lan_auth,omitempty"`
}

// StreamOpen is the first message on every data stream.
type StreamOpen struct {
	Target string `cbor:"target"`
	Prio   uint8  `cbor:"prio,omitempty"` // 0 normal, 1..4 low..critical
	Mode   uint8  `cbor:"mode,omitempty"` // 0 byte stream, 1 message stream
}

// StreamResult answers StreamOpen; payload bytes follow it.
type StreamResult struct {
	OK   bool      `cbor:"ok"`
	Code ErrorCode `cbor:"code"`
}

const (
	maxCtrlMsg = 256 << 10
	maxOpenMsg = 4 << 10
)

// WriteFrame writes a 4-byte big-endian length followed by CBOR.
func WriteFrame(w io.Writer, v any) error {
	b, err := wirecodec.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > maxCtrlMsg {
		return errors.New("session: frame too large")
	}
	buf := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(buf, uint32(len(b))) // #nosec G115 -- bounded by maxCtrlMsg
	copy(buf[4:], b)
	_, err = w.Write(buf)
	return err
}

// ReadFrame reads one length-prefixed CBOR value, rejecting frames over max.
func ReadFrame(r io.Reader, v any, max int) error {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n == 0 || int64(n) > int64(max) {
		return errors.New("session: bad frame length")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	return wirecodec.Unmarshal(b, v)
}

// putUvarint/uvarint implement the QUIC variable-length integer used for
// datagram flow ids (RFC 9000 section 16).
func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v&0xff))
	case v < 1<<14:
		return append(b, 0x40|byte(v>>8&0x3f), byte(v&0xff))
	case v < 1<<30:
		return append(b, 0x80|byte(v>>24&0x3f), byte(v>>16&0xff), byte(v>>8&0xff), byte(v&0xff))
	default:
		return append(b, 0xc0|byte(v>>56&0x3f), byte(v>>48&0xff), byte(v>>40&0xff), byte(v>>32&0xff), byte(v>>24&0xff), byte(v>>16&0xff), byte(v>>8&0xff), byte(v&0xff))
	}
}

func readVarint(b []byte) (v uint64, n int, err error) {
	if len(b) == 0 {
		return 0, 0, errors.New("short varint")
	}
	n = 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, errors.New("short varint")
	}
	v = uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, n, nil
}

// AppendVarint and ReadVarint are exported for the spec test vectors and for
// other-language ports checking themselves against this implementation.
func AppendVarint(b []byte, v uint64) []byte   { return appendVarint(b, v) }
func ReadVarint(b []byte) (uint64, int, error) { return readVarint(b) }
