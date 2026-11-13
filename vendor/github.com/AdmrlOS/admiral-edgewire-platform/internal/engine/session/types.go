// Package session runs the EdgeWire protocol over a PathConn: QUIC with an
// ephemeral self-signed TLS identity, hybrid Auth on the control stream,
// target streams and datagram flows.
package session

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/path"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sessionpolicy"
)

// LibVersion is sent in Hello.
const LibVersion = "edgewire-go/0.3.0"

// ErrorCode is the QUIC application error code (RFC section 8).
type ErrorCode uint16

const (
	OK ErrorCode = iota
	GrantInvalid
	GrantExpired
	Revoked
	TargetDenied
	TargetUnreachable
	LimitExceeded
	NoPath
	AuthFailed
	Internal

	// Device-local rejection reasons, used in the ew.open reply (signal.OpenReply.Code).
	Busy        ErrorCode = 10 // device cannot take another session now
	Disabled    ErrorCode = 11 // EdgeWire is disabled on this device
	Unsupported ErrorCode = 12 // device does not support the requested scope/features

	// RelUnsupported (13): the requested reliability class does not fit the
	// service protocol, or is not offered (spec/wire.md section 9.1).
	RelUnsupported ErrorCode = 13

	// Stream-level codes (spec/wire.md section 9.2), used on RESET_STREAM and
	// STOP_SENDING only.
	DeadlineExpired ErrorCode = 0x100
	MessageTooLarge ErrorCode = 0x101
	ServiceClosed   ErrorCode = 0x102
)

var codeNames = [...]string{"OK", "GRANT_INVALID", "GRANT_EXPIRED", "REVOKED", "TARGET_DENIED",
	"TARGET_UNREACHABLE", "LIMIT_EXCEEDED", "NO_PATH", "AUTH_FAILED", "INTERNAL",
	"BUSY", "DISABLED", "UNSUPPORTED", "RELIABILITY_UNSUPPORTED"}

func (c ErrorCode) String() string {
	if int(c) < len(codeNames) {
		return codeNames[c]
	}
	switch c {
	case DeadlineExpired:
		return "DEADLINE_EXPIRED"
	case MessageTooLarge:
		return "MESSAGE_TOO_LARGE"
	case ServiceClosed:
		return "SERVICE_CLOSED"
	}
	return fmt.Sprintf("CODE_%d", uint16(c))
}

// reasonFor is the text sent to the peer in a QUIC close frame. It is fixed
// per code so internal error text (paths, addresses, library errors) never
// leaves the host; the detail goes to the log.
func reasonFor(c ErrorCode) string {
	if c == OK {
		return ""
	}
	return strings.ToLower(c.String())
}

// Error is returned for protocol-level failures.
type Error struct {
	Code   ErrorCode
	Reason string
}

func (e *Error) Error() string {
	if e.Reason == "" {
		return "edgewire: " + e.Code.String()
	}
	return "edgewire: " + e.Code.String() + ": " + e.Reason
}

// EventType enumerates session events (RFC 7.5).
type EventType int

const (
	EventPathChanged EventType = iota
	EventDegraded
	EventGrantRenewed
	EventExpiring // the device asks the client to renew
	EventRevoked
	EventClosed
	EventBudgetUnmet    // a lossy flow cannot meet its budget (Code, Reason)
	EventFirstValidPair // first observed succeeded ICE pair, not nomination
)

// Event is delivered on Session.Events. Slow consumers lose events, except
// that Closed is always delivered last before the channel closes.
type Event struct {
	Type       EventType
	Path       path.Info
	Code       ErrorCode
	Reason     string
	At         time.Time
	Generation uint32
}

// Stats is a point-in-time view.
type Stats struct {
	// DatagramsExpired counts frames discarded by QUIC at packetization.
	DatagramsExpired      uint64
	BandwidthEstimate     int64
	PacingRate            uint64
	DeadlineSubmitted     uint64
	DeadlineAcknowledged  uint64
	DeadlineLostUnknown   uint64
	DeadlineDelivered     uint64
	DeadlineExpired       uint64 // Deprecated aggregate: ExpiredUnsent + Unconfirmed.
	DeadlineExpiredUnsent uint64
	DeadlineUnconfirmed   uint64
	Path                  path.Info
	RTT                   time.Duration
	OpenStreams           int64
	TotalStreams          uint64
	Flows                 int
	// WireTx/WireRx are QUIC packet bytes at the path boundary per path
	// kind. Diagnostics only: never billed (spec/wire.md section 11.1).
	WireTx map[path.Kind]uint64
	WireRx map[path.Kind]uint64
	// AppTx/AppRx are cumulative application payload bytes as metered for
	// billing (Config.Payload); zero when no counter is configured.
	AppTx, AppRx uint64
	// KicksSent/KicksRecv count flow-id-0 datagrams (spec/paths.md section 9).
	KicksSent, KicksRecv uint64
	// UniRefused counts unidirectional streams refused; FlowReports counts
	// flow_stats messages received.
	UniRefused, FlowReports uint64
	PeerLib                 string
	// Peer* are the totals reported by the peer's Stats message.
	PeerAppTx, PeerAppRx, PeerWireTx, PeerWireRx uint64
	DatagramsSent                                uint64
	DatagramsRecv                                uint64

	// PriorityBytes counts payload bytes this side passed to QUIC per
	// priority (streams and flows, plus the control stream as Critical).
	PriorityBytes map[Priority]uint64
	// SchedContended counts scheduler grants made while more than one
	// writer was competing; it stays 0 for a session with a single writer.
	SchedContended uint64
	// DatagramsDropped counts flow datagrams discarded because their
	// priority budget did not come up within 25 ms.
	DatagramsDropped uint64
	// FECFlows is the number of open flows running FEC. FECRecovered
	// counts received datagrams rebuilt from parity, FECLost received
	// datagrams that could not be (given up after the reorder window),
	// FECParitySent parity datagrams sent.
	FECFlows      int
	FECRecovered  uint64
	FECLost       uint64
	FECParitySent uint64
}

// Flow is an unreliable datagram flow bound to a UDP target.
type Flow interface {
	ID() uint64
	Send(p []byte) error
	Recv(ctx context.Context) ([]byte, error)
	Close() error
}

// Session is one authenticated EdgeWire connection.
type Session interface {
	// OpenStream opens a reliable stream to a target (client side).
	// Options: WithPriority.
	OpenStream(ctx context.Context, target string, opts ...StreamOption) (net.Conn, error)
	// AcceptStream returns the next authorised stream (device side). The
	// returned conn is acknowledged on first Read/Write; call Reject to
	// refuse it instead.
	AcceptStream(ctx context.Context) (net.Conn, string, error)
	// OpenFlow binds a datagram flow (client side). Options: WithPriority,
	// WithFEC.
	OpenFlow(ctx context.Context, target string, opts ...FlowOption) (Flow, error)
	AcceptFlow(ctx context.Context) (*FlowRequest, error)
	// RenewGrant sends a renewed grant on the control stream (client side)
	// and waits for the device's verdict.
	RenewGrant(ctx context.Context, sg sessionpolicy.Credential) error
	Ping(ctx context.Context) (time.Duration, error)
	Authorization() sessionpolicy.Authority
	Path() path.Info
	Stats() Stats
	Events() <-chan Event
	// TLS returns the negotiated TLS state (group, ALPN).
	TLS() tls.ConnectionState
	Close(code ErrorCode, reason string) error
	// Revoke notifies the peer then closes with REVOKED (device side).
	Revoke(reason string) error
	// Done is closed when the session has ended.
	Done() <-chan struct{}
}
