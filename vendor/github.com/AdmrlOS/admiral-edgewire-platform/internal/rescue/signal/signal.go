// Package signal carries ICE signalling and NATS packet-relay frames between
// the two peers of a session.
package signal

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sync"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescuegrant"
	"github.com/nats-io/nats.go"
)

// Frame types (RFC section 5).
const (
	TCand    = "cand"    // one trickled ICE candidate
	TRestart = "restart" // new ICE credentials for generation G
	TPkt     = "pkt"     // one QUIC packet (NATS path)
	TEOF     = "eof"     // end of candidates for generation G
)

// Frame is the CBOR message on c2s/s2c. Maps only gain keys.
type Frame struct {
	T     string `cbor:"t"`
	G     uint32 `cbor:"g,omitempty"` // ICE generation
	Cand  string `cbor:"cand,omitempty"`
	Ufrag string `cbor:"ufrag,omitempty"`
	Pwd   string `cbor:"pwd,omitempty"`
	Pkt   []byte `cbor:"pkt,omitempty"`
}

// ICEInfo is the credentials and candidates one side advertises. The device's
// copy is returned to the backend in the ew.open reply (DeviceICE).
type ICEInfo struct {
	Ufrag      string   `cbor:"ufrag" json:"ufrag"`
	Pwd        string   `cbor:"pwd" json:"pwd"`
	Candidates []string `cbor:"candidates" json:"candidates"`
}

// OpenReply is the single definition of the device's reply to
// cmd.<dev>.ew.open (the request body is the CBOR SignedGrant). Code is a
// session.ErrorCode value (0 when OK; Busy, Disabled and Unsupported are the
// device-local reasons); it is a plain uint32 because signal must not import
// session. ICE is only meaningful when OK.
type OpenReply struct {
	OK     bool    `cbor:"ok" json:"ok"`
	Code   uint32  `cbor:"code" json:"code"`
	Reason string  `cbor:"reason" json:"reason"`
	ICE    ICEInfo `cbor:"ice" json:"ice"`
	// Services is the device's current set restricted to the granted
	// targets (spec/wire.md section 10); informative for the client.
	Services []Service `cbor:"services,omitempty" json:"services,omitempty"`
}

// Service is a device service and its protocol (tcp or udp).
type Service struct {
	Name     string `cbor:"name" json:"name"`
	Protocol string `cbor:"protocol" json:"protocol"`
}

// Signaler is one peer's end of the session signalling channel.
type Signaler interface {
	// Send must not block on a slow peer for long; pkt frames may be dropped.
	Send(ctx context.Context, f Frame) error
	// Recv blocks for the next frame, in send order.
	Recv(ctx context.Context) (Frame, error)
	Close() error
}

// sidRe is the subject-safe session id shape: the customer prefix and the
// internal rescue prefixes share the signalling subjects.
//
// Every prefix in the rescue binding table must be listed here: a session the
// backend mints with an unlisted prefix is accepted by the device's grant
// check and then refused as "signalling unavailable" when it opens its
// signalling subjects.
var sidRe = regexp.MustCompile(`^(ew|ssh|wx|wd|dv|wf)_[0-9a-f]{20}$`)

// ErrClosed is returned after Close.
var ErrClosed = errors.New("signal: closed")

// Side selects which of c2s/s2c a NATS signaler publishes on.
type Side int

const (
	SideClient Side = iota
	SideDevice
)

// Subjects returns the publish and subscribe subjects for a side.
func Subjects(side Side, dev, sid string) (pub, sub string, err error) {
	if !sidRe.MatchString(sid) {
		return "", "", errors.New("signal: bad sid")
	}
	if !validToken(dev) {
		return "", "", errors.New("signal: bad device id")
	}
	c2s := fmt.Sprintf("cmd.%s.ew.%s.c2s", dev, sid)
	s2c := fmt.Sprintf("edge.%s.ew.%s.s2c", dev, sid)
	if side == SideClient {
		return c2s, s2c, nil
	}
	return s2c, c2s, nil
}

func validToken(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// NATS is a Signaler over core NATS subjects.
type NATS struct {
	nc       *nats.Conn
	pub      string
	sub      *nats.Subscription
	ch       chan *nats.Msg
	closeOne sync.Once
	done     chan struct{}
}

// NewNATS subscribes immediately so no frame sent after it returns is lost.
func NewNATS(nc *nats.Conn, side Side, dev, sid string) (*NATS, error) {
	pub, sub, err := Subjects(side, dev, sid)
	if err != nil {
		return nil, err
	}
	n := &NATS{nc: nc, pub: pub, ch: make(chan *nats.Msg, 4096), done: make(chan struct{})}
	n.sub, err = nc.Subscribe(sub, func(m *nats.Msg) {
		select {
		case n.ch <- m:
		default: // consumer too slow: drop, packet relay tolerates loss
		}
	})
	if err != nil {
		return nil, err
	}
	// Packet relay bursts; the default 512 KiB pending limit would drop early.
	if err := n.sub.SetPendingLimits(8192, 16<<20); err != nil {
		_ = n.sub.Unsubscribe()
		return nil, err
	}
	if err := nc.Flush(); err != nil {
		_ = n.sub.Unsubscribe()
		return nil, err
	}
	return n, nil
}

func (n *NATS) Send(ctx context.Context, f Frame) error {
	select {
	case <-n.done:
		return ErrClosed
	default:
	}
	b, err := grant.Marshal(f)
	if err != nil {
		return err
	}
	return n.nc.Publish(n.pub, b)
}

func (n *NATS) Recv(ctx context.Context) (Frame, error) {
	for {
		select {
		case <-ctx.Done():
			return Frame{}, ctx.Err()
		case <-n.done:
			return Frame{}, ErrClosed
		case m := <-n.ch:
			var f Frame
			if err := grant.Unmarshal(m.Data, &f); err != nil || f.T == "" {
				continue // garbage on the subject must not kill the session
			}
			return f, nil
		}
	}
}

func (n *NATS) Close() error {
	n.closeOne.Do(func() { close(n.done); _ = n.sub.Unsubscribe() })
	return nil
}

// NewMemPair returns two connected in-memory signalers (client, device) for
// tests and in-process embedding. Each direction buffers 4096 frames and
// drops when full, like a congested NATS subscription.
func NewMemPair() (client, device Signaler) {
	a, b := make(chan Frame, 4096), make(chan Frame, 4096)
	return &mem{in: b, out: a, done: make(chan struct{})}, &mem{in: a, out: b, done: make(chan struct{})}
}

type mem struct {
	in, out  chan Frame
	done     chan struct{}
	closeOne sync.Once
}

func (m *mem) Send(ctx context.Context, f Frame) error {
	select {
	case <-m.done:
		return ErrClosed
	default:
	}
	f.Pkt = append([]byte(nil), f.Pkt...)
	select {
	case m.out <- f:
	default:
	}
	return nil
}

func (m *mem) Recv(ctx context.Context) (Frame, error) {
	select {
	case f := <-m.in:
		return f, nil
	case <-ctx.Done():
		return Frame{}, ctx.Err()
	case <-m.done:
		return Frame{}, ErrClosed
	}
}

func (m *mem) Close() error { m.closeOne.Do(func() { close(m.done) }); return nil }
