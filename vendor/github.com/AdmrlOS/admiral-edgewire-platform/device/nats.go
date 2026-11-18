package device

import (
	"context"
	"errors"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/signal"
	"github.com/nats-io/nats.go"
	"time"
)

// NATS adapts the agent-owned connection. The agent must guard NATS signing
// nonces (bounded base64url only) and arrange reconnect authentication.
type NATS struct{ Conn *nats.Conn }

// ForceReconnect refreshes signalling on T1 without taking connection ownership.
// Construct Conn with reconnect enabled and dynamic JWT authentication.
func (n NATS) ForceReconnect() error {
	if n.Conn == nil {
		return errors.New("device: nil NATS connection")
	}
	return n.Conn.ForceReconnect()
}

func (n NATS) watchReconnect(ctx context.Context, resend func()) {
	changes := n.Conn.StatusChanged(nats.CONNECTED)
	go func() {
		defer n.Conn.RemoveStatusListener(changes)
		for {
			select {
			case <-ctx.Done():
				return
			case _, ok := <-changes:
				if !ok {
					return
				}
				resend()
			}
		}
	}()
}

func (n NATS) Session(dev, sid string) (signal.Signaler, error) {
	return signal.NewNATS(n.Conn, signal.SideDevice, dev, sid)
}
func (n NATS) Listen(dev string, open func(context.Context, []byte) signal.OpenReply, closeSession func(string)) (func(), error) {
	a, err := n.Conn.Subscribe("cmd."+dev+".ew.open", func(m *nats.Msg) {
		// Never block the NATS dispatcher on ICE or resolver work.
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			reply := open(ctx, m.Data)
			if reply.Reason == "replay" {
				return
			}
			raw, err := grant.Marshal(reply)
			if err == nil {
				_ = m.Respond(raw)
			}
		}()
	})
	if err != nil {
		return nil, err
	}
	b, err := n.Conn.Subscribe("cmd."+dev+".ew.close", func(m *nats.Msg) {
		if len(m.Data) <= 64 {
			closeSession(string(m.Data))
		}
	})
	if err != nil {
		_ = a.Unsubscribe()
		return nil, err
	}
	stop := func() { _ = a.Unsubscribe(); _ = b.Unsubscribe() }
	if err = flushIfConnected(n.Conn); err != nil {
		stop()
		return nil, err
	}
	return stop, nil
}

// MaxLANRevokeSize bounds cmd.<dev>.ew.lan.revoke payloads (CBOR
// {"id": tstr} or {"min_nbf": int}, spec/lan.md section 3.4).
const MaxLANRevokeSize = 256

// listenLANRevoke subscribes cmd.<dev>.ew.lan.revoke. Like ew.close it is
// unsigned and only restricts; it is authorised by the agent's NATS account
// permissions on the device's command subjects.
func (n NATS) listenLANRevoke(dev string, revoke func(LANRevocation)) (func(), error) {
	sub, err := n.Conn.Subscribe("cmd."+dev+".ew.lan.revoke", func(m *nats.Msg) {
		if r, ok := DecodeLANRevocation(m.Data); ok {
			revoke(r)
		}
	})
	if err != nil {
		return nil, err
	}
	if err = flushIfConnected(n.Conn); err != nil {
		_ = sub.Unsubscribe()
		return nil, err
	}
	return func() { _ = sub.Unsubscribe() }, nil
}

// DecodeLANRevocation strictly decodes an ew.lan.revoke payload; custom
// transports use it before calling Server.RevokeLAN.
func DecodeLANRevocation(b []byte) (LANRevocation, bool) {
	var r LANRevocation
	if len(b) == 0 || len(b) > MaxLANRevokeSize || grant.UnmarshalStrict(b, &r) != nil || (r.ID == "" && r.MinNBF <= 0) || len(r.ID) > 64 || r.MinNBF < 0 {
		return LANRevocation{}, false
	}
	return r, true
}

// flushIfConnected confirms subscriptions with the server when connected.
// Offline (a device booted without its hub, RetryOnFailedConnect), nats.go
// keeps the subscriptions and sends them on (re)connect, so EdgeWire and LAN
// start without the hub instead of failing on a flush timeout.
func flushIfConnected(nc *nats.Conn) error {
	if !nc.IsConnected() {
		return nil
	}
	return nc.Flush()
}
