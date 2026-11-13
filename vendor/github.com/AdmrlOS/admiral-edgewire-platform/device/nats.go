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
	if err = n.Conn.Flush(); err != nil {
		stop()
		return nil, err
	}
	return stop, nil
}
