// Package client dials an internal rescue session to a device, with the NATS
// packet relay as last resort. Customers use internal/client.
package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	enginesignal "github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/signal"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescue"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescue/natspath"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescuepolicy"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/path"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/session"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescue/signal"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescuegrant"
)

// DeviceICE is the device's ICE answer from the ew.open reply.
type DeviceICE = signal.ICEInfo

// ICETimeout is how long ICE gets before the NATS fallback (RFC section 6).
const ICETimeout = 15 * time.Second

// Options configures Dial.
type Options struct {
	// DirectOnly forbids TURN and NATS, even when the grant permits them.
	DirectOnly bool
	// OnNATSJWT receives a nonempty rotated JWT after a renewal is accepted.
	OnNATSJWT func(string)
	// CongestionControl selects sender-local bbr (default) or cubic.
	CongestionControl string
	// Key is the client's ephemeral identity; it must match grant.client_pub.
	Key *identity.Keypair
	// Trust verifies the grant (signatures, scope, validity) before dialling
	// (required). Without it a client would run on whatever the signalling
	// path or a hostile API hands it, so Dial refuses a nil store.
	Trust *grant.TrustStore
	// Device, if set, is the device the caller asked for; the grant must be
	// for exactly that device (grant.dev).
	Device string
	// Application optionally pins the signed application to this client.
	Application string
	// Interfaces filters ICE interfaces; nil uses path.DefaultInterfaceFilter.
	Interfaces func(name string) bool
	// IncludeLoopback gathers loopback candidates (tests and same-host demos).
	IncludeLoopback bool
	// ICETimeout overrides the 15 s fallback timer.
	ICETimeout time.Duration
	// ForceNATS skips ICE and uses the NATS packet path directly. It is only
	// valid when grant.paths.nats is set; otherwise Dial returns *ErrNoPath.
	ForceNATS bool
	// OnICE, if set, receives the ICE path right after it is created, for
	// diagnostics and tests (inspect candidates, force a restart, kill the
	// agent).
	OnICE  func(*path.ICEPath)
	Curves []tls.CurveID
	Logger *slog.Logger
	Now    func() time.Time
}

// ErrNoPath is returned when no path could be established.
type ErrNoPath struct{ RelayNotEntitled bool }

func (e *ErrNoPath) Error() string {
	if e.RelayNotEntitled {
		return "edgewire: NO_PATH (relay_not_entitled: direct path failed and relay is not part of this grant)"
	}
	return "edgewire: NO_PATH"
}

// Dial establishes a session. It takes ownership of sig and closes it when
// the session ends (or when Dial fails).
func Dial(ctx context.Context, sg grant.SignedGrant, dev DeviceICE, sig signal.Signaler, opt Options) (session.Session, error) {
	fail := func(err error) (session.Session, error) { _ = sig.Close(); return nil, err }
	g, err := checkGrant(sg, opt)
	if err != nil {
		return fail(err)
	}
	if opt.Key == nil || !opt.Key.Public().Equal(g.ClientPub) {
		return fail(errors.New("edgewire: client key does not match grant client_pub"))
	}

	if opt.DirectOnly && opt.ForceNATS {
		return fail(errors.New("edgewire: DirectOnly conflicts with ForceNATS"))
	}

	if opt.ForceNATS && (!g.Paths.NATS || opt.DirectOnly) {
		return fail(&ErrNoPath{RelayNotEntitled: !g.Paths.Relay})
	}

	// fallback moves a live session from ICE to the NATS packet path: the
	// QUIC connection stays up (its remote address is virtual) and only the
	// PathConn underneath is swapped. It runs when ICE fails mid-session or
	// when the device has already switched and its first pkt frame arrives.
	var natsConn atomic.Pointer[natspath.NATSConn]
	var swp atomic.Pointer[natspath.SwitchConn]
	var icep atomic.Pointer[path.ICEPath]
	fallback := func(reason string) *natspath.NATSConn {
		if n := natsConn.Load(); n != nil {
			return n
		}
		sw, ice := swp.Load(), icep.Load()
		if (!g.Paths.NATS || opt.DirectOnly) || sw == nil || ice == nil {
			return nil
		}
		fresh := natspath.NewNATS(sig)
		if !natsConn.CompareAndSwap(nil, fresh) {
			_ = fresh.Close()
			return natsConn.Load()
		}
		sw.Swap(fresh)
		sw.Notify(path.Event{Type: path.EventDegraded, Info: fresh.Path(), Reason: reason + ": using NATS packet relay"})
		ice.StopICE() // the pump keeps running to deliver pkt frames
		return fresh
	}
	cfg := path.ICEConfig{
		DirectOnly: opt.DirectOnly, Servers: rescue.Servers(g.ICEServers), AllowRelay: g.Paths.Relay && !opt.DirectOnly, Controlling: true,
		InterfaceFilter: opt.Interfaces, IncludeLoopback: opt.IncludeLoopback, Logger: opt.Logger,
	}
	bridge := &signal.ICE{Signaler: sig, Packet: func(f signal.Frame) {
		if n := fallback("peer switched to NATS"); n != nil {
			n.Deliver(f.Pkt)
		}
	}}
	ice, err := path.NewICE(cfg)
	if err != nil {
		return fail(err)
	}
	icep.Store(ice)
	if opt.OnICE != nil {
		opt.OnICE(ice)
	}
	stopPump := func() {}
	if opt.ForceNATS {
		// A relay-only client must never offer ICE. Announcing credentials
		// and candidates and then discarding the agent leaves a window in
		// which the device's checks reach the still-live agent, so the
		// device reaches Connected through a peer that is about to vanish.
		// Its downgrade guard then rejects every relay packet until pion
		// times the dead pair out (about six seconds). Only pump the
		// signaller so pkt frames reach the relay path.
		pctx, cancel := context.WithCancel(context.Background())
		stopPump = cancel
		go func() {
			for {
				if _, err := bridge.Recv(pctx); err != nil {
					return
				}
			}
		}()
	} else if err := ice.Start(ctx, bridge, func() *enginesignal.ICEInfo { v := signal.EngineInfo(dev); return &v }()); err != nil {
		_ = ice.Close()
		return fail(err)
	}
	cleanup := func() { stopPump(); _ = ice.Close(); _ = sig.Close() }

	timeout := opt.ICETimeout
	if timeout == 0 {
		timeout = ICETimeout
	}
	var base path.PathConn = ice
	var waitErr error
	if opt.ForceNATS {
		waitErr = errors.New("edgewire: ICE skipped (ForceNATS)")
	} else {
		waitErr = ice.Wait(ctx, timeout)
	}
	if err := waitErr; err != nil {
		if ctx.Err() != nil {
			cleanup()
			return nil, ctx.Err()
		}
		if !g.Paths.NATS || opt.DirectOnly {
			cleanup()
			return nil, &ErrNoPath{RelayNotEntitled: !g.Paths.Relay}
		}
		ice.StopICE() // pump keeps running to deliver pkt frames
		n := natspath.NewNATS(sig)
		natsConn.Store(n)
		base = n
	}

	if g.Paths.NATS && !opt.DirectOnly && natsConn.Load() == nil {
		sw := natspath.NewSwitch(base, func(e path.Event) {
			if e.Reason == "ice failed" || e.Reason == "ice agent closed" || e.Reason == "ice transport failed" {
				fallback(e.Reason)
			}
		})
		swp.Store(sw)
		sw.WatchICE(ice)
		base = sw
	}
	if opt.DirectOnly && base.Path().Kind != path.Direct {
		cleanup()
		return nil, &ErrNoPath{}
	}
	mc := path.NewMeter(path.NewRate(base, g.Limits.Mbps))
	key, err := rescue.EngineKey(opt.Key)
	if err != nil {
		cleanup()
		return nil, err
	}
	s, err := session.Dial(ctx, session.Config{
		CongestionControl: opt.CongestionControl,
		Key:               key, Policy: rescuepolicy.New(opt.Trust, sg), ALPN: rescue.ALPN, Path: mc, Meter: mc,
		Curves: opt.Curves, Logger: opt.Logger, Now: opt.Now,
		OnClose: []func(){cleanup},
	})
	if err != nil {
		cleanup() // session.Dial closed the path; this stops the pump and signaler
		return nil, err
	}
	return s, nil
}

// checkGrant verifies the grant against the required trust store and the
// caller's expectations about which device and scope it is for.
func checkGrant(sg grant.SignedGrant, opt Options) (*grant.Grant, error) {
	if opt.Trust == nil {
		return nil, errors.New("edgewire: client.Options.Trust is required")
	}
	g, err := rescue.Verify(opt.Trust, sg)
	if err != nil {
		return nil, err
	}
	if opt.Device != "" && g.Dev != opt.Device {
		return nil, fmt.Errorf("%w: grant is for device %q, not the requested %q", grant.ErrInvalid, g.Dev, opt.Device)
	}
	if opt.Application != "" && g.Application != opt.Application {
		return nil, fmt.Errorf("%w: application %q, expected %q", grant.ErrInvalid, g.Application, opt.Application)
	}
	return g, nil
}
