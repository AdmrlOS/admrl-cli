// Package server accepts an internal rescue session on a device (stdio
// targets, NATS packet relay as last resort). Customers use internal/server.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescue"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescue/natspath"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescue/stdio"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescuepolicy"
	"log/slog"
	"net"
	"sync/atomic"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/path"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/session"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/observation"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescue/signal"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescuegrant"
)

// DefaultAcceptTimeout exceeds the client's 15 s ICE timeout plus a NATS
// fallback handshake.
const DefaultAcceptTimeout = 45 * time.Second

// Options configures Accept.
type Options struct {
	// CongestionControl selects sender-local bbr (default) or cubic.
	CongestionControl string
	// Trust verifies the grant (required).
	Trust *grant.TrustStore
	// Application optionally pins this handler to a signed application.
	Application string
	// Key is the device identity; it must match grant.device_pub (required).
	Key *identity.Keypair
	// Answer receives the device's ICE credentials and candidates once
	// gathered; the caller replies to the backend's ew.open request with
	// them. It is called at most once, before Accept blocks for the client.
	// If Accept fails before Answer was called, reply with the error instead.
	Answer func(signal.ICEInfo) error

	Interfaces      func(name string) bool
	IncludeLoopback bool
	// RemoteAddrFilter is passed to path.ICEConfig.RemoteAddrFilter.
	RemoteAddrFilter func(net.IP) bool
	// OnICE, if set, receives the ICE path right after it is created, for
	// diagnostics and tests.
	OnICE         func(*path.ICEPath)
	AcceptTimeout time.Duration
	Curves        []tls.CurveID
	Logger        *slog.Logger
	Now           func() time.Time

	// MaxStdio caps concurrent stdio target processes per session (default
	// stdio.DefaultMaxStdio).
	MaxStdio int

	// PktIgnored, if set, counts pkt frames dropped because ICE was healthy.
	PktIgnored *atomic.Uint64

	Observe observation.ObserverFactory
}

// CodeFor maps a verification error to the wire error code.
func CodeFor(err error) session.ErrorCode {
	switch {
	case errors.Is(err, grant.ErrExpired):
		return session.GrantExpired
	case errors.Is(err, grant.ErrUnsupportedVersion):
		return session.Unsupported
	case errors.Is(err, grant.ErrInvalid), errors.Is(err, grant.ErrUnknown):
		return session.GrantInvalid
	}
	var se *session.Error
	if errors.As(err, &se) {
		return se.Code
	}
	return session.Internal
}

// Accept verifies the grant, answers ICE, waits for the client, completes
// the Auth exchange and, if targets is non-nil, starts forwarding streams
// and flows to the allowlist. With targets nil the caller serves
// AcceptStream/AcceptFlow itself (embedding); only grant.targets are
// authorised then. It takes ownership of sig.
func Accept(ctx context.Context, sg grant.SignedGrant, sig signal.Signaler, targets stdio.Targets, opt Options) (session.Session, error) {
	fail := func(err error) (session.Session, error) { _ = sig.Close(); return nil, err }
	if opt.Trust == nil || opt.Key == nil || opt.Answer == nil {
		return fail(errors.New("edgewire: server needs Trust, Key and Answer"))
	}
	g, err := rescue.Verify(opt.Trust, sg)
	if err != nil {
		return fail(err)
	}
	if opt.Application != "" && g.Application != opt.Application {
		return fail(grant.Bad("application %q, expected %q", g.Application, opt.Application))
	}
	if !opt.Key.Public().Equal(g.DevicePub) {
		return fail(&session.Error{Code: session.GrantInvalid, Reason: "grant device_pub is not this device"})
	}
	for _, t := range g.Targets {
		if targets != nil && !targets.Allow(t) {
			return fail(&session.Error{Code: session.TargetDenied, Reason: fmt.Sprintf("target %q not configured on device", t)})
		}
	}
	if targets != nil {
		if err := targets.Validate(); err != nil {
			return fail(err)
		}
	}
	services := func(id string) (string, bool) {
		if targets != nil && !targets.Allow(id) {
			return "", false
		}
		return session.ProtoStdio, true
	}

	var natsConn atomic.Pointer[natspath.NATSConn]
	// Keep one bounded packet until the local ICE state permits relay. QUIC's
	// next PTO can be later than the handover deadline after early packets
	// were rejected while only the peer knew the direct path had died.
	var pending atomic.Pointer[signal.Frame]
	pktIgnored := opt.PktIgnored
	if pktIgnored == nil {
		pktIgnored = new(atomic.Uint64)
	}
	var sw *natspath.SwitchConn
	var ice *path.ICEPath
	// toNATS switches to the packet relay on the client's first pkt frame,
	// or when this side's own ICE fails or dies.
	toNATS := func(reason string) *natspath.NATSConn {
		if !g.Paths.NATS {
			return nil // packet relay is not part of this grant
		}
		if n := natsConn.Load(); n != nil {
			return n
		}
		fresh := natspath.NewNATS(sig)
		if !natsConn.CompareAndSwap(nil, fresh) {
			_ = fresh.Close()
			return natsConn.Load()
		}
		sw.Swap(fresh)
		sw.Notify(path.Event{Type: path.EventDegraded, Info: fresh.Path(), Reason: reason + ": using NATS packet relay"})
		ice.StopICE()
		return fresh
	}
	cfg := path.ICEConfig{
		Servers: rescue.Servers(g.ICEServers), AllowRelay: g.Paths.Relay,
		InterfaceFilter: opt.Interfaces, IncludeLoopback: opt.IncludeLoopback, Logger: opt.Logger,
		RemoteAddrFilter: opt.RemoteAddrFilter,
	}
	bridge := &signal.ICE{Signaler: sig, Packet: func(f signal.Frame) {
		// A pkt frame is unauthenticated until QUIC decrypts it, and
		// the first one forces the whole session onto the relay path.
		// Anyone who can publish on the session's signalling subject
		// could otherwise downgrade a healthy direct session, so only
		// honour it once our own ICE is not connected (never connected,
		// Disconnected or Failed), or the switch already happened.
		if natsConn.Load() == nil && ice.Connected() {
			if g.Paths.NATS && len(f.Pkt) <= 65535 && pending.Load() == nil {
				copyFrame := signal.Frame{T: signal.TPkt, Pkt: append([]byte(nil), f.Pkt...)}
				pending.CompareAndSwap(nil, &copyFrame)
			}
			if n := pktIgnored.Add(1); n == 1 && opt.Logger != nil {
				opt.Logger.Warn("ignoring pkt frame while ICE is connected")
			}
			return
		}
		if n := toNATS("peer switched to NATS"); n != nil {
			n.Deliver(f.Pkt)
		}
	}}
	ice, err = path.NewICE(cfg)
	if err != nil {
		return fail(err)
	}
	if opt.OnICE != nil {
		opt.OnICE(ice)
	}
	sw = natspath.NewSwitch(ice, func(e path.Event) {
		if e.Reason == "ice failed" || e.Reason == "ice agent closed" || e.Reason == "ice transport failed" {
			toNATS(e.Reason)
		}
	})
	sw.WatchICE(ice)
	watchCtx, stopWatch := context.WithCancel(context.Background())
	cleanup := func() { stopWatch(); _ = sw.Close(); _ = ice.Close(); _ = sig.Close() }
	ice.WaitGathered(ctx, path.GatherWait)
	info, err := ice.Local()
	if err != nil {
		cleanup()
		return nil, err
	}
	if err := opt.Answer(signal.PrivateInfo(info)); err != nil {
		cleanup()
		return nil, err
	}
	if err := ice.Start(ctx, bridge, nil); err != nil {
		cleanup()
		return nil, err
	}

	if g.Paths.NATS {
		go func() {
			tick := time.NewTicker(50 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-watchCtx.Done():
					return
				case <-tick.C:
					if natsConn.Load() != nil {
						return
					}
					if !ice.Connected() {
						if f := pending.Swap(nil); f != nil {
							if n := toNATS("pending peer packet after ICE disconnect"); n != nil {
								n.Deliver(f.Pkt)
							}
							return
						}
					}
				}
			}
		}()
	}

	mc := path.NewMeter(path.NewRate(sw, g.Limits.Mbps))
	var observer observation.PayloadObserver
	var finish func()
	if opt.Observe != nil {
		observer, finish, err = opt.Observe(observation.SessionMeta{SID: g.SID, Org: g.Org, Dev: g.Dev, Application: g.Application})
		if err != nil {
			cleanup()
			return nil, err
		}
	}
	life := observation.New(context.Background(), observer, finish)
	key, err := rescue.EngineKey(opt.Key)
	if err != nil {
		cleanup()
		return nil, err
	}
	at := opt.AcceptTimeout
	if at == 0 {
		at = DefaultAcceptTimeout
	}
	onClose := []func(){cleanup}
	s, err := session.Listen(ctx, session.Config{
		CongestionControl: opt.CongestionControl,
		Key:               key, Policy: rescuepolicy.New(opt.Trust, sg), ALPN: rescue.ALPN,
		Path: mc, Meter: mc, Payload: life, Services: services,
		HandshakeTimeout: at, Curves: opt.Curves, Logger: opt.Logger, Now: opt.Now,
		OnClose: onClose,
	})
	if err != nil {
		life.Finish()
		cleanup()
		return nil, err
	}
	if targets != nil {
		life.Go(func() { _ = stdio.Serve(life.Context(), s, targets, stdio.Options{MaxStdio: opt.MaxStdio}) })
	}
	return observation.Own(s, life), nil
}
