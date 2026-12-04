// Package server accepts a customer EdgeWire session on a device: grant
// verification, ICE answer, the QUIC session, service dispatch and payload
// metering. It has no packet relay over signalling (spec/paths.md section 1).
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/observation"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/forward"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/path"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/session"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/signal"
	"github.com/pion/transport/v5"
)

// DefaultAcceptTimeout exceeds the client's 15 s ICE timeout plus the QUIC
// handshake.
const DefaultAcceptTimeout = 45 * time.Second

// Options configures Accept.
type Options struct {
	// CongestionControl selects sender-local bbr (default) or cubic.
	CongestionControl string
	// WindowCeiling bounds aggregate receive credit locally; zero uses signed caps.
	WindowCeiling uint64
	FixedFEC      session.FixedFEC
	LocalRateMbps int
	// Trust verifies the grant (required).
	Trust *grant.TrustStore
	// Key is the device identity; it must match grant.device_pub (required).
	Key *identity.Keypair
	// DeviceID is this device's id; grant.dev must equal it (required,
	// spec/grant.md section 3 rule 9).
	DeviceID string
	// Answer receives the ew.open reply (device ICE credentials and the
	// granted services) once gathered; the caller sends it to the backend. It
	// is called at most once, before Accept blocks for the client. If Accept
	// fails before Answer was called, reply with the error instead.
	Answer func(signal.OpenReply) error
	// Services reports the service protocol for names the caller serves
	// itself (targets == nil). With targets it is derived from them.
	Services func(name string) (protocol string, ok bool)
	// Binding, if set, is closed when the services' lifecycle ends (workload
	// stopped or replaced); the session then ends with REVOKED
	// (spec/wire.md section 9.3). Services is consulted again at every upgrade.
	Binding <-chan struct{}

	Interfaces      func(name string) bool
	IncludeLoopback bool
	// RemoteAddrFilter is passed to path.ICEConfig.RemoteAddrFilter.
	RemoteAddrFilter func(net.IP) bool
	// Net replaces the host network stack (tests drive a virtual network);
	// nil uses the real one.
	Net transport.Net
	// NetChange, if set, replaces the built-in interface poll as the source of
	// trigger T1 (spec/paths.md section 6.1), e.g. an OS notification source.
	NetChange <-chan struct{}
	// OnNetChange runs when trigger T1 fires so the owner can drop and
	// re-establish its signalling connection at once (spec/paths.md section
	// 5). After the signalling connection is back, call ICEPath.Resend (via
	// OnICE) so an unanswered restart is repeated (section 4.1 rule 4).
	OnNetChange func()
	// OnICE, if set, receives the ICE path right after it is created, for
	// diagnostics and tests.
	OnICE         func(*path.ICEPath)
	AcceptTimeout time.Duration
	Curves        []tls.CurveID
	Logger        *slog.Logger
	Now           func() time.Time

	Observe observation.ObserverFactory
}

// CodeFor maps a verification error to the wire error code.
func CodeFor(err error) session.ErrorCode {
	switch {
	case errors.Is(err, grant.ErrExpired):
		return session.GrantExpired
	case errors.Is(err, grant.ErrTargetDenied):
		return session.TargetDenied
	case errors.Is(err, grant.ErrLimitExceeded):
		return session.LimitExceeded
	case errors.Is(err, grant.ErrInvalid), errors.Is(err, grant.ErrUnknown):
		return session.GrantInvalid
	}
	var se *session.Error
	if errors.As(err, &se) {
		return se.Code
	}
	return session.Internal
}

func protocolOf(k forward.Kind) string {
	if k == forward.KindUDP {
		return session.ProtoUDP
	}
	return session.ProtoTCP
}

// Accept verifies the grant, answers ICE, waits for the client, completes
// the Auth exchange and, if targets is non-nil, starts forwarding streams
// and flows to the targets. With targets nil the caller serves
// AcceptStream/AcceptFlow itself (embedding) and supplies Options.Services.
// Only granted targets that the device offers are authorised either way. It
// takes ownership of sig.
func Accept(ctx context.Context, sg grant.SignedGrant, sig signal.Signaler, targets forward.Targets, opt Options) (session.Session, error) {
	fail := func(err error) (session.Session, error) { _ = sig.Close(); return nil, err }
	if opt.Trust == nil || opt.Key == nil || opt.Answer == nil || opt.DeviceID == "" {
		return fail(errors.New("edgewire: server needs Trust, Key, DeviceID and Answer"))
	}
	if v, ok := grant.PeekVersion(sg.Grant); ok && !grant.Supported(v) {
		return fail(&session.Error{Code: session.Unsupported, Reason: fmt.Sprintf("grant version %d", v)})
	}
	g, err := opt.Trust.Verify(sg)
	if err != nil {
		return fail(err)
	}
	if g.Dev != opt.DeviceID { // rule 9
		return fail(&session.Error{Code: session.GrantInvalid, Reason: "grant is for another device"})
	}
	if !opt.Key.Public().Equal(g.DevicePub) {
		return fail(&session.Error{Code: session.GrantInvalid, Reason: "grant device_pub is not this device"})
	}
	services := opt.Services
	if targets != nil {
		if err := targets.Validate(); err != nil {
			return fail(err)
		}
		services = func(n string) (string, bool) {
			t, ok := targets[n]
			return protocolOf(t.Kind), ok
		}
	}
	if services == nil {
		return fail(errors.New("edgewire: server needs targets or Options.Services"))
	}
	var offered []signal.Service
	for _, t := range g.Targets {
		p, ok := services(t)
		if !ok {
			return fail(&session.Error{Code: session.TargetDenied, Reason: fmt.Sprintf("target %q not offered on device", t)})
		}
		offered = append(offered, signal.Service{Name: t, Protocol: p})
	}

	sm := session.NewMachine(nil) // IDLE -> OPENING: the grant is verified
	_ = sm.Move(session.StateOpening)
	ice, err := path.NewICE(path.ICEConfig{
		Servers: g.ICEServers, AllowRelay: g.Paths.Relay, Liveness: g.Liveness,
		InterfaceFilter: opt.Interfaces, IncludeLoopback: opt.IncludeLoopback, Logger: opt.Logger,
		RemoteAddrFilter: opt.RemoteAddrFilter,
		Net:              opt.Net, NetChange: opt.NetChange, OnNetChange: opt.OnNetChange,
	})
	if err != nil {
		return fail(err)
	}
	if opt.OnICE != nil {
		opt.OnICE(ice)
	}
	cleanup := func() { _ = ice.Close(); _ = sig.Close() }
	ice.WaitGathered(ctx, path.GatherWait)
	info, err := ice.Local()
	if err != nil {
		cleanup()
		return nil, err
	}
	if err := opt.Answer(signal.OpenReply{OK: true, ICE: info, Services: offered}); err != nil {
		cleanup()
		return nil, err
	}
	if err := ice.Start(ctx, sig, nil); err != nil {
		cleanup()
		return nil, err
	}

	_ = sm.Move(session.StateICE)
	mc := path.NewMeter(path.NewRate(ice, g.Limits.Mbps))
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
	at := opt.AcceptTimeout
	if at == 0 {
		at = DefaultAcceptTimeout
	}
	onClose := []func(){cleanup}
	s, err := session.Listen(ctx, session.Config{
		CongestionControl: opt.CongestionControl,
		WindowCeiling:     opt.WindowCeiling,
		FixedFEC:          opt.FixedFEC,
		LocalRateMbps:     opt.LocalRateMbps,
		State:             sm, Binding: opt.Binding, Key: opt.Key, Policy: grant.NewSessionPolicy(opt.Trust, sg, services), ALPN: session.ALPNStandard, Path: mc, Meter: mc, Payload: life,
		Services:         services,
		HandshakeTimeout: at, Curves: opt.Curves, Logger: opt.Logger, Now: opt.Now,
		OnClose: onClose,
	})
	if err != nil {
		life.Finish()
		cleanup()
		return nil, err
	}
	if targets != nil {
		life.Go(func() { _ = forward.Serve(life.Context(), s, targets) })
	}
	return observation.Own(s, life), nil
}

// ReplayGuard remembers the sessions a device has opened so that a replayed
// ew.open for the same sid is ignored until that grant's exp passes
// (spec/wire.md section 10). Safe for concurrent use.
type ReplayGuard struct {
	mu   sync.Mutex
	seen map[string]int64 // sid -> exp (unix seconds)
	Now  func() time.Time
}

// First reports whether sid is new (and records it until exp). A repeated sid
// before its recorded exp returns false.
func (r *ReplayGuard) First(sid string, exp int64) bool {
	now := time.Now()
	if r.Now != nil {
		now = r.Now()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen == nil {
		r.seen = map[string]int64{}
	}
	for k, e := range r.seen {
		if e <= now.Unix() {
			delete(r.seen, k)
		}
	}
	if _, dup := r.seen[sid]; dup {
		return false
	}
	r.seen[sid] = exp
	return true
}
