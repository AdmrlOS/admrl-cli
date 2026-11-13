// Package client dials a customer EdgeWire session to a device: grant
// verification, ICE (direct, TURN/UDP, TURNS/TCP) and the QUIC session. There
// is no packet relay over signalling for customers (spec/paths.md section 1).
package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/session"
	"github.com/AdmrlOS/edgewire/internal/signal"
	"github.com/pion/transport/v5"
)

// DeviceICE is the device's ICE answer from the ew.open reply.
type DeviceICE = signal.ICEInfo

// ICETimeout is how long ICE gets before NO_PATH (spec/paths.md section 7.2).
const ICETimeout = 15 * time.Second

// PathPolicy selects which paths a client accepts (spec/paths.md section 3).
type PathPolicy int

const (
	// PathAuto prefers a direct pair and takes whatever becomes valid.
	PathAuto PathPolicy = iota
	// PathDirectOnly fails with NO_PATH if the first selected pair is relayed
	// and ends the session if it becomes relayed later.
	PathDirectOnly
	// PathRelayOnly never uses host or server-reflexive candidates of the
	// device.
	PathRelayOnly
)

// Options configures Dial.
type Options struct {
	// CongestionControl selects sender-local bbr (default) or cubic.
	CongestionControl string
	BulkPolicy        session.BulkPolicy
	BulkShare         float64
	// WindowCeiling bounds aggregate receive credit locally; zero uses signed caps.
	WindowCeiling uint64
	FixedFEC      session.FixedFEC
	LocalRateMbps int
	// Key is the client's ephemeral identity; it must match grant.client_pub.
	Key *identity.Keypair
	// Trust verifies the grant (signatures, scope, validity) before dialling
	// (required). Without it a client would run on whatever the signalling
	// path or a hostile API hands it, so Dial refuses a nil store.
	Trust *grant.TrustStore
	// Device is the device the caller asked for; the grant must be for
	// exactly that device (grant.dev). Org likewise (spec/grant.md section 3
	// rule 8). Both are required.
	Device, Org string
	// PathPolicy selects direct-only, relay-only or auto.
	PathPolicy PathPolicy
	// Interfaces filters ICE interfaces; nil uses path.DefaultInterfaceFilter.
	Interfaces func(name string) bool
	// IncludeLoopback gathers loopback candidates (tests and same-host demos).
	IncludeLoopback bool
	// ICETimeout overrides the 15 s ICE wait.
	ICETimeout time.Duration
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
	// diagnostics and tests (inspect candidates, force a restart, kill the
	// agent).
	OnICE    func(*path.ICEPath)
	Curves   []tls.CurveID
	Logger   *slog.Logger
	Prepared *path.PreparedCandidates // locally gathered sockets, before token/POST
	LocalICE *signal.ICEInfo          // credentials advertised in the session POST
	OnState  func(session.State)      // optional setup phase diagnostics; no secrets
	Now      func() time.Time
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
	sm := session.NewMachine(func(_, to session.State) {
		if opt.OnState != nil {
			opt.OnState(to)
		}
	}) // IDLE -> OPENING: the grant is verified
	_ = sm.Move(session.StateOpening)
	cfg := path.ICEConfig{
		LocalICE: opt.LocalICE,
		Servers:  g.ICEServers, AllowRelay: g.Paths.Relay, Controlling: true,
		RelayOnly: opt.PathPolicy == PathRelayOnly, DirectOnly: opt.PathPolicy == PathDirectOnly, Liveness: g.Liveness,
		InterfaceFilter: opt.Interfaces, IncludeLoopback: opt.IncludeLoopback, Logger: opt.Logger,
		Net: opt.Net, NetChange: opt.NetChange, OnNetChange: opt.OnNetChange,
	}
	ice, err := path.NewICE(cfg)
	if err != nil {
		return fail(err)
	}
	if opt.PathPolicy != PathRelayOnly {
		if err := opt.Prepared.Transfer(ctx, ice); err != nil {
			_ = ice.Close()
			return fail(err)
		}
	}
	if opt.OnICE != nil {
		opt.OnICE(ice)
	}
	if err := ice.Start(ctx, sig, &dev); err != nil {
		_ = ice.Close()
		return fail(err)
	}
	cleanup := func() { _ = ice.Close(); _ = sig.Close() }

	timeout := opt.ICETimeout
	if timeout == 0 {
		timeout = ICETimeout
	}
	if err := ice.WaitValid(ctx, timeout); err != nil {
		cleanup()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &ErrNoPath{RelayNotEntitled: !g.Paths.Relay}
	}
	// Direct only: judge the pair before QUIC starts, so the Auth message
	// never travels over a relay (spec/paths.md section 3).
	if opt.PathPolicy == PathDirectOnly && ice.Path().Kind.Relayed() {
		cleanup()
		return nil, &ErrNoPath{}
	}
	mc := path.NewMeter(path.NewRate(ice, g.Limits.Mbps))
	_ = sm.Move(session.StateICE) // the device answer is in and ICE runs
	s, err := session.Dial(ctx, session.Config{
		CongestionControl: opt.CongestionControl, BulkPolicy: opt.BulkPolicy, BulkShare: opt.BulkShare,
		WindowCeiling: opt.WindowCeiling,
		FixedFEC:      opt.FixedFEC,
		LocalRateMbps: opt.LocalRateMbps,
		State:         sm, Key: opt.Key, Policy: grant.NewSessionPolicy(opt.Trust, sg, nil), ALPN: session.ALPNStandard, Path: mc, Meter: mc,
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
// caller's expectations about which device and organisation it is for.
func checkGrant(sg grant.SignedGrant, opt Options) (*grant.Grant, error) {
	if opt.Trust == nil {
		return nil, errors.New("edgewire: client.Options.Trust is required")
	}
	g, err := opt.Trust.Verify(sg)
	if err != nil {
		return nil, err
	}
	if opt.Device == "" || g.Dev != opt.Device {
		return nil, fmt.Errorf("%w: grant is for device %q, not the requested %q", grant.ErrInvalid, g.Dev, opt.Device)
	}
	if opt.Org == "" || g.Org != opt.Org {
		return nil, fmt.Errorf("%w: grant is for organisation %q, not the requested %q", grant.ErrInvalid, g.Org, opt.Org)
	}
	return g, nil
}
