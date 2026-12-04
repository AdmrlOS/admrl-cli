// Package device is the platform-only customer device facade. Customer service
// sockets are obtained exclusively from the agent's lifecycle Binding.
package device

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/forward"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/server"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/path"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/session"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/signal"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/observation"
	"github.com/pion/transport/v5"
)

const MaxOpenSize = 64 << 10

// Transport owns command subscriptions, not the agent's underlying connection.
// Listen must install both subscriptions before returning. Callbacks may overlap.
type Transport interface {
	Listen(device string, open func(context.Context, []byte) signal.OpenReply, close func(string)) (stop func(), err error)
	Session(device, sid string) (signal.Signaler, error)
}
type Service = signal.Service
type ResolveRequest struct {
	Application, SID string
	Services         []string
	// LAN marks a LAN session (spec/lan.md section 4.1 rule 7): resolve only
	// LAN-enabled services of the leased workload.
	LAN bool
}
type Resolver func(context.Context, ResolveRequest) (Binding, error)

// Services must be concurrency-safe and reflect the current bound generation.
// Done closes on any removal, protocol change, workload stop or replacement.
// Additions may appear in Services; they still require a signed upgrade.
type Binding interface {
	Services() []Service
	Dial(context.Context, string) (net.Conn, error)
	Done() <-chan struct{}
	Close()
}
type Limits struct{ MaxSessions int }
type Config struct {
	DeviceID          string
	Key               *identity.Keypair
	Trust             *grant.TrustStore
	Signal            Transport
	Resolve           Resolver
	Observe           ObserverFactory
	Limits            Limits
	Logger            *slog.Logger
	CongestionControl string
	LocalRateMbps     int
	WindowCeiling     uint64
	IncludeLoopback   bool
	Interfaces        func(string) bool
	// Net optionally supplies the network stack (nil uses the host).
	Net           transport.Net
	NetChange     <-chan struct{}
	OnNetChange   func()
	AcceptTimeout time.Duration
}
type entry struct {
	cancel  context.CancelFunc
	conn    session.Session
	ice     *path.ICEPath
	started time.Time
	changed time.Time
	changes uint64
	lan     *lanSession // LAN sessions only (lan.go)
}
type Server struct {
	c        Config
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	sessions map[string]*entry
	replay   server.ReplayGuard
	stop     func()
	closed   bool
	wg       sync.WaitGroup
	once     sync.Once
	lan      *lanServer // guarded by mu (lan.go)
}
type SessionInfo struct {
	SID         string
	Grant       grant.Grant
	Diagnostics Diagnostics
}

func Serve(ctx context.Context, c Config) (*Server, error) {
	if c.Key == nil || c.Trust == nil || c.Signal == nil || c.Resolve == nil || c.DeviceID == "" {
		return nil, errors.New("device: identity, trust, signal and resolver required")
	}
	if _, _, err := signal.Subjects(signal.SideDevice, c.DeviceID, "ew_00000000000000000000"); err != nil {
		return nil, err
	}
	if c.Limits.MaxSessions == 0 {
		c.Limits.MaxSessions = 64
	}
	if c.Limits.MaxSessions < 1 {
		return nil, errors.New("device: invalid session cap")
	}
	if c.CongestionControl != "" && c.CongestionControl != "bbr" && c.CongestionControl != "cubic" {
		return nil, errors.New("device: unknown congestion control")
	}
	ctx, cancel := context.WithCancel(ctx)
	s := &Server{c: c, ctx: ctx, cancel: cancel, sessions: map[string]*entry{}}
	stop, err := c.Signal.Listen(c.DeviceID, s.Open, s.Revoke)
	if err != nil {
		cancel()
		return nil, err
	}
	s.stop = stop
	if n, ok := c.Signal.(interface{ watchReconnect(context.Context, func()) }); ok {
		n.watchReconnect(ctx, s.Reconnected)
	}
	go func() { <-ctx.Done(); _ = s.Close() }()
	return s, nil
}
func denied(code session.ErrorCode) signal.OpenReply {
	return signal.OpenReply{Code: uint32(code), Reason: code.String()}
}

// Open validates a command and waits only for the ICE answer, not peer Auth.
// Duplicate opens are ignored (no reply) by transports when Reason is "replay".
func (s *Server) Open(ctx context.Context, raw []byte) signal.OpenReply {
	if len(raw) > MaxOpenSize {
		return denied(session.GrantInvalid)
	}
	var sg grant.SignedGrant
	if err := grant.UnmarshalStrict(raw, &sg); err != nil {
		return denied(session.GrantInvalid)
	}
	if v, ok := grant.PeekVersion(sg.Grant); ok && !grant.Supported(v) {
		return denied(session.Unsupported)
	}
	g, err := s.c.Trust.Verify(sg)
	if err != nil {
		return denied(server.CodeFor(err))
	}
	if g.Dev != s.c.DeviceID || !g.DevicePub.Equal(s.c.Key.Public()) {
		return denied(session.GrantInvalid)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return denied(session.Disabled)
	}
	if _, active := s.sessions[g.SID]; active {
		s.mu.Unlock()
		return signal.OpenReply{Reason: "replay"}
	}
	if !s.replay.First(g.SID, g.EXP) {
		s.mu.Unlock()
		return signal.OpenReply{Reason: "replay"}
	}
	if len(s.sessions) >= s.c.Limits.MaxSessions {
		s.mu.Unlock()
		return denied(session.Busy)
	}
	work, cancel := context.WithCancel(s.ctx)
	e := &entry{cancel: cancel, started: time.Now()}
	s.sessions[g.SID] = e
	s.wg.Add(1)
	s.mu.Unlock()
	replies := make(chan signal.OpenReply, 1)
	go s.accept(work, sg, g, e, replies)
	select {
	case reply := <-replies:
		return reply
	case <-ctx.Done():
		cancel()
		return denied(session.Internal)
	case <-time.After(5 * time.Second):
		cancel()
		return denied(session.NoPath)
	}
}
func (s *Server) accept(ctx context.Context, sg grant.SignedGrant, g *grant.Grant, e *entry, replies chan<- signal.OpenReply) {
	defer s.wg.Done()
	defer func() { e.cancel(); s.mu.Lock(); delete(s.sessions, g.SID); s.mu.Unlock() }()
	b, err := s.c.Resolve(ctx, ResolveRequest{Application: g.Application, SID: g.SID, Services: append([]string(nil), g.Targets...)})
	if err != nil {
		replies <- denied(session.TargetDenied)
		return
	}
	if b == nil {
		replies <- denied(session.TargetDenied)
		return
	}
	defer b.Close()
	services := func(name string) (string, bool) {
		for _, v := range b.Services() {
			if v.Name == name && (v.Protocol == "tcp" || v.Protocol == "udp") {
				return v.Protocol, true
			}
		}
		return "", false
	}
	sig, err := s.c.Signal.Session(g.Dev, g.SID)
	if err != nil {
		replies <- denied(session.Internal)
		return
	}
	answered := false
	conn, err := server.Accept(ctx, sg, sig, nil, server.Options{Trust: s.c.Trust, Key: s.c.Key, DeviceID: s.c.DeviceID, Services: services, Binding: b.Done(), Answer: func(r signal.OpenReply) error { answered = true; replies <- r; return nil }, Observe: s.c.Observe, Logger: s.c.Logger, CongestionControl: s.c.CongestionControl, LocalRateMbps: s.c.LocalRateMbps, WindowCeiling: s.c.WindowCeiling, IncludeLoopback: s.c.IncludeLoopback, Interfaces: s.c.Interfaces, Net: s.c.Net, NetChange: s.c.NetChange, OnNetChange: s.networkChanged, OnICE: func(p *path.ICEPath) { s.mu.Lock(); e.ice = p; s.mu.Unlock() }, AcceptTimeout: s.c.AcceptTimeout})
	if err != nil {
		if !answered {
			replies <- denied(server.CodeFor(err))
		}
		return
	}
	s.mu.Lock()
	e.conn = conn
	s.mu.Unlock()
	go s.events(conn, e)
	life := observation.Get(conn)
	life.Go(func() { s.streams(life.Context(), conn, b, services) })
	life.Go(func() { s.flows(life.Context(), conn, b) })
	defer conn.Close(session.OK, "device finished")
	select {
	case <-ctx.Done():
		_ = conn.Revoke("device closed")
	case <-conn.Done():
	}
	<-conn.Done()
}
func (s *Server) streams(ctx context.Context, c session.Session, b Binding, services func(string) (string, bool)) {
	for {
		stream, name, err := c.AcceptStream(ctx)
		if err != nil {
			return
		}
		protocol, ok := services(name)
		if !ok {
			_ = session.Reject(stream, session.TargetDenied)
			continue
		}
		observation.Get(c).Go(func() {
			forward.ServeStream(ctx, stream, forward.Target{ID: name, Kind: forward.Kind(protocol), Dial: func(ctx context.Context) (net.Conn, error) {
				up, err := b.Dial(ctx, name)
				if err != nil {
					return nil, err
				}
				return observation.Get(c).Track(up)
			}})
		})
	}
}
func (s *Server) flows(ctx context.Context, c session.Session, b Binding) {
	for {
		request, err := c.AcceptFlow(ctx)
		if err != nil {
			return
		}
		observation.Get(c).Go(func() {
			up, err := b.Dial(ctx, request.Target)
			if err != nil {
				_ = request.Reject(session.TargetUnreachable)
				return
			}
			up, err = observation.Get(c).Track(up)
			if err != nil {
				return
			}
			flow, err := request.Accept()
			if err != nil {
				_ = up.Close()
				return
			}
			forward.PipeFlow(ctx, flow, up)
		})
	}
}
func (s *Server) Revoke(sid string) {
	s.mu.Lock()
	for id, e := range s.sessions {
		if sid == "" || sid == id {
			e.cancel()
		}
	}
	s.mu.Unlock()
}
func (s *Server) Sessions() []SessionInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []SessionInfo{}
	for id, e := range s.sessions {
		if e.conn != nil && e.lan == nil {
			out = append(out, SessionInfo{SID: id, Grant: *grant.CurrentGrant(e.conn.Authorization()), Diagnostics: diagnostics(e)})
		}
	}
	return out
}
func (s *Server) Close() error {
	s.once.Do(func() {
		s.StopLAN()
		s.mu.Lock()
		s.closed = true
		s.cancel()
		for _, e := range s.sessions {
			e.cancel()
		}
		s.mu.Unlock()
		if s.stop != nil {
			s.stop()
		}
		s.wg.Wait()
	})
	return nil
}

type PayloadObserver = observation.PayloadObserver
type SessionMeta = observation.SessionMeta
type ObserverFactory = observation.ObserverFactory
