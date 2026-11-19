package session

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/accounting"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/cc"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/path"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sessionpolicy"
	"github.com/AdmrlOS/quic-go"
)

// Config is everything needed to run one session over an established path.
type Config struct {
	initial           sessionpolicy.Snapshot
	lossyTrace        func(stage string, body []byte, at time.Time) // local test observer; set before Dial/Listen
	deadlineTrace     func(stage string, body []byte, at time.Time) // local test observer; set before Dial/Listen
	controllerFactory quic.CongestionControlFactory                 // internal conformance harness override
	// CongestionControl selects sender-local bbr (default) or cubic; never signed.
	CongestionControl string
	BulkPolicy        BulkPolicy
	BulkShare         float64
	// WindowCeiling bounds aggregate receive credit locally; zero uses signed caps.
	WindowCeiling uint64
	FixedFEC      FixedFEC
	LocalRateMbps int
	estimate      *cc.Estimate
	Key           *identity.Keypair // this side's identity; must match the grant
	Policy        sessionpolicy.Authority
	// ALPN is the application protocol to offer or require (ALPNStandard
	// for customer sessions). Required: nothing is negotiated down.
	ALPN string
	// AuthMode selects the exchange after the handshake; the zero value is
	// the grant Auth of spec/wire.md section 6.3, unchanged. AuthLAN needs
	// LAN (client) and ALPNLAN; devices serve LAN through ListenLAN.
	AuthMode AuthMode
	LAN      *LANClient
	// State, if set, is the machine the caller has already advanced to ICE
	// (spec/wire.md section 4); otherwise the Conn runs its own.
	State *Machine
	// Binding (device), if set, is closed when the service binding ends; the
	// session is then revoked (spec/wire.md section 9.3).
	Binding <-chan struct{}
	// Path is the packet transport. The session owns it and closes it.
	Path path.PathConn
	// Meter, if set, supplies QUIC packet counts for Stats (diagnostics,
	// never billed).
	Meter *path.MeterConn
	// Payload, if set, is the application payload counter that the stream
	// and flow layer feeds (spec/wire.md section 11); its totals go into the
	// stats message and Stats.
	Payload accounting.Payload

	// Device side only.
	// Services reports the protocol ("tcp", "udp") of a service offered by
	// the current binding; ok=false denies. Nil denies everything. The
	// session additionally requires the target to be in the last accepted
	// grant.
	Services func(target string) (protocol string, ok bool)

	Curves           []tls.CurveID // default DefaultClientCurves / DefaultServerCurves
	HandshakeTimeout time.Duration // default 15s
	Now              func() time.Time
	Logger           *slog.Logger
	// OnClose runs once after the connection is gone (stop meters, close
	// signaler, ICE agents).
	OnClose []func()
	// StatsInterval is the period of the stats message (default 30 s,
	// spec/wire.md section 6.5).
	StatsInterval time.Duration
}

// Conn implements Session.
type Conn struct {
	dlQueue         deadlineSendQueue
	dlExpired       atomic.Uint64
	dlExpiredUnsent atomic.Uint64
	dlUnconfirmed   atomic.Uint64
	dlSubmitted     atomic.Uint64
	dlAcknowledged  atomic.Uint64
	dlUnknown       atomic.Uint64
	dlDelivered     atomic.Uint64
	uniRefused      atomic.Uint64 // unidirectional streams refused (wire.md 7.4)
	flowReports     atomic.Uint64 // flow_stats messages received
	sm              *Machine
	cfg             Config
	role            identity.Role
	q               *quic.Conn
	tr              *quic.Transport
	ctrl            *quic.Stream
	wmu             sync.Mutex // serialises control-stream writes
	ctrlWriteErr    error      // wmu: a failed frame permanently poisons this stream
	log             *slog.Logger
	params          sessionpolicy.Params

	gmu sync.RWMutex
	g   *sessionpolicy.Snapshot
	gch chan struct{} // closed and replaced when the grant is renewed

	// renewMu makes the device answer renew messages one at a time.
	// renewGate serializes the complete client transaction; pending survives cancellation.
	renewGate    chan struct{}
	renewPending uint64
	renewMu      sync.Mutex

	// streams registers the device-side streams so a shrink can abort the
	// ones bound to removed services.
	smu     sync.Mutex
	streams map[*Stream]struct{}
	lastGen atomic.Uint32 // newest path generation a kick was sent for

	events  chan Event
	emu     sync.Mutex
	evClose bool

	done     chan struct{}
	closeOne sync.Once
	closeErr error
	terminal Error

	accepted chan *Stream
	flowReqs chan *FlowRequest

	fmu     sync.Mutex
	flows   map[uint64]*flow
	waiters map[uint64]chan FlowResult // client: pending FlowOpen
	// device: flow ids handed to the application but not yet answered
	pendingFlows map[uint64]struct{}
	nextID       atomic.Uint64
	pings        map[uint64]chan struct{}
	pingSeq      uint64
	renewCh      chan Notice

	open          atomic.Int64
	revokedSeen   atomic.Bool
	ctrlDropped   atomic.Uint64 // inbound control messages dropped by the rate cap
	total         atomic.Uint64
	dgSent        atomic.Uint64
	dgRecv        atomic.Uint64
	kicksSent     atomic.Uint64
	kicksRecv     atomic.Uint64
	fecRecov      atomic.Uint64
	fecLost       atomic.Uint64
	fecParity     atomic.Uint64
	fecFlows      atomic.Int64
	sched         *sched
	ctrlEnt       schedEntry
	peerLib       atomic.Value // string
	peerStats     atomic.Value // PeerStats
	authenticated atomic.Bool
	tlsState      tls.ConnectionState
}

func (c *Config) qconfig(p sessionpolicy.Params) *quic.Config {
	// spec/wire.md section 2.2: QUIC handshake timeout 10 s. A shorter
	// HandshakeTimeout (tests) wins; the device's longer accept wait is a
	// separate context (handshakeCtx), not the QUIC timer.
	hs := c.HandshakeTimeout
	if hs == 0 || hs > 10*time.Second {
		hs = 10 * time.Second
	}
	if c.WindowCeiling > 0 {
		p.ConnWindowMax = min(p.ConnWindowMax, c.WindowCeiling)
		p.StreamWindowMax = min(p.StreamWindowMax, p.ConnWindowMax)
		p.StreamWindowInit = min(p.StreamWindowInit, p.StreamWindowMax)
	}
	connInit := p.StreamWindowInit * 4
	if connInit > p.ConnWindowMax {
		connInit = p.ConnWindowMax
	}
	var factory quic.CongestionControlFactory
	if c.CongestionControl != "cubic" {
		if c.estimate == nil {
			c.estimate = new(cc.Estimate)
		}
		factory = c.estimate.Factory
	}
	if c.controllerFactory != nil {
		factory = c.controllerFactory
	}
	var initialRTT time.Duration
	if source, ok := c.Path.(interface{ InitialRTT() time.Duration }); ok {
		if rtt := source.InitialRTT(); rtt > 0 {
			initialRTT = min(2*time.Second, max(time.Millisecond, rtt))
		}
	}
	return &quic.Config{
		EnableAckFrequency:             true,
		InitialRTT:                     initialRTT,
		MaxStreamGaps:                  int(min(uint64(16384), max(uint64(1000), p.StreamWindowMax/1200))),
		CongestionControl:              factory,
		HandshakeIdleTimeout:           hs,
		MaxIdleTimeout:                 p.MaxIdleTimeout,
		KeepAlivePeriod:                p.KeepAlive,
		InitialStreamReceiveWindow:     p.StreamWindowInit,
		MaxStreamReceiveWindow:         p.StreamWindowMax,
		InitialConnectionReceiveWindow: connInit,
		MaxConnectionReceiveWindow:     p.ConnWindowMax,
		MaxIncomingStreams:             p.MaxIncomingStreams + 1, // +1: the control stream is a bidirectional stream too
		MaxIncomingUniStreams:          p.MaxIncomingStreams,
		EnableDatagrams:                true,
		Tracer:                         factorConnectionTracer,
		InitialPacketSize:              1200,
		DisablePathMTUDiscovery:        false,
	}
}

func (c *Config) validateCongestionControl() error {
	if c.BulkPolicy > BulkFirst || !(c.BulkShare >= 0 && c.BulkShare <= 1) {
		return errors.New("session: invalid bulk policy/share")
	}
	if c.LocalRateMbps < 0 || (c.LocalRateMbps > 0 && c.Policy != nil && policyRate(c.Policy) > 0 && c.LocalRateMbps > policyRate(c.Policy)) {
		return fmt.Errorf("session: local rate cap must be nonnegative and no higher than signed limit")
	}
	f := c.FixedFEC
	if f != (FixedFEC{}) && (f.K < 2 || f.K > 64 || f.M < 1 || f.M > 64) {
		return fmt.Errorf("session: invalid fixed FEC")
	}
	if c.WindowCeiling > 0 && c.WindowCeiling < 16<<10 {
		return errors.New("session: window ceiling must be at least 16 KiB")
	}
	switch c.CongestionControl {
	case "", "bbr", "cubic":
		return nil
	}
	return fmt.Errorf("session: unsupported congestion control %q", c.CongestionControl)
}

func newConn(cfg Config, role identity.Role) (*Conn, error) {
	if err := cfg.validateCongestionControl(); err != nil {
		return nil, err
	}
	if cfg.CongestionControl != "cubic" {
		cfg.estimate = new(cc.Estimate)
	}
	if cfg.Key == nil || cfg.Policy == nil || cfg.Path == nil || cfg.ALPN == "" {
		return nil, errors.New("session: key, grant, path and alpn are required")
	}
	// ALPNLAN is LAN Auth only and ALPNStandard grant Auth only; an
	// internal LAN application runs LAN Auth on its own ALPN with its own
	// exchange (LANClient.Exchange, LANServeConfig.Exchange).
	if cfg.AuthMode > AuthLAN || (cfg.ALPN == ALPNLAN && cfg.AuthMode != AuthLAN) || (cfg.AuthMode == AuthLAN && cfg.ALPN == ALPNStandard) {
		return nil, errors.New("session: auth mode and alpn do not match")
	}
	g, err := cfg.Policy.Initial()
	if err != nil {
		return nil, &Error{GrantInvalid, err.Error()}
	}
	want := g.ClientPub
	if role == identity.RoleDevice {
		want = g.DevicePub
	}
	if !cfg.Key.Public().Equal(want) {
		return nil, &Error{GrantInvalid, "local key does not match grant " + string(role) + "_pub"}
	}
	if factorTracing && cfg.lossyTrace == nil {
		cfg.lossyTrace = factorLossyTrace
	}
	cfg.initial = g
	p := g.Params
	cfg.Path = path.NewSendRate(cfg.Path, cfg.LocalRateMbps)
	lg := cfg.Logger
	if lg == nil {
		lg = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	c := &Conn{cfg: cfg, role: role, log: lg.With("sid", g.SID, "role", string(role)), params: p, g: &g,
		gch: make(chan struct{}), events: make(chan Event, 64), done: make(chan struct{}),
		accepted: make(chan *Stream, 64), flowReqs: make(chan *FlowRequest, 16),
		flows: map[uint64]*flow{}, pendingFlows: map[uint64]struct{}{}, waiters: map[uint64]chan FlowResult{}, pings: map[uint64]chan struct{}{},
		renewGate: make(chan struct{}, 1), renewCh: make(chan Notice, 1), streams: map[*Stream]struct{}{}}
	if cfg.estimate != nil {
		c.dlQueue.bandwidth = cfg.estimate
	}
	c.sm = cfg.State
	if c.sm == nil {
		c.sm = NewMachine(nil)
		_ = c.sm.Move(StateOpening)
		_ = c.sm.Move(StateICE)
	}
	c.sched = newSched(c.done)
	c.sched.bulkPolicy, c.sched.bulkShare = cfg.BulkPolicy, cfg.BulkShare
	c.sched.perfLatencyMode()
	if cfg.estimate != nil {
		c.sched.bandwidth = cfg.estimate
	}
	c.ctrlEnt = schedEntry{w: Critical.Weight(), control: true}
	c.peerLib.Store("")
	c.peerStats.Store(PeerStats{})
	return c, nil
}

// Dial runs the client side: QUIC dial, control stream, Auth exchange.
func Dial(ctx context.Context, cfg Config) (*Conn, error) {
	c, err := newConn(cfg, identity.RoleClient)
	if err != nil {
		if cfg.Path != nil {
			_ = cfg.Path.Close()
		}
		return nil, err
	}
	tc, rec, err := newTLS(false, cfg.ALPN, cfg.Curves)
	if err != nil {
		c.abort()
		return nil, err
	}
	_ = c.sm.Move(StateHandshake)
	c.tr = &quic.Transport{Conn: path.QUICPacketConn(c.cfg.Path)}
	q, err := c.tr.Dial(ctx, path.RemoteOf(c.cfg.Path), tc, c.cfg.qconfig(c.params))
	if err != nil {
		c.abort()
		return nil, fmt.Errorf("session: quic dial: %w", err)
	}
	c.q = q
	_ = c.sm.Move(StateAuth) // TLS completed
	hctx, cancel := c.handshakeCtx(ctx)
	defer cancel()
	if c.ctrl, err = q.OpenStreamSync(hctx); err != nil {
		c.fail(Internal, err)
		return nil, err
	}
	auth := c.authenticate
	if c.cfg.AuthMode == AuthLAN {
		auth = func(ctx context.Context, q *quic.Conn, ctrl *quic.Stream, rec *spkiRec, _ bool) (tls.ConnectionState, error) {
			return c.lanClientAuth(ctx, q, ctrl, rec)
		}
	}
	if c.tlsState, err = auth(hctx, q, c.ctrl, rec, true); err != nil {
		c.failAuth(err)
		return nil, err
	}
	c.start()
	return c, nil
}

// maxPreAuth bounds the QUIC connections the device holds open while waiting
// for their Auth message. Extras are refused immediately.
const maxPreAuth = 8

// Listen runs the device side: accept QUIC connections, read each one's Auth
// from its control stream, and keep the first that authenticates. A connection
// that fails Auth is dropped on its own and does not end the session attempt:
// anyone who can reach the nominated address could otherwise kill the session
// with one bogus handshake before the real client got in. The listener closes
// once a client has authenticated; the HandshakeTimeout bounds the whole wait.
func Listen(ctx context.Context, cfg Config) (*Conn, error) {
	if cfg.AuthMode != AuthGrant {
		if cfg.Path != nil {
			_ = cfg.Path.Close()
		}
		return nil, errors.New("session: LAN sessions are served by ListenLAN")
	}
	c, err := newConn(cfg, identity.RoleDevice)
	if err != nil {
		if cfg.Path != nil {
			_ = cfg.Path.Close()
		}
		return nil, err
	}
	tc, rec, err := newTLS(true, cfg.ALPN, cfg.Curves)
	if err != nil {
		c.abort()
		return nil, err
	}
	_ = c.sm.Move(StateHandshake)
	hctx, cancel := c.handshakeCtx(ctx)
	defer cancel()
	c.tr = &quic.Transport{Conn: path.QUICPacketConnContext(hctx, c.cfg.Path)}
	ln, err := c.tr.Listen(tc, c.cfg.qconfig(c.params))
	if err != nil {
		c.abort()
		return nil, err
	}
	type won struct {
		q    *quic.Conn
		ctrl *quic.Stream
		tls  tls.ConnectionState
	}
	winner := make(chan won, 1)
	var (
		pmu         sync.Mutex
		pending     = map[*quic.Conn]struct{}{}
		closed      bool
		lastAuthErr error // reported if no client ever authenticates
	)
	drop := func(q *quic.Conn) {
		_ = q.CloseWithError(quic.ApplicationErrorCode(AuthFailed), reasonFor(AuthFailed))
		pmu.Lock()
		delete(pending, q)
		pmu.Unlock()
	}
	candidate := func(q *quic.Conn) {
		ctrl, err := q.AcceptStream(hctx)
		var st tls.ConnectionState
		if err == nil {
			st, err = c.authenticate(hctx, q, ctrl, rec, false)
		}
		if err != nil {
			c.log.Warn("dropping unauthenticated connection", "err", err)
			pmu.Lock()
			lastAuthErr = err
			pmu.Unlock()
			drop(q)
			return
		}
		pmu.Lock()
		delete(pending, q)
		if !closed {
			select {
			case winner <- won{q, ctrl, st}:
				pmu.Unlock()
				return
			default: // a concurrent candidate already won
			}
		}
		pmu.Unlock()
		_ = q.CloseWithError(quic.ApplicationErrorCode(Busy), reasonFor(Busy))
	}
	go func() {
		for {
			q, err := ln.Accept(hctx)
			if err != nil {
				return
			}
			pmu.Lock()
			if closed || len(pending) >= maxPreAuth {
				pmu.Unlock()
				_ = q.CloseWithError(quic.ApplicationErrorCode(Busy), reasonFor(Busy))
				continue
			}
			pending[q] = struct{}{}
			pmu.Unlock()
			go candidate(q)
		}
	}()
	var w won
	select {
	case w = <-winner:
	case <-hctx.Done():
		err = fmt.Errorf("session: quic accept: %w", context.Cause(hctx))
		pmu.Lock()
		if lastAuthErr != nil {
			err = lastAuthErr // the useful answer: something connected and failed Auth
		}
		pmu.Unlock()
	}
	pmu.Lock()
	closed = true
	for q := range pending {
		_ = q.CloseWithError(quic.ApplicationErrorCode(AuthFailed), reasonFor(AuthFailed))
	}
	pmu.Unlock()
	_ = ln.Close() // one session per Accept: later dials from the same peer are refused
	if err != nil {
		select { // a candidate that won just as the wait ended
		case w := <-winner:
			_ = w.q.CloseWithError(quic.ApplicationErrorCode(Busy), reasonFor(Busy))
		default:
		}
		c.abort()
		return nil, err
	}
	c.q, c.ctrl, c.tlsState = w.q, w.ctrl, w.tls
	c.start()
	return c, nil
}

func (c *Conn) handshakeCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	d := c.cfg.HandshakeTimeout
	if d == 0 {
		d = 15 * time.Second
	}
	// Auth must not hang forever on a peer that opens QUIC but never speaks.
	return context.WithTimeout(ctx, d)
}

// authenticate performs the section 7.3 exchange on one connection and
// returns its TLS state. The client speaks first. It never closes anything:
// the caller decides whether a failure ends the session or only this
// connection.
func (c *Conn) authenticate(ctx context.Context, q *quic.Conn, ctrl *quic.Stream, rec *spkiRec, first bool) (tls.ConnectionState, error) {
	st := q.ConnectionState().TLS
	local, _ := rec.spki()
	// The peer SPKI comes from this connection's own state: rec is shared by
	// every connection a listener accepts.
	var peer []byte
	if len(st.PeerCertificates) > 0 {
		peer = st.PeerCertificates[0].RawSubjectPublicKeyInfo
	}
	if len(peer) == 0 {
		return st, &Error{AuthFailed, "no peer certificate"}
	}
	exp, err := st.ExportKeyingMaterial(identity.AuthExporterLabel, []byte(c.cfg.initial.SID), identity.ExporterLen)
	if err != nil {
		return st, err
	}
	in := identity.AuthInput{SID: c.cfg.initial.SID, Grant: c.cfg.initial.Transcript, LocalSPKI: local, PeerSPKI: peer, Exporter: exp}
	mine := in
	mine.Role = c.role
	auth, err := identity.BuildAuth(c.cfg.Key, mine)
	if err != nil {
		return st, err
	}
	peerRole, peerPub := identity.RoleDevice, c.cfg.initial.DevicePub
	if c.role == identity.RoleDevice {
		peerRole, peerPub = identity.RoleClient, c.cfg.initial.ClientPub
	}
	stop := context.AfterFunc(ctx, func() { _ = ctrl.SetDeadline(time.Now()) })
	defer stop()
	defer ctrl.SetDeadline(time.Time{})
	send := func() error { return WriteFrame(ctrl, Msg{T: MsgAuth, Auth: &auth}) }
	recv := func() error {
		var m Msg
		if err := ReadFrame(ctrl, &m, maxCtrlMsg); err != nil {
			return err
		}
		if m.T != MsgAuth || m.Auth == nil {
			return errors.New("first control message is not auth")
		}
		return identity.VerifyAuth(*m.Auth, peerRole, peerPub, in)
	}
	steps := []func() error{send, recv}
	if !first {
		steps = []func() error{recv, send}
	}
	for _, s := range steps {
		if err := s(); err != nil {
			return st, &Error{AuthFailed, err.Error()}
		}
	}
	return st, nil
}

// failAuth closes the whole session after a failed authenticate (client side).
func (c *Conn) failAuth(err error) {
	code := Internal
	var e *Error
	if errors.As(err, &e) {
		code = e.Code
	}
	c.fail(code, err)
}

func (c *Conn) start() {
	c.authenticated.Store(true)
	if c.role == identity.RoleDevice {
		go c.acceptStreams()
	}
	_ = c.sm.Move(StateAuth) // device: a candidate authenticated
	_ = c.sm.Move(StateEstablished)
	if c.cfg.Binding != nil {
		go func() {
			select {
			case <-c.cfg.Binding:
				_ = c.Revoke("service binding ended")
			case <-c.done:
			}
		}()
	}
	go c.controlLoop()
	go c.datagramLoop()
	go c.expiryLoop()
	go c.watch()
	go c.forwardPathEvents()
	go c.statsLoop()
	go c.uniLoop()
	_ = c.writeCtrl(Msg{T: MsgHello, Hello: &Hello{LibVersion: LibVersion, Caps: []string{}}})
}

// abort tears down before a QUIC connection exists.
func (c *Conn) abort() {
	c.closeOne.Do(func() { c.finish(OK, "") })
}

// fail closes the connection with a code during or after setup.
func (c *Conn) fail(code ErrorCode, err error) {
	c.closeOne.Do(func() {
		reason := ""
		if err != nil {
			reason = err.Error()
		}
		if c.q != nil {
			// The peer gets a fixed string; err.Error() may carry paths or
			// internals and stays in the log and the local Closed event.
			c.log.Warn("closing session", "code", code, "err", reason)
			_ = c.q.CloseWithError(quic.ApplicationErrorCode(code), reasonFor(code))
		}
		c.finish(code, reason)
	})
}

func (c *Conn) TerminalError() *Error {
	select {
	case <-c.done:
		e := c.terminal
		return &e
	default:
		return nil
	}
}

func (c *Conn) finish(code ErrorCode, reason string) {
	c.terminal = Error{Code: code, Reason: reason}
	defer c.sm.Close()
	c.emit(Event{Type: EventClosed, Code: code, Reason: reason})
	c.emu.Lock()
	c.evClose = true
	close(c.events)
	c.emu.Unlock()
	if c.tr != nil {
		_ = c.tr.Close()
	}
	_ = c.cfg.Path.Close()
	close(c.done)
	for _, f := range c.cfg.OnClose {
		f()
	}
}

// Close ends the session with code and reason, visible to the peer.
func (c *Conn) Close(code ErrorCode, reason string) error {
	c.closeOne.Do(func() {
		if c.q != nil {
			c.closeErr = c.q.CloseWithError(quic.ApplicationErrorCode(code), reason)
		}
		c.finish(code, reason)
	})
	<-c.done
	return c.closeErr
}

// revokeNoticeWait bounds how long Revoke gives the courtesy notice.
const revokeNoticeWait = time.Second

// Revoke ends the session with REVOKED. The notice on the control stream is
// best effort and bounded: a peer that has stopped reading would otherwise
// hold the control-stream write (and with it the revocation) for the full
// write deadline. The close code carries the verdict regardless, and the
// peer reports EventRevoked from it. The notice cannot follow the close (the
// stream dies with the connection), so it is tried first, off wmu's critical
// path, and abandoned after revokeNoticeWait.
func (c *Conn) Revoke(reason string) error {
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		_ = c.writeCtrlWithin(Msg{T: MsgNotice, Notice: &Notice{Kind: NoticeRevoked, Reason: reason}}, revokeNoticeWait)
	}()
	select {
	case <-sent:
	case <-time.After(revokeNoticeWait):
	}
	return c.Close(Revoked, reason)
}

// watch converts a remote close into the local Closed event.
func (c *Conn) watch() {
	<-c.q.Context().Done()
	c.closeOne.Do(func() {
		code, reason := Internal, ""
		var ae *quic.ApplicationError
		var ti *quic.IdleTimeoutError
		switch err := context.Cause(c.q.Context()); {
		case errors.As(err, &ae):
			code, reason = Internal, ae.ErrorMessage
			if uint64(ae.ErrorCode) <= uint64(RelUnsupported) {
				code = ErrorCode(ae.ErrorCode) // #nosec G115 -- range checked above
			}
		case errors.As(err, &ti):
			code, reason = NoPath, "idle timeout"
		default:
			reason = fmt.Sprint(err)
		}
		if code == Revoked && !c.revokedSeen.Swap(true) {
			c.emit(Event{Type: EventRevoked, Reason: reason})
		}
		c.finish(code, reason)
	})
}

func (c *Conn) emit(e Event) {
	c.emu.Lock()
	defer c.emu.Unlock()
	if c.evClose {
		return
	}
	if e.Type == EventClosed {
		// Closed must not be lost: make room if the buffer is full.
		for len(c.events) == cap(c.events) {
			<-c.events
		}
	}
	select {
	case c.events <- e:
	default:
	}
}

func (c *Conn) forwardPathEvents() {
	for {
		select {
		case e, ok := <-c.cfg.Path.Events():
			if !ok {
				return
			}
			if e.Type == path.EventPathChanged || e.Type == path.EventFirstValidPair {
				c.q.RevalidatePathMTU()
			}
			t := EventPathChanged
			if e.Type == path.EventDegraded {
				t = EventDegraded
			}
			if e.Type == path.EventFirstValidPair {
				c.emit(Event{Type: EventFirstValidPair, Path: e.Info, At: e.At, Generation: e.Generation})
				if e.Generation > c.lastGen.Load() {
					c.lastGen.Store(e.Generation)
					c.Kick()
				}
				continue
			}
			c.emit(Event{Type: t, Path: e.Info, Reason: e.Reason, At: e.At, Generation: e.Generation})
			switch t {
			case EventDegraded:
				_ = c.sm.Move(StateRecovering) // only legal from ESTABLISHED
			case EventPathChanged:
				if c.sm.State() == StateRecovering {
					_ = c.sm.Move(StateEstablished)
				}
			}
			// spec/paths.md section 9: one ack-eliciting datagram on the
			// first valid pair of each new generation.
			if t == EventPathChanged && e.Generation > c.lastGen.Load() {
				c.lastGen.Store(e.Generation)
				c.Kick()
			} else if t == EventPathChanged && e.Reason == path.ReasonDirectUpgrade {
				// spec/paths.md section 3.1: an in-generation upgrade gets
				// one kick too, so QUIC samples the new pair's RTT at once.
				c.Kick()
			}
		case <-c.done:
			return
		}
	}
}

func (c *Conn) writeCtrl(m Msg) error { return c.writeCtrlWithin(m, 10*time.Second) }

func (c *Conn) writeCtrlWithin(m Msg, d time.Duration) error {
	c.wmu.Lock()
	if c.ctrlWriteErr != nil {
		err := c.ctrlWriteErr
		c.wmu.Unlock()
		return err
	}
	select {
	case <-c.done:
		c.wmu.Unlock()
		return net.ErrClosed
	case <-c.q.Context().Done():
		c.wmu.Unlock()
		return net.ErrClosed
	default:
	}
	dl := time.Now().Add(d)
	_ = c.ctrl.SetWriteDeadline(dl)
	// The control stream is always Critical so pings, renewals and
	// revocations are not queued behind bulk data.
	err := WriteFrame(ctrlWriter{c, dl}, m)
	if err != nil {
		// WriteFrame does not expose its byte count: conservatively poison
		// even zero-byte errors. No waiter may start a new frame after this.
		c.ctrlWriteErr = err
	}
	c.wmu.Unlock()
	// finish invokes user callbacks; never hold the writer lock across fail.
	if err != nil {
		c.fail(Internal, fmt.Errorf("control stream write: %w", err))
	}
	return err
}

type ctrlWriter struct {
	c  *Conn
	dl time.Time
}

func (w ctrlWriter) Write(b []byte) (int, error) {
	return w.c.sched.write(&w.c.ctrlEnt, Critical, b, w.c.ctrl.Write, w.c.q.Context().Done(), func() time.Time { return w.dl })
}

// maxCtrlPerSec caps inbound control messages: a peer that floods pings or
// stats would otherwise make us spend a write and a lock on each.
const maxCtrlPerSec = 100

// ctrlLimiter is a one-second fixed window.
type ctrlLimiter struct {
	start time.Time
	n     int
}

func (l *ctrlLimiter) allow(now time.Time) bool {
	if now.Sub(l.start) >= time.Second || now.Before(l.start) {
		l.start, l.n = now, 0
	}
	l.n++
	return l.n <= maxCtrlPerSec
}

func (c *Conn) controlLoop() {
	var lim ctrlLimiter
	for {
		var m Msg
		if err := ReadFrame(c.ctrl, &m, maxCtrlMsg); err != nil {
			// A peer close surfaces here a moment before the connection
			// context ends; let watch() report the real close code.
			select {
			case <-c.q.Context().Done():
			case <-time.After(time.Second):
				c.fail(Internal, fmt.Errorf("control stream: %w", err))
			}
			return
		}
		if !lim.allow(time.Now()) {
			c.ctrlDropped.Add(1)
			continue
		}
		c.handleCtrl(m)
	}
}

func (c *Conn) handleCtrl(m Msg) {
	switch m.T {
	case MsgHello:
		if m.Hello != nil {
			c.peerLib.Store(m.Hello.LibVersion)
		}
	case MsgPing:
		_ = c.writeCtrl(Msg{T: MsgPong, Seq: m.Seq})
	case MsgPong:
		c.fmu.Lock()
		if ch, ok := c.pings[m.Seq]; ok {
			close(ch)
			delete(c.pings, m.Seq)
		}
		c.fmu.Unlock()
	case MsgStats:
		if m.Stats != nil {
			c.peerStats.Store(*m.Stats)
		}
	case MsgFlowStats:
		c.flowReports.Add(1)
		if m.FlowStats != nil {
			c.fmu.Lock()
			f := c.flows[m.FlowStats.FlowID]
			c.fmu.Unlock()
			if f != nil {
				f.fmu.Lock()
				tx := f.tx
				f.fmu.Unlock()
				if tx != nil {
					tx.mu.Lock()
					if tx.control != nil {
						tx.control.feedback(*m.FlowStats)
					}
					tx.mu.Unlock()
				}
			}
		}
	case MsgRenew:
		c.handleRenew(m)
	case MsgFlowOpen:
		if c.role == identity.RoleDevice && m.FlowOpen != nil {
			c.handleFlowOpen(*m.FlowOpen)
		}
	case MsgFlowResult:
		if m.FlowResult != nil {
			c.fmu.Lock()
			ch := c.waiters[m.FlowResult.FlowID]
			delete(c.waiters, m.FlowResult.FlowID)
			c.fmu.Unlock()
			if ch != nil {
				ch <- *m.FlowResult
			}
		}
	case MsgFlowClose:
		c.fmu.Lock()
		if f := c.flows[m.FlowID]; f != nil {
			delete(c.flows, m.FlowID)
			f.shut()
		}
		c.fmu.Unlock()
	case MsgNotice:
		if m.Notice == nil {
			return
		}
		switch m.Notice.Kind {
		case NoticeRevoked:
			c.revokedSeen.Store(true)
			c.emit(Event{Type: EventRevoked, Reason: m.Notice.Reason})
		case NoticeExpiring:
			c.emit(Event{Type: EventExpiring})
		case NoticeBudgetUnmet:
			c.emit(Event{Type: EventBudgetUnmet, Code: m.Notice.Code, Reason: m.Notice.Reason})
		case NoticeRenewed, NoticeRenewDenied:
			select {
			case c.renewCh <- *m.Notice:
			default:
			}
		}
	}
}

// renewReasons are the fixed strings sent to the peer in renew_denied, one
// per code, so verifier detail (kid, key and bounds) stays in the log
// (spec/wire.md section 6.4).
var renewReasons = map[ErrorCode]string{
	GrantInvalid:  "renewal denied",
	GrantExpired:  "grant expired",
	TargetDenied:  "target not available",
	LimitExceeded: "upgrade limit reached",
	Unsupported:   "renewal unsupported",
}

// codeForGrantErr maps a successor or verification error to a wire code.
func codeForGrantErr(err error) ErrorCode {
	switch {
	case errors.Is(err, sessionpolicy.ErrTargetDenied):
		return TargetDenied
	case errors.Is(err, sessionpolicy.ErrLimitExceeded):
		return LimitExceeded
	case errors.Is(err, sessionpolicy.ErrExpired):
		return GrantExpired
	case errors.Is(err, sessionpolicy.ErrUnsupported):
		return Unsupported
	}
	return GrantInvalid
}

// handleRenew processes one renew message (device side): verify, judge as a
// successor of the last accepted grant (spec/grant.md section 5), apply the
// effects and answer exactly once. Messages are handled one at a time in
// order of arrival.
func (c *Conn) handleRenew(m Msg) {
	if c.role != identity.RoleDevice || m.Renew == nil {
		return
	}
	c.renewMu.Lock()
	defer c.renewMu.Unlock()
	deny := func(code ErrorCode, why string) {
		c.log.Warn("renewal denied", "code", code, "why", why)
		_ = c.writeCtrl(Msg{T: MsgNotice, Notice: &Notice{Kind: NoticeRenewDenied, Code: code, Reason: renewReasons[code]}})
	}
	ng, kind, removed, err := c.cfg.Policy.Accept(*m.Renew, c.now())
	if err != nil {
		deny(codeForGrantErr(err), err.Error())
		return
	}
	c.setGrant(ng, kind)
	if kind == sessionpolicy.Shrink {
		c.abortTargets(removed)
	}
	_ = c.writeCtrl(Msg{T: MsgNotice, Notice: &Notice{Kind: NoticeRenewed, Rev: ng.Rev}})
}

func (c *Conn) now() time.Time {
	if c.cfg.Now != nil {
		return c.cfg.Now()
	}
	return time.Now()
}

func (c *Conn) setGrant(ng sessionpolicy.Snapshot, kind sessionpolicy.Change) {
	c.gmu.Lock()
	c.g = &ng
	close(c.gch)
	c.gch = make(chan struct{})
	c.gmu.Unlock()
	c.emit(Event{Type: EventGrantRenewed, Reason: kind.String()})
}

// granted reports whether target is in the last accepted grant.
func (c *Conn) granted(target string) bool {
	for _, t := range c.snapshot().Targets {
		if t == target {
			return true
		}
	}
	return false
}

// service resolves a target on the device: granted and offered, with its
// protocol.
func (c *Conn) service(target string) (string, bool) {
	if c.cfg.Services == nil || !c.granted(target) {
		return "", false
	}
	return c.cfg.Services(target)
}

// RenewGrant sends a successor grant to the device and waits for its verdict.
// The client's own view of the grant is updated on success.
func (c *Conn) RenewGrant(ctx context.Context, sg sessionpolicy.Credential) error {
	select {
	case c.renewGate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		return net.ErrClosed
	}
	defer func() { <-c.renewGate }()
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-c.done:
		return net.ErrClosed
	default:
	}
	// A cancelled waiter leaves its verdict outstanding. Consume it before sending
	// anything else: denied notices carry no revision, but the stream is ordered.
	wait := func(rev uint64) (Notice, error) {
		for {
			select {
			case n := <-c.renewCh:
				if n.Kind == NoticeRenewed && n.Rev < rev {
					continue
				}
				if n.Kind == NoticeRenewed && n.Rev != rev {
					return Notice{}, &Error{GrantInvalid, "unexpected renewal revision"}
				}
				c.renewPending = 0
				return n, nil
			case <-ctx.Done():
				return Notice{}, ctx.Err()
			case <-c.done:
				return Notice{}, net.ErrClosed
			}
		}
	}
	if c.renewPending != 0 {
		if _, err := wait(c.renewPending); err != nil {
			return err
		}
	}
	checked, err := c.cfg.Policy.Check(sg, c.now())
	if err != nil {
		return &Error{codeForGrantErr(err), renewReasons[codeForGrantErr(err)]}
	}
	// Cancellation during a frame write must terminate the transport: a partial
	// frame cannot safely be followed by another request on the same stream.
	stop := context.AfterFunc(ctx, func() { _ = c.q.CloseWithError(quic.ApplicationErrorCode(Internal), "renewal write cancelled") })
	err = c.writeCtrl(Msg{T: MsgRenew, Renew: &sg})
	stopped := stop()
	if err != nil || !stopped {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	c.renewPending = checked.Rev
	n, err := wait(checked.Rev)
	if err != nil {
		return err
	}
	if n.Kind != NoticeRenewed {
		code := n.Code
		if code == OK {
			code = GrantInvalid
		}
		return &Error{code, n.Reason}
	}

	ng, kind, _, err := c.cfg.Policy.Accept(sg, c.now())
	if err != nil {
		return err
	}
	c.setGrant(ng, kind)
	return nil
}

// expiryLoop closes the session at grant expiry, tracking renewals, and asks
// the client to renew two thirds of the way through the TTL.
// expiringRepeat is the re-notice interval of wire.md section 6.4.
var expiringRepeat = 30 * time.Second

func (c *Conn) expiryLoop() {
	var last *sessionpolicy.Snapshot
	var nextWarn time.Time
	for {
		g, ch := c.snapshot(), c.grantChanged()
		if g != last { // a new grant restarts the schedule (wire.md 6.4)
			last = g
			nextWarn = time.Unix(g.NBF, 0).Add(time.Duration(g.EXP-g.NBF) * time.Second * 2 / 3)
		}
		exp := time.Unix(g.EXP, 0)
		timers := []*time.Timer{time.NewTimer(time.Until(exp))}
		var warn <-chan time.Time
		if c.role == identity.RoleDevice && c.cfg.AuthMode != AuthLAN { // LAN: no expiring notices (spec/lan.md 6.2)
			t := time.NewTimer(time.Until(nextWarn))
			timers = append(timers, t)
			warn = t.C
		}
		select {
		case <-timers[0].C:
			_ = c.Close(GrantExpired, "grant expired")
			return
		case <-warn:
			// again every 30 s until a successor is accepted
			nextWarn = time.Now().Add(expiringRepeat)
			_ = c.writeCtrl(Msg{T: MsgNotice, Notice: &Notice{Kind: NoticeExpiring}})
		case <-ch:
		case <-c.done:
			for _, t := range timers {
				t.Stop()
			}
			return
		}
		for _, t := range timers {
			t.Stop()
		}
	}
}

func (c *Conn) grantChanged() <-chan struct{} {
	c.gmu.RLock()
	defer c.gmu.RUnlock()
	return c.gch
}

func (c *Conn) statsLoop() {
	every := c.cfg.StatsInterval
	if every <= 0 {
		every = 30 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s := c.Stats()
			var wtx, wrx uint64
			for _, v := range s.WireTx {
				wtx += v
			}
			for _, v := range s.WireRx {
				wrx += v
			}
			c.fmu.Lock()
			nflows := uint64(len(c.flows))
			c.fmu.Unlock()
			_ = c.writeCtrl(Msg{T: MsgStats, Stats: &PeerStats{AppTx: s.AppTx, AppRx: s.AppRx, WireTx: wtx, WireRx: wrx,
				Streams: uint64(s.OpenStreams) + nflows}}) // #nosec G115 -- non-negative
		case <-c.done:
			return
		}
	}
}

// Ping measures control-stream round trip time.
func (c *Conn) Ping(ctx context.Context) (time.Duration, error) {
	ch := make(chan struct{})
	c.fmu.Lock()
	c.pingSeq++
	seq := c.pingSeq
	c.pings[seq] = ch
	c.fmu.Unlock()
	start := time.Now()
	if err := c.writeCtrl(Msg{T: MsgPing, Seq: seq}); err != nil {
		return 0, err
	}
	select {
	case <-ch:
		return time.Since(start), nil
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-c.done:
		return 0, net.ErrClosed
	}
}

// Grant returns the current grant.
func (c *Conn) snapshot() *sessionpolicy.Snapshot {
	c.gmu.RLock()
	defer c.gmu.RUnlock()
	return c.g
}

func (c *Conn) Path() path.Info {
	i := c.cfg.Path.Path()
	if c.q != nil {
		i.RTT = c.q.ConnectionStats().SmoothedRTT
	}
	return i
}

// State returns the session state (spec/wire.md section 4).
func (c *Conn) State() State { return c.sm.State() }

func (c *Conn) Events() <-chan Event     { return c.events }
func (c *Conn) Done() <-chan struct{}    { return c.done }
func (c *Conn) TLS() tls.ConnectionState { return c.tlsState }

// Stats returns counters; byte counts need Config.Meter.
func (c *Conn) Stats() Stats {
	s := Stats{DeadlineSubmitted: c.dlSubmitted.Load(), DeadlineAcknowledged: c.dlAcknowledged.Load(), DeadlineLostUnknown: c.dlUnknown.Load(), DeadlineDelivered: c.dlDelivered.Load(), DeadlineExpired: c.dlExpired.Load(), DeadlineExpiredUnsent: c.dlExpiredUnsent.Load(), DeadlineUnconfirmed: c.dlUnconfirmed.Load(), Path: c.Path(), OpenStreams: c.open.Load(), TotalStreams: c.total.Load(),
		DatagramsSent: c.dgSent.Load(), DatagramsRecv: c.dgRecv.Load(), PeerLib: c.peerLib.Load().(string),
		WireTx: map[path.Kind]uint64{}, WireRx: map[path.Kind]uint64{},
		UniRefused: c.uniRefused.Load(), FlowReports: c.flowReports.Load()}
	if c.cfg.Payload != nil {
		s.AppTx, s.AppRx = c.cfg.Payload.Total(true), c.cfg.Payload.Total(false)
	}
	if c.q != nil {
		qs := c.q.ConnectionStats()
		s.RTT = qs.SmoothedRTT
		s.DatagramsExpired = qs.DatagramsExpired
	}
	if m := c.cfg.Meter; m != nil {
		for _, k := range path.Kinds {
			s.WireTx[k], s.WireRx[k] = m.Bytes(k, true), m.Bytes(k, false)
		}
	}
	if c.cfg.estimate != nil {
		s.BandwidthEstimate, _ = c.cfg.estimate.AvailableBandwidth()
		s.PacingRate = c.cfg.estimate.PacingRate()
	}
	s.PriorityBytes = c.sched.byPriority()
	s.SchedContended = c.sched.contended.Load()
	s.DatagramsDropped = c.sched.dgDropped.Load()
	s.FECFlows = int(c.fecFlows.Load())
	s.FECRecovered, s.FECLost, s.FECParitySent = c.fecRecov.Load(), c.fecLost.Load(), c.fecParity.Load()
	ps := c.peerStats.Load().(PeerStats)
	s.KicksSent, s.KicksRecv = c.kicksSent.Load(), c.kicksRecv.Load()
	s.PeerAppTx, s.PeerAppRx, s.PeerWireTx, s.PeerWireRx = ps.AppTx, ps.AppRx, ps.WireTx, ps.WireRx
	c.fmu.Lock()
	s.Flows = len(c.flows)
	c.fmu.Unlock()
	return s
}

// Kick sends the one-byte datagram of flow id 0 (spec/wire.md section 8.2,
// spec/paths.md section 9). It is ack-eliciting, carries no application data,
// is never metered and is dropped by the receiver.
func (c *Conn) Kick() {
	if c.q != nil {
		c.queueDeadline([]byte{0}, time.Now().Add(dgMaxWait), Critical, c.done, func(err error) {
			if err == nil {
				c.kicksSent.Add(1)
			}
		})
	}
}

// count adds application payload bytes of the path class in force now.
func (c *Conn) count(tx bool, n int) {
	if c.cfg.Payload == nil || n <= 0 {
		return
	}
	c.cfg.Payload.Add(c.cfg.Path.Path().Kind.String(), tx, n)
}

// uniKindDeadline is the only unidirectional stream kind (spec/wire.md 7.4).
const uniKindDeadline = 1

// uniHeaderWait bounds how long a peer may take to send the two varints.
const uniHeaderWait = 5 * time.Second

// acceptUni is the seam for unidirectional message streams: it takes a stream
// whose header (kind, flow id) parsed and returns true if it now owns the
// stream. The Deadline task replaces it; until then every stream is refused
// with STOP_SENDING 0x100 (spec/wire.md section 7.4).
var acceptUni = func(c *Conn, kind, flowID uint64, rs *quic.ReceiveStream, br *bufio.Reader) bool {
	return acceptDeadlineUni(c, kind, flowID, rs, br)
}

// uniLoop accepts unidirectional streams and parses their header off the
// accept path so a slow peer cannot stall the others.
func (c *Conn) uniLoop() {
	for {
		us, err := c.q.AcceptUniStream(context.Background())
		if err != nil {
			return
		}
		go func() {
			refuse := func() { us.CancelRead(quic.StreamErrorCode(DeadlineExpired)); c.uniRefused.Add(1) }
			_ = us.SetReadDeadline(time.Now().Add(uniHeaderWait))
			br := bufio.NewReader(us)
			kind, err := readVarintFrom(br)
			if err != nil {
				refuse()
				return
			}
			flowID, err := readVarintFrom(br)
			if err != nil || kind != uniKindDeadline {
				refuse()
				return
			}
			_ = us.SetReadDeadline(time.Time{})
			c.fmu.Lock()
			_, known := c.flows[flowID]
			c.fmu.Unlock()
			if !known || !acceptUni(c, kind, flowID, us, br) {
				refuse()
			}
		}()
	}
}

func (c *Conn) Authorization() sessionpolicy.Authority { return c.cfg.Policy }
func policyRate(p sessionpolicy.Authority) int {
	s, err := p.Initial()
	if err != nil {
		return 0
	}
	return s.Params.Mbps
}
