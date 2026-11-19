package session

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/accounting"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/cc"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/lanauth"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/path"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sessionpolicy"
	"github.com/AdmrlOS/quic-go"
)

// AuthMode selects the authentication exchange after the QUIC handshake.
// The zero value is the customer grant exchange (spec/wire.md section 6.3).
type AuthMode uint8

const (
	AuthGrant AuthMode = iota
	// AuthLAN is the LAN Auth exchange (spec/lan.md section 4.4).
	AuthLAN
)

// LANClient is the client side of a LAN session (Config.LAN).
type LANClient struct {
	// Cred is the LAN credential, IC the issuer certificate of its kid.
	Cred, IC lanauth.Object
	// VerifyDevice is spec/lan.md section 4.2 rules 1 to 5 on the device's
	// LANAuth (certificate and carried issuer certificate). It returns the
	// certificate's device_pub, with which the session checks rule 6.
	VerifyDevice func(sid string, a *lanauth.LANAuth) (identity.PublicKey, error)
	// Exchange, if set, replaces the built-in exchange (Cred, IC and
	// VerifyDevice are then unused): an internal LAN application on its own
	// ALPN runs its own Auth messages on the control stream and returns the
	// session id and the authenticated device key. It is required on any ALPN
	// other than ALPNLAN. A returned *Error is reported as is; other errors
	// report the device's close code when it refused the session.
	Exchange func(ctx context.Context, ctrl io.ReadWriter, ch LANChannel) (sid string, devicePub identity.PublicKey, err error)
}

// LANChannel is what a custom LAN exchange binds its Auth messages to: the
// connection's TLS state (exporter), this side's and the peer's SPKI, and
// the peer address.
type LANChannel struct {
	TLS                 tls.ConnectionState
	LocalSPKI, PeerSPKI []byte
	Remote              net.Addr
}

// lanMaxPreAuth, lanPerSource: shared pre-auth caps of spec/lan.md 6.2.
const (
	lanMaxPreAuth    = maxPreAuth
	lanPerSource     = 10
	lanAuthDeadline  = 10 * time.Second
	lanAddrCheckTick = time.Second
)

// lanClientAuth is the client half of spec/lan.md section 4.4.
func (c *Conn) lanClientAuth(ctx context.Context, q *quic.Conn, ctrl *quic.Stream, rec *spkiRec) (tls.ConnectionState, error) {
	st := q.ConnectionState().TLS
	lc := c.cfg.LAN
	if lc == nil || (lc.Exchange == nil && (lc.VerifyDevice == nil || c.cfg.ALPN != ALPNLAN)) {
		return st, &Error{AuthFailed, "lan client configuration missing"}
	}
	local, _ := rec.spki()
	var peer []byte
	if len(st.PeerCertificates) > 0 {
		peer = st.PeerCertificates[0].RawSubjectPublicKeyInfo
	}
	if len(peer) == 0 {
		return st, &Error{AuthFailed, "no peer certificate"}
	}
	if lc.Exchange != nil {
		return st, c.lanCustomAuth(ctx, q, ctrl, LANChannel{TLS: st, LocalSPKI: local, PeerSPKI: peer, Remote: q.RemoteAddr()})
	}
	sid, exp, err := lanExport(st)
	if err != nil {
		return st, &Error{AuthFailed, err.Error()}
	}
	in := lanauth.Input{Role: identity.RoleClient, SID: sid, CredBody: lc.Cred.Body, SignerSPKI: local, PeerSPKI: peer, Exporter: exp}
	mine, err := lanauth.Build(c.cfg.Key, in, &lc.Cred, nil, lc.IC)
	if err != nil {
		return st, &Error{AuthFailed, err.Error()}
	}
	stop := context.AfterFunc(ctx, func() { _ = ctrl.SetDeadline(time.Now()) })
	defer stop()
	defer ctrl.SetDeadline(time.Time{})
	if err := WriteFrame(ctrl, Msg{T: MsgLANAuth, LANAuth: &mine}); err != nil {
		return st, &Error{AuthFailed, err.Error()}
	}
	a, err := readLANAuth(ctrl)
	if err != nil {
		return st, peerRefusal(q, err)
	}
	devPub, err := lc.VerifyDevice(sid, a)
	if err != nil {
		return st, &Error{AuthFailed, err.Error()}
	}
	in.CertBody = a.Cert.Body
	if err := lanauth.Verify(*a, identity.RoleDevice, devPub, in); err != nil {
		return st, &Error{AuthFailed, err.Error()}
	}
	// The session id and device key exist only now: bind them.
	c.gmu.Lock()
	c.cfg.initial.SID, c.cfg.initial.DevicePub = sid, devPub
	g := c.cfg.initial
	c.g = &g
	c.gmu.Unlock()
	c.log = c.log.With("sid", sid)
	return st, nil
}

// lanCustomAuth runs LANClient.Exchange and binds its result.
func (c *Conn) lanCustomAuth(ctx context.Context, q *quic.Conn, ctrl *quic.Stream, ch LANChannel) error {
	stop := context.AfterFunc(ctx, func() { _ = ctrl.SetDeadline(time.Now()) })
	defer stop()
	defer ctrl.SetDeadline(time.Time{})
	sid, devPub, err := c.cfg.LAN.Exchange(ctx, ctrl, ch)
	if err != nil {
		var e *Error
		if errors.As(err, &e) {
			return e
		}
		return peerRefusal(q, err)
	}
	if sid == "" || devPub.Validate() != nil {
		return &Error{AuthFailed, "lan exchange returned no session"}
	}
	c.gmu.Lock()
	c.cfg.initial.SID, c.cfg.initial.DevicePub = sid, devPub
	g := c.cfg.initial
	c.g = &g
	c.gmu.Unlock()
	c.log = c.log.With("sid", sid)
	return nil
}

// peerRefusal reports the device's close code when it refused the session
// (spec/lan.md section 4.1: the device closes with the code and sends
// nothing else), else AUTH_FAILED.
func peerRefusal(q *quic.Conn, err error) error {
	select {
	case <-q.Context().Done():
	case <-time.After(100 * time.Millisecond):
	}
	var ae *quic.ApplicationError
	if errors.As(context.Cause(q.Context()), &ae) && ae.Remote && uint64(ae.ErrorCode) <= uint64(RelUnsupported) && ae.ErrorCode != 0 {
		return &Error{ErrorCode(ae.ErrorCode), ae.ErrorMessage} // #nosec G115 -- range checked
	}
	return &Error{AuthFailed, err.Error()}
}

func lanExport(st tls.ConnectionState) (sid string, exp []byte, err error) {
	ekm := lanauth.Exporter(st.ExportKeyingMaterial)
	if sid, err = lanauth.SID(ekm); err != nil {
		return "", nil, err
	}
	exp, err = lanauth.AuthExporter(ekm, sid)
	return sid, exp, err
}

func readLANAuth(ctrl *quic.Stream) (*lanauth.LANAuth, error) {
	var m Msg
	if err := ReadFrame(ctrl, &m, lanauth.MaxMessage); err != nil {
		return nil, err
	}
	if m.T != MsgLANAuth || m.LANAuth == nil {
		return nil, errors.New("first control message is not lan_auth")
	}
	return m.LANAuth, nil
}

// Incoming is one QUIC connection of a LAN listener, handed to the handler
// of its negotiated ALPN. The handler owns the connection. It MUST call
// Authenticated or Failed exactly once (later calls are ignored); until then
// the connection holds one of the listener's shared pre-auth slots.
type Incoming struct {
	Conn *quic.Conn
	ALPN string
	// LocalSPKI is the SPKI of the listener's TLS certificate (what the
	// peer saw), for channel-bound Auth messages.
	LocalSPKI []byte
	// Estimate is the bandwidth estimate feeding this connection's BBR
	// controller (nil with cubic).
	Estimate *cc.Estimate
	done     func(ok bool)
}

func (i *Incoming) Authenticated() { i.done(true) }
func (i *Incoming) Failed()        { i.done(false) }

// Handler serves connections of one ALPN.
type Handler func(ctx context.Context, in *Incoming)

// LANListenConfig configures ListenLAN.
type LANListenConfig struct {
	// Conn is a UDP socket bound to a real interface address. The listener
	// owns it.
	Conn net.PacketConn
	// Handlers maps ALPN to handler. Only these ALPNs are offered; a peer
	// offering none of them fails the handshake.
	Handlers         map[string]Handler
	Curves           []tls.CurveID
	HandshakeTimeout time.Duration
	// CongestionControl: "" or "bbr" (default), or "cubic".
	CongestionControl string
	// MaxPreAuth bounds connections pending Auth across all ALPNs (default
	// 8); PerSource bounds new handshakes per source address per minute
	// (default 10; a failed Auth counts double).
	MaxPreAuth, PerSource int
	// AllowSource, if set, refuses connections whose (Retry-validated)
	// source address it rejects, before any handshake work (spec/lan.md
	// 6.2: nothing from the workload subnet is served).
	AllowSource func(netip.Addr) bool
	Logger      *slog.Logger
	Now         func() time.Time
}

// LANListener is a shared LAN QUIC listener (spec/lan.md section 6.2): one
// UDP port, QUIC Retry always, ALPN demultiplexing, shared pre-auth caps.
type LANListener struct {
	cfg     LANListenConfig
	tr      *quic.Transport
	ln      *quic.Listener
	tlsBase *tls.Config
	spki    []byte
	log     *slog.Logger

	mu       sync.Mutex
	handlers map[string]Handler
	pending  int
	starts   map[string][]time.Time
	est      map[*quic.ClientInfo]*cc.Estimate
	closed   bool
	wg       sync.WaitGroup
	cancel   context.CancelFunc
}

type incomingKey struct{}
type incomingState struct {
	host string
	once sync.Once
	est  *cc.Estimate
}

// ListenLAN starts a LAN listener. Connections are accepted until ctx ends
// or Close is called.
func ListenLAN(ctx context.Context, cfg LANListenConfig) (*LANListener, error) {
	if cfg.Conn == nil || len(cfg.Handlers) == 0 {
		return nil, errors.New("session: lan listener needs a socket and at least one handler")
	}
	if cfg.MaxPreAuth <= 0 {
		cfg.MaxPreAuth = lanMaxPreAuth
	}
	if cfg.PerSource <= 0 {
		cfg.PerSource = lanPerSource
	}
	if cfg.CongestionControl != "" && cfg.CongestionControl != "bbr" && cfg.CongestionControl != "cubic" {
		return nil, fmt.Errorf("session: unsupported congestion control %q", cfg.CongestionControl)
	}
	lg := cfg.Logger
	if lg == nil {
		lg = slog.New(slog.DiscardHandler)
	}
	base, rec, err := newTLS(true, ALPNLAN, cfg.Curves)
	if err != nil {
		return nil, err
	}
	spki, _ := rec.spki()
	l := &LANListener{cfg: cfg, tlsBase: base, spki: spki, log: lg, starts: map[string][]time.Time{}, est: map[*quic.ClientInfo]*cc.Estimate{}}
	l.SetHandlers(cfg.Handlers)
	tc := base.Clone()
	tc.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		c := l.tlsBase.Clone()
		c.NextProtos = l.alpns()
		if len(c.NextProtos) == 0 {
			return nil, errors.New("session: no LAN application enabled")
		}
		return c, nil
	}
	// spec/lan.md section 6.2: QUIC Retry (address validation) always.
	l.tr = &quic.Transport{Conn: cfg.Conn, VerifySourceAddress: func(net.Addr) bool { return true }, ConnContext: l.connContext}
	qc := l.quicConfig(nil)
	qc.GetConfigForClient = func(info *quic.ClientInfo) (*quic.Config, error) {
		var est *cc.Estimate
		if l.cfg.CongestionControl != "cubic" {
			est = new(cc.Estimate)
			l.mu.Lock()
			l.est[info] = est
			l.mu.Unlock()
		}
		return l.quicConfig(est), nil
	}
	if l.ln, err = l.tr.Listen(tc, qc); err != nil {
		_ = l.tr.Close()
		return nil, err
	}
	actx, cancel := context.WithCancel(ctx)
	l.cancel = cancel
	l.wg.Add(1)
	go l.accept(actx)
	return l, nil
}

// quicConfig is the handshake configuration: the default preset (credential
// parameters are known only after Auth; the peer's idle timeout and stream
// limits still apply, the minimum wins).
func (l *LANListener) quicConfig(est *cc.Estimate) *quic.Config {
	c := Config{CongestionControl: l.cfg.CongestionControl, HandshakeTimeout: l.cfg.HandshakeTimeout, estimate: est}
	return c.qconfig(defaultLANParams)
}

// defaultLANParams is the default preset (grant.md presets, wire.md 2.3),
// duplicated because the session engine does not import grant.
var defaultLANParams = sessionpolicy.Params{MaxIdleTimeout: 30 * time.Second, KeepAlive: 10 * time.Second, StreamWindowInit: 512 << 10,
	StreamWindowMax: 256 << 20, ConnWindowMax: 512 << 20, MaxIncomingStreams: 256}

// SetHandlers replaces the ALPN handlers; ALPNs not listed stop being
// offered to new connections (spec/lan.md 6.2: a disabled ALPN is not offered).
func (l *LANListener) SetHandlers(h map[string]Handler) {
	m := make(map[string]Handler, len(h))
	for k, v := range h {
		if k != "" && v != nil {
			m[k] = v
		}
	}
	l.mu.Lock()
	l.handlers = m
	l.mu.Unlock()
}

func (l *LANListener) alpns() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, 0, len(l.handlers))
	for k := range l.handlers {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (l *LANListener) now() time.Time {
	if l.cfg.Now != nil {
		return l.cfg.Now()
	}
	return time.Now()
}

// sourceAllowed applies f to a's IP (IPv4-mapped addresses unmapped); an
// address that is not a UDP address is refused.
func sourceAllowed(f func(netip.Addr) bool, a net.Addr) bool {
	u, ok := a.(*net.UDPAddr)
	if !ok {
		return false
	}
	ip, ok := netip.AddrFromSlice(u.IP)
	return ok && f(ip.Unmap())
}

func hostOf(a net.Addr) string {
	if u, ok := a.(*net.UDPAddr); ok {
		return u.IP.String()
	}
	h, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return h
}

// window drops starts older than a minute; callers hold mu.
func (l *LANListener) window(host string, now time.Time) []time.Time {
	s := l.starts[host]
	i := 0
	for i < len(s) && now.Sub(s[i]) >= time.Minute {
		i++
	}
	s = s[i:]
	if len(s) == 0 {
		delete(l.starts, host)
	} else {
		l.starts[host] = s
	}
	return s
}

// connContext admits a new (address-validated) connection against the
// shared caps before its handshake runs.
func (l *LANListener) connContext(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
	host, now := hostOf(info.RemoteAddr), l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	est := l.est[info]
	delete(l.est, info)
	if l.closed {
		return nil, errors.New("closed")
	}
	if f := l.cfg.AllowSource; f != nil && !sourceAllowed(f, info.RemoteAddr) {
		return nil, errors.New("source not allowed")
	}
	if l.pending >= l.cfg.MaxPreAuth {
		return nil, errors.New("pre-auth limit")
	}
	if len(l.window(host, now)) >= l.cfg.PerSource {
		return nil, errors.New("source rate limit")
	}
	l.starts[host] = append(l.starts[host], now)
	if len(l.starts) > 4096 { // bound memory under address churn
		for h := range l.starts {
			l.window(h, now)
		}
	}
	l.pending++
	s := &incomingState{host: host, est: est}
	// The context ends when the connection closes or its handshake fails:
	// a connection that never reported (or never completed TLS) has failed.
	context.AfterFunc(ctx, func() { l.finish(s, false) })
	return context.WithValue(ctx, incomingKey{}, s), nil
}

// finish releases a pre-auth slot once; a failed Auth costs a second start.
func (l *LANListener) finish(s *incomingState, ok bool) {
	s.once.Do(func() {
		l.mu.Lock()
		l.pending--
		if !ok {
			l.starts[s.host] = append(l.starts[s.host], l.now())
		}
		l.mu.Unlock()
	})
}

func (l *LANListener) accept(ctx context.Context) {
	defer l.wg.Done()
	for {
		q, err := l.ln.Accept(ctx)
		if err != nil {
			return
		}
		s, _ := q.Context().Value(incomingKey{}).(*incomingState)
		if s == nil {
			_ = q.CloseWithError(quic.ApplicationErrorCode(Internal), reasonFor(Internal))
			continue
		}
		alpn := q.ConnectionState().TLS.NegotiatedProtocol
		l.mu.Lock()
		h := l.handlers[alpn]
		l.mu.Unlock()
		if h == nil {
			l.finish(s, false)
			_ = q.CloseWithError(quic.ApplicationErrorCode(Unsupported), reasonFor(Unsupported))
			continue
		}
		in := &Incoming{Conn: q, ALPN: alpn, LocalSPKI: l.spki, Estimate: s.est, done: func(ok bool) { l.finish(s, ok) }}
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			h(ctx, in)
		}()
	}
}

// Addr is the listening address.
func (l *LANListener) Addr() net.Addr { return l.cfg.Conn.LocalAddr() }

// Close stops accepting, closes the socket and waits for the handlers'
// setup goroutines. Established sessions run on the transport and end with
// it.
func (l *LANListener) Close() error {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	l.cancel()
	err := l.ln.Close()
	_ = l.tr.Close()
	_ = l.cfg.Conn.Close()
	l.wg.Wait()
	return err
}

// LANAccept is what a device's credential verifier returns (spec/lan.md
// section 4.1 rules 0 to 7): the session's authority and dispatch inputs.
type LANAccept struct {
	Policy sessionpolicy.Authority
	// Cert is the device certificate, IC the issuer certificate of its kid.
	Cert, IC lanauth.Object
	Services func(target string) (protocol string, ok bool)
	Binding  <-chan struct{}
	Payload  accounting.Payload
	// Admit is rule 9 (session caps), run after the client's Auth verified;
	// nil admits. A *Error selects the close code.
	Admit   func() error
	OnClose []func()
}

// LANServeConfig configures LANHandler (device side, ALPN edgewire-lan).
type LANServeConfig struct {
	Key *identity.Keypair
	// ALPN is the handler's application protocol (default ALPNLAN). Any
	// other ALPN needs Exchange.
	ALPN string
	// Exchange, if set, replaces the built-in exchange (VerifyCredential is
	// then unused): it reads the client's Auth from ctrl, verifies it, runs
	// admission and only then writes its own Auth, and returns the session's
	// authority (Policy SID set, DevicePub = Key). A *Error selects the
	// close code (default GRANT_INVALID); on error nothing of acc runs.
	Exchange func(ctx context.Context, ctrl io.ReadWriter, ch LANChannel) (*LANAccept, error)
	// VerifyCredential is spec/lan.md section 4.1 rules 0 to 7 for the
	// client's LANAuth (credential, carried issuer certificate). A *Error
	// selects the close code (default GRANT_INVALID). It runs before the
	// device sends anything.
	VerifyCredential func(ctx context.Context, sid string, a *lanauth.LANAuth, remote net.Addr) (*LANAccept, error)
	// OnSession receives each established session; it owns it.
	OnSession         func(*Conn)
	CongestionControl string
	Logger            *slog.Logger
	Now               func() time.Time
	StatsInterval     time.Duration
}

// LANHandler returns the edgewire-lan handler for a LAN listener.
func LANHandler(cfg LANServeConfig) Handler {
	return func(ctx context.Context, in *Incoming) {
		c, err := serveLAN(ctx, cfg, in)
		if err != nil {
			code := AuthFailed
			var e *Error
			if errors.As(err, &e) {
				code = e.Code
			}
			if cfg.Logger != nil {
				cfg.Logger.Warn("lan session refused", "code", code, "err", err)
			}
			in.Failed()
			_ = in.Conn.CloseWithError(quic.ApplicationErrorCode(code), reasonFor(code))
			return
		}
		in.Authenticated()
		if cfg.OnSession != nil {
			cfg.OnSession(c)
		}
	}
}

func serveLAN(ctx context.Context, cfg LANServeConfig, in *Incoming) (*Conn, error) {
	if cfg.ALPN == "" {
		cfg.ALPN = ALPNLAN
	}
	if cfg.Key == nil || cfg.ALPN == ALPNStandard || (cfg.Exchange == nil && (cfg.VerifyCredential == nil || cfg.ALPN != ALPNLAN)) {
		return nil, &Error{Internal, "lan handler misconfigured"}
	}
	q := in.Conn
	hctx, cancel := context.WithTimeout(ctx, lanAuthDeadline)
	defer cancel()
	ctrl, err := q.AcceptStream(hctx)
	if err != nil {
		return nil, &Error{AuthFailed, err.Error()}
	}
	stop := context.AfterFunc(hctx, func() { _ = ctrl.SetDeadline(time.Now()) })
	defer stop()
	defer ctrl.SetDeadline(time.Time{})
	st := q.ConnectionState().TLS
	var peer []byte
	if len(st.PeerCertificates) > 0 {
		peer = st.PeerCertificates[0].RawSubjectPublicKeyInfo
	}
	if len(peer) == 0 {
		return nil, &Error{AuthFailed, "no peer certificate"}
	}
	if cfg.Exchange != nil {
		acc, err := cfg.Exchange(hctx, ctrl, LANChannel{TLS: st, LocalSPKI: in.LocalSPKI, PeerSPKI: peer, Remote: q.RemoteAddr()})
		if err != nil {
			var e *Error
			if !errors.As(err, &e) {
				err = &Error{GrantInvalid, err.Error()}
			}
			return nil, err
		}
		snap, err := acc.Policy.Initial()
		if err != nil || snap.SID == "" || !cfg.Key.Public().Equal(snap.DevicePub) {
			for _, f := range acc.OnClose {
				f()
			}
			return nil, &Error{GrantInvalid, "lan policy does not match this session"}
		}
		return startLAN(cfg, in, q, ctrl, st, acc)
	}
	sid, exp, err := lanExport(st)
	if err != nil {
		return nil, &Error{AuthFailed, err.Error()}
	}
	a, err := readLANAuth(ctrl)
	if err != nil {
		return nil, &Error{AuthFailed, err.Error()}
	}
	if a.Role != identity.RoleClient || a.Cred == nil {
		return nil, &Error{AuthFailed, "not a client lan_auth"}
	}
	acc, err := cfg.VerifyCredential(hctx, sid, a, q.RemoteAddr())
	if err != nil {
		var e *Error
		if !errors.As(err, &e) {
			err = &Error{GrantInvalid, err.Error()}
		}
		return nil, err
	}
	release := func() {
		for _, f := range acc.OnClose {
			f()
		}
	}
	snap, err := acc.Policy.Initial()
	if err != nil || snap.SID != sid || !cfg.Key.Public().Equal(snap.DevicePub) {
		release()
		return nil, &Error{GrantInvalid, "lan policy does not match this session"}
	}
	// Rule 8: the client's Auth verifies with holder_pub (the device's own
	// SPKI is that of the listener certificate).
	local := in.LocalSPKI
	inp := lanauth.Input{Role: identity.RoleDevice, SID: sid, CredBody: a.Cred.Body, CertBody: acc.Cert.Body, SignerSPKI: local, PeerSPKI: peer, Exporter: exp}
	if err := lanauth.Verify(*a, identity.RoleClient, snap.ClientPub, inp); err != nil {
		release()
		return nil, &Error{AuthFailed, err.Error()}
	}
	if acc.Admit != nil { // rule 9
		if err := acc.Admit(); err != nil {
			release()
			var e *Error
			if !errors.As(err, &e) {
				err = &Error{Busy, err.Error()}
			}
			return nil, err
		}
	}
	mine, err := lanauth.Build(cfg.Key, inp, nil, &acc.Cert, acc.IC)
	if err == nil {
		err = WriteFrame(ctrl, Msg{T: MsgLANAuth, LANAuth: &mine})
	}
	if err != nil {
		release()
		return nil, &Error{AuthFailed, err.Error()}
	}
	return startLAN(cfg, in, q, ctrl, st, acc)
}

// startLAN builds the established device session of an authenticated LAN
// connection; acc.OnClose runs if it cannot.
func startLAN(cfg LANServeConfig, in *Incoming, q *quic.Conn, ctrl *quic.Stream, st tls.ConnectionState, acc *LANAccept) (*Conn, error) {
	sc := Config{Key: cfg.Key, Policy: acc.Policy, ALPN: cfg.ALPN, AuthMode: AuthLAN, Path: &lanPeerPath{q: q, done: make(chan struct{})},
		Services: acc.Services, Binding: acc.Binding, Payload: acc.Payload, OnClose: acc.OnClose,
		CongestionControl: cfg.CongestionControl, Logger: cfg.Logger, Now: cfg.Now, StatsInterval: cfg.StatsInterval}
	c, err := newConn(sc, identity.RoleDevice)
	if err != nil {
		for _, f := range acc.OnClose {
			f()
		}
		return nil, err
	}
	if in.Estimate != nil {
		c.cfg.estimate = in.Estimate
		c.dlQueue.bandwidth, c.sched.bandwidth = in.Estimate, in.Estimate
	}
	_ = c.sm.Move(StateHandshake)
	c.q, c.ctrl, c.tlsState = q, ctrl, st
	c.start()
	go c.watchAddress(q.RemoteAddr())
	return c, nil
}

// watchAddress ends a LAN session whose peer address changed: active
// migration is not supported on LAN (spec/lan.md section 6.2), and quic-go
// would otherwise follow a validated path change.
func (c *Conn) watchAddress(first net.Addr) {
	t := time.NewTicker(lanAddrCheckTick)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			if c.q.RemoteAddr().String() != first.String() {
				_ = c.Close(NoPath, "peer address changed")
				return
			}
		case <-c.done:
			return
		}
	}
}

// lanPeerPath is the PathConn view of one connection on a shared listener:
// the session never reads or writes it (the transport belongs to the
// listener) and closing it does not close the socket.
type lanPeerPath struct {
	q    *quic.Conn
	once sync.Once
	done chan struct{}
}

func (p *lanPeerPath) ReadFrom([]byte) (int, net.Addr, error) { <-p.done; return 0, nil, net.ErrClosed }
func (p *lanPeerPath) WriteTo([]byte, net.Addr) (int, error)  { return 0, net.ErrClosed }
func (p *lanPeerPath) Close() error                           { p.once.Do(func() { close(p.done) }); return nil }
func (p *lanPeerPath) LocalAddr() net.Addr                    { return p.q.LocalAddr() }
func (p *lanPeerPath) SetDeadline(time.Time) error            { return nil }
func (p *lanPeerPath) SetReadDeadline(time.Time) error        { return nil }
func (p *lanPeerPath) SetWriteDeadline(time.Time) error       { return nil }
func (p *lanPeerPath) Events() <-chan path.Event {
	ch := make(chan path.Event)
	close(ch)
	return ch
}
func (p *lanPeerPath) Path() path.Info {
	return path.Info{Kind: path.Direct, LocalType: "host", RemoteType: "host", Local: p.q.LocalAddr().String(), Remote: p.q.RemoteAddr().String()}
}
