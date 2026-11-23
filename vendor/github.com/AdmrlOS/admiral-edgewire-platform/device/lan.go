package device

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/discovery"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/lancred"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/lanpolicy"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/trustchain"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/lanauth"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/session"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/observation"
	"github.com/AdmrlOS/admiral-edgewire-platform/meter"
)

// LAN listener defaults (spec/lan.md sections 6.2 and 8.1).
const (
	DefaultLANPort        = lancred.DefaultLANPort
	DefaultLANMaxSessions = 8
	MaxLANSessions        = 64
)

// ALPNHandler serves LAN connections of one extra ALPN on the shared LAN
// port (spec/lan.md section 6.2, D8). It must call in.Authenticated or
// in.Failed exactly once; until then the connection holds a shared pre-auth
// slot. Internal LAN applications (rescue LAN) register here.
type ALPNHandler = session.Handler

// LANIncoming is one connection handed to an ALPNHandler.
type LANIncoming = session.Incoming

// LANRevoked is one entry of the pushed revocation list (spec/lan.md 3.4).
type LANRevoked struct {
	ID  string `json:"id"`
	EXP int64  `json:"exp"`
}

// LANRevocation is an online revocation (cmd.<dev>.ew.lan.revoke): a
// credential id, a raised min_nbf, or both.
type LANRevocation struct {
	ID     string `cbor:"id,omitempty" json:"id,omitempty"`
	MinNBF int64  `cbor:"min_nbf,omitempty" json:"min_nbf,omitempty"`
}

// LANConfig configures ServeLAN and UpdateLAN. The listener and responder
// run only while Cert verifies through Trust (spec/lan.md section 4.1 rule
// 0: certified standard issuer, this device's id and key); otherwise LAN is
// inert (no socket, no mDNS) and LAN sessions are refused with DISABLED.
type LANConfig struct {
	// Trust is the device's standard chain (NewTrust); LAN objects verify
	// against its certified entries only.
	Trust *Trust
	// Port is the UDP port (0 = 47740). It should equal Cert's lan_port.
	Port int
	// Interfaces filters interfaces by name (the agent's ICE filter: no
	// container, bridge, VPN or workload interfaces); nil allows all.
	Interfaces      func(string) bool
	IncludeLoopback bool
	// AllowSource, if set, refuses LAN connections from source addresses it
	// rejects before any handshake work (the agent drops its workload
	// subnets, spec/lan.md 6.2); nil allows all.
	AllowSource func(netip.Addr) bool
	// Addrs, if set, are bound instead of the filtered interface addresses.
	Addrs []netip.Addr
	// Advertise answers mDNS queries for the keyed name N(Cert) (5.2).
	Advertise bool
	// MaxSessions is the device-wide LAN cap (0 = 8, at most 64); LAN
	// sessions also count inside Config.Limits.MaxSessions.
	MaxSessions int
	// Cert is the device certificate, IssuerCert the certificate of its kid.
	Cert       lancred.Signed
	IssuerCert trustchain.SignedObject
	// Revoked is the renew list (replaces the held set); MinNBF the floor.
	Revoked []LANRevoked
	MinNBF  int64
	// Now is the device clock floor (spec/lan.md 4.3); the effective time is
	// max(wall clock, Now()). nil uses the wall clock.
	Now func() time.Time
	// ALPNHandlers are extra ALPNs on the same port (wave 8 rescue LAN).
	ALPNHandlers map[string]ALPNHandler
	// CustomerOff stops offering edgewire-lan (and ends its sessions with
	// DISABLED) while the listener and responder keep serving ALPNHandlers:
	// an internal LAN application is enabled independently of the
	// organisation's customer LAN setting. It needs at least one handler.
	CustomerOff bool
	// CertLess runs the listener (and, with Advertise, the responder) for
	// ALPNHandlers only, without a device certificate: an internal LAN
	// application that authenticates the device by its own means (local
	// mode). It needs CustomerOff, at least one handler and no Cert; the
	// customer ALPN is never offered and N(C) is never answered.
	CertLess bool
	// ExtraNames are fully qualified ".local." names the responder answers
	// beside N(Cert) while Advertise is set (at most 8), with the same
	// rules: A/AAAA only, unicast replies, the same rate limits.
	ExtraNames []string
	// OnLANBinding receives each LAN session's signed binding before its
	// observer is created, so the agent spools it ahead of the session's
	// first usage record (spec/lan.md 7.2). It must not block.
	OnLANBinding func(meter.LANBinding)
}

// LANStatus is a point-in-time LAN state for the device state document.
type LANStatus struct {
	Running        bool
	Addrs          []string
	Advertising    bool
	Reason         string // why not running/advertising: no_cert, cert_invalid, disabled
	CertEXP        int64
	IssuerCertEXP  int64
	RevokedHeld    int
	MinNBF         int64
	Sessions       int
	AdvertiseError string
}

// LANSessionInfo describes one live LAN session.
type LANSessionInfo struct {
	SID, CredentialID, Principal string
	Diagnostics                  Diagnostics
}

type lanServer struct {
	s      *Server
	cancel context.CancelFunc
	stopRV func()

	mu        sync.Mutex
	cfg       LANConfig
	cert      *lancred.DeviceCert // verified, nil = inert
	reason    string
	icEXP     int64
	revoked   map[string]int64
	minNBF    int64
	listeners map[string]*session.LANListener
	responder *discovery.Responder
	advErr    error
	expiry    *time.Timer
	sessions  map[string]*lanSession
	stopped   bool
	clock     atomic.Pointer[func() time.Time] // LANConfig.Now, read without mu
}

type lanSession struct {
	l         *lanServer
	sid       string
	cred      *lancred.Credential
	credBody  []byte
	certObj   lancred.Signed
	binding   Binding
	cancel    context.CancelFunc // ends the binding's resolve context
	services  func(string) (string, bool)
	payload   lanPayload
	mu        sync.Mutex
	conn      *session.Conn
	pending   session.ErrorCode // close requested before the session started
	admitted  bool
	started   bool
	released  bool
	unreg     sync.Once
	closeOnce sync.Once
}

// lanPayload forwards accounting to the session lifecycle once it exists
// (the observer is created only after the session authenticated).
type lanPayload struct {
	p atomic.Pointer[observation.Lifecycle]
}

func (x *lanPayload) Add(route string, tx bool, n int) {
	if l := x.p.Load(); l != nil {
		l.Add(route, tx, n)
	}
}
func (x *lanPayload) Total(tx bool) uint64 {
	if l := x.p.Load(); l != nil {
		return l.Total(tx)
	}
	return 0
}

func normalizeLAN(c LANConfig) (LANConfig, error) {
	if c.Trust == nil {
		return c, errors.New("device: LAN needs the device trust chain")
	}
	if c.Port == 0 {
		c.Port = DefaultLANPort
	}
	if c.Port < 1 || c.Port > 65535 {
		return c, errors.New("device: bad LAN port")
	}
	if c.MaxSessions == 0 {
		c.MaxSessions = DefaultLANMaxSessions
	}
	if c.MaxSessions < 1 || c.MaxSessions > MaxLANSessions {
		return c, errors.New("device: LAN max sessions must be 1..64")
	}
	for k, h := range c.ALPNHandlers {
		if k == "" || k == session.ALPNLAN || k == session.ALPNStandard || h == nil {
			return c, fmt.Errorf("device: bad extra LAN ALPN %q", k)
		}
	}
	if c.CustomerOff && len(c.ALPNHandlers) == 0 {
		return c, errors.New("device: LAN with the customer ALPN off needs another handler")
	}
	if c.CertLess && (!c.CustomerOff || len(c.Cert.Body) > 0) {
		return c, errors.New("device: certificate-less LAN needs CustomerOff and no certificate")
	}
	if len(c.ExtraNames) > discovery.MaxExtraNames {
		return c, errors.New("device: too many extra responder names")
	}
	return c, nil
}

// ServeLAN starts the LAN listener facade (spec/lan.md): one UDP port per
// bound address with QUIC Retry and ALPN demultiplexing, the keyed mDNS
// responder, and (with a NATS transport) cmd.<dev>.ew.lan.revoke. It runs
// until ctx ends, StopLAN or Close. LAN sessions use the Server's Resolve,
// Observe and session cap. Call UpdateLAN for later changes.
func (s *Server) ServeLAN(ctx context.Context, c LANConfig) error {
	c, err := normalizeLAN(c)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.closed || s.lan != nil {
		s.mu.Unlock()
		return errors.New("device: LAN already running or server closed")
	}
	ctx, cancel := context.WithCancel(ctx)
	l := &lanServer{s: s, cancel: cancel, listeners: map[string]*session.LANListener{}, sessions: map[string]*lanSession{}, revoked: map[string]int64{}}
	s.lan = l
	s.mu.Unlock()
	if r, ok := s.c.Signal.(interface {
		listenLANRevoke(string, func(LANRevocation)) (func(), error)
	}); ok {
		stop, err := r.listenLANRevoke(s.c.DeviceID, s.RevokeLAN)
		if err != nil {
			s.stopLAN(l)
			return err
		}
		l.stopRV = stop
	}
	if err := l.apply(c, true); err != nil && !errors.Is(err, errLANCert) {
		s.stopLAN(l)
		return err
	}
	go func() { <-ctx.Done(); s.stopLAN(l) }()
	return nil
}

// UpdateLAN applies new certificate, revocation, min_nbf, advertise,
// address, cap or handler settings without dropping sessions, except those
// whose credential is now revoked or below min_nbf (REVOKED), all of them
// when the certificate is gone or invalid (DISABLED) or names another
// organisation (REVOKED). Call it on every renew and network change. An
// invalid certificate leaves LAN inert and is returned as an error.
func (s *Server) UpdateLAN(c LANConfig) error {
	c, err := normalizeLAN(c)
	if err != nil {
		return err
	}
	s.mu.Lock()
	l := s.lan
	s.mu.Unlock()
	if l == nil {
		return errors.New("device: LAN not running")
	}
	return l.apply(c, true)
}

// RevokeLAN applies an online revocation: the id joins the held set until
// the next UpdateLAN replaces it, min_nbf only rises, and live sessions it
// covers end with REVOKED.
func (s *Server) RevokeLAN(r LANRevocation) {
	s.mu.Lock()
	l := s.lan
	s.mu.Unlock()
	if l == nil {
		return
	}
	l.mu.Lock()
	if r.ID != "" {
		l.revoked[r.ID] = 0
	}
	if r.MinNBF > l.minNBF {
		l.minNBF = r.MinNBF
	}
	l.mu.Unlock()
	l.enforce()
}

// RevokeLANCredential closes the credential's live sessions with REVOKED
// and refuses it from now on.
func (s *Server) RevokeLANCredential(id string) { s.RevokeLAN(LANRevocation{ID: id}) }

// StopLAN stops the listeners, the responder and the revoke subscription
// and ends every LAN session with DISABLED.
func (s *Server) StopLAN() { s.stopLAN(nil) }

// stopLAN stops the running LAN server if it is only (nil: any).
func (s *Server) stopLAN(only *lanServer) {
	s.mu.Lock()
	l := s.lan
	if l == nil || (only != nil && l != only) {
		s.mu.Unlock()
		return
	}
	s.lan = nil
	s.mu.Unlock()
	l.cancel()
	if l.stopRV != nil {
		l.stopRV()
	}
	l.mu.Lock()
	l.stopped = true
	l.setCert(nil, "disabled")
	ls := l.closeListenersLocked(nil)
	r := l.responder
	l.responder = nil
	all := l.liveLocked(func(*lanSession) bool { return true })
	l.mu.Unlock()
	for _, x := range all {
		x.endNow(session.Disabled, "lan disabled")
	}
	for _, x := range ls {
		_ = x.Close()
	}
	if r != nil {
		_ = r.Close()
	}
}

// LANStatus reports the LAN state.
func (s *Server) LANStatus() LANStatus {
	s.mu.Lock()
	l := s.lan
	s.mu.Unlock()
	if l == nil {
		return LANStatus{Reason: "disabled"}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	st := LANStatus{Running: len(l.listeners) > 0, Reason: l.reason, IssuerCertEXP: l.icEXP, RevokedHeld: len(l.revoked), MinNBF: l.minNBF, Sessions: len(l.sessions)}
	for a := range l.listeners {
		st.Addrs = append(st.Addrs, a)
	}
	sort.Strings(st.Addrs)
	if l.cert != nil {
		st.CertEXP = l.cert.EXP
		st.Advertising = l.cfg.Advertise && l.responder != nil && l.advErr == nil
	} else if l.cfg.CertLess && len(l.cfg.ExtraNames) > 0 {
		st.Advertising = l.cfg.Advertise && l.responder != nil && l.advErr == nil
	}
	if l.advErr != nil {
		st.AdvertiseError = l.advErr.Error()
	}
	return st
}

// LANSessions lists live LAN sessions (Sessions lists cloud sessions).
func (s *Server) LANSessions() []LANSessionInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []LANSessionInfo{}
	for id, e := range s.sessions {
		if e.lan != nil && e.conn != nil {
			out = append(out, LANSessionInfo{SID: id, CredentialID: e.lan.cred.ID, Principal: e.lan.cred.Principal, Diagnostics: diagnostics(e)})
		}
	}
	return out
}

var errLANCert = errors.New("device: LAN certificate")

func (l *lanServer) now() time.Time {
	t := time.Now()
	if f := l.clock.Load(); f != nil && *f != nil {
		if floor := (*f)(); floor.After(t) {
			return floor
		}
	}
	return t
}

// apply installs c; sessions it no longer admits end. With replace the
// revocation set and min_nbf are c's (a renew list replaces the held set);
// otherwise (certificate expiry re-check) the held state stays.
func (l *lanServer) apply(c LANConfig, replace bool) error {
	l.mu.Lock()
	if l.stopped {
		l.mu.Unlock()
		return errors.New("device: LAN stopped")
	}
	old := l.cert
	l.cfg = c
	clock := c.Now
	l.clock.Store(&clock)
	if replace {
		l.minNBF = c.MinNBF
		l.revoked = map[string]int64{}
		for _, r := range c.Revoked {
			l.revoked[r.ID] = r.EXP
		}
	}
	var certErr error
	cert, icEXP, err := l.verifyCert(c)
	switch {
	case len(c.Cert.Body) == 0 && c.CertLess:
		l.setCert(nil, "")
	case len(c.Cert.Body) == 0:
		l.setCert(nil, "no_cert")
	case err != nil:
		l.setCert(nil, "cert_invalid")
		certErr = fmt.Errorf("%w: %v", errLANCert, err)
	default:
		l.setCert(cert, "")
		l.icEXP = icEXP
	}
	var stale []*session.LANListener
	var bindErr error
	serving := l.cert != nil || c.CertLess
	if !serving {
		stale = l.closeListenersLocked(nil)
	} else {
		stale, bindErr = l.syncListenersLocked()
	}
	r := l.responder
	if r == nil && serving && c.Advertise {
		r = discovery.NewResponder(discovery.ResponderOptions{Filter: c.Interfaces, IncludeLoopback: c.IncludeLoopback})
		l.responder = r
	}
	advertise := l.cert
	var extra []string
	if !c.Advertise {
		advertise = nil
	} else if serving {
		extra = c.ExtraNames
	}
	orgChanged := old != nil && l.cert != nil && old.Org != l.cert.Org
	var ending []*lanSession
	if l.cert == nil || c.CustomerOff {
		ending = l.liveLocked(func(*lanSession) bool { return true })
	}
	l.mu.Unlock()
	for _, x := range ending {
		x.endNow(session.Disabled, "lan disabled")
	}
	for _, x := range stale {
		_ = x.Close()
	}
	if r != nil {
		aerr := r.Update(advertise, extra...)
		l.mu.Lock()
		l.advErr = aerr
		l.mu.Unlock()
		if aerr != nil && l.s.c.Logger != nil {
			l.s.c.Logger.Warn("lan responder", "err", aerr)
		}
	}
	if orgChanged {
		for _, x := range l.live(func(*lanSession) bool { return true }) {
			x.end(session.Revoked, "device certificate organisation changed")
		}
	}
	l.enforce()
	return errors.Join(certErr, bindErr)
}

func (l *lanServer) verifyCert(c LANConfig) (*lancred.DeviceCert, int64, error) {
	if len(c.Cert.Body) == 0 {
		return nil, 0, errors.New("no device certificate")
	}
	var ic *trustchain.SignedObject
	if len(c.IssuerCert.Body) > 0 {
		ic = &c.IssuerCert
	}
	cert, err := lancred.VerifyDeviceCert(c.Trust.ch, c.Cert, ic, l.now())
	if err != nil {
		return nil, 0, err
	}
	if cert.Dev != l.s.c.DeviceID || !cert.DevicePub.Equal(l.s.c.Key.Public()) {
		return nil, 0, errors.New("device certificate is not this device's")
	}
	var icEXP int64
	if ic != nil {
		if b, err := trustchain.DecodeCert(ic.Body); err == nil {
			icEXP = b.EXP
		}
	}
	return cert, icEXP, nil
}

// setCert records the verified certificate and arms its expiry; callers
// hold mu.
func (l *lanServer) setCert(c *lancred.DeviceCert, reason string) {
	l.cert, l.reason = c, reason
	if l.expiry != nil {
		l.expiry.Stop()
		l.expiry = nil
	}
	if c != nil {
		d := time.Until(time.Unix(c.EXP+lancred.Skew, 0))
		l.expiry = time.AfterFunc(d, func() {
			l.mu.Lock()
			cfg := l.cfg
			l.mu.Unlock()
			_ = l.apply(cfg, false)
		})
	}
}

func (l *lanServer) bindAddrs() ([]netip.Addr, error) {
	if len(l.cfg.Addrs) > 0 {
		return l.cfg.Addrs, nil
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || (i.Flags&net.FlagLoopback != 0 && !l.cfg.IncludeLoopback) || (l.cfg.Interfaces != nil && !l.cfg.Interfaces(i.Name)) {
			continue
		}
		as, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range as {
			n, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(n.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			// spec/lan.md 5.2: IPv4 and IPv6 ULA/global; no link-local IPv6.
			if (ip.Is6() && ip.IsLinkLocalUnicast()) || ip.IsMulticast() || ip.IsUnspecified() {
				continue
			}
			out = append(out, ip)
		}
	}
	return out, nil
}

func (l *lanServer) handlers() map[string]session.Handler {
	h := map[string]session.Handler{}
	if !l.cfg.CustomerOff {
		h[session.ALPNLAN] = session.LANHandler(session.LANServeConfig{Key: l.s.c.Key, VerifyCredential: l.verify, OnSession: l.onSession,
			CongestionControl: l.s.c.CongestionControl, Logger: l.s.c.Logger, Now: l.now})
	}
	for k, v := range l.cfg.ALPNHandlers {
		h[k] = v
	}
	return h
}

// syncListenersLocked binds missing addresses and returns listeners to
// close; callers hold mu.
func (l *lanServer) syncListenersLocked() ([]*session.LANListener, error) {
	addrs, err := l.bindAddrs()
	if err != nil {
		return nil, err
	}
	want := map[string]netip.AddrPort{}
	for _, a := range addrs {
		ap := netip.AddrPortFrom(a, uint16(l.cfg.Port)) // #nosec G115 -- 1..65535 checked
		want[ap.String()] = ap
	}
	stale := l.closeListenersLocked(want)
	h := l.handlers()
	var errs []error
	for k, ap := range want {
		if ln, ok := l.listeners[k]; ok {
			ln.SetHandlers(h)
			continue
		}
		uc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(ap))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		ln, err := session.ListenLAN(context.Background(), session.LANListenConfig{Conn: uc, Handlers: h, AllowSource: l.allowSource, CongestionControl: l.s.c.CongestionControl, Logger: l.s.c.Logger, Now: l.now})
		if err != nil {
			_ = uc.Close()
			errs = append(errs, err)
			continue
		}
		l.listeners[k] = ln
	}
	return stale, errors.Join(errs...)
}

// allowSource applies the current LANConfig.AllowSource, so UpdateLAN
// changes it for listeners already bound.
func (l *lanServer) allowSource(a netip.Addr) bool {
	l.mu.Lock()
	f := l.cfg.AllowSource
	l.mu.Unlock()
	return f == nil || f(a)
}

// closeListenersLocked removes listeners not in keep (nil: all).
func (l *lanServer) closeListenersLocked(keep map[string]netip.AddrPort) []*session.LANListener {
	var out []*session.LANListener
	for k, ln := range l.listeners {
		if _, ok := keep[k]; !ok {
			out = append(out, ln)
			delete(l.listeners, k)
		}
	}
	return out
}

func (l *lanServer) isRevokedLocked(c *lancred.Credential) bool {
	_, r := l.revoked[c.ID]
	return r || c.NBF < l.minNBF
}

func (l *lanServer) liveLocked(match func(*lanSession) bool) []*lanSession {
	var out []*lanSession
	for _, x := range l.sessions {
		if match(x) {
			out = append(out, x)
		}
	}
	return out
}

func (l *lanServer) live(match func(*lanSession) bool) []*lanSession {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.liveLocked(match)
}

// enforce ends sessions the current state no longer admits.
func (l *lanServer) enforce() {
	l.mu.Lock()
	disabled := l.cert == nil
	revoked := l.liveLocked(func(x *lanSession) bool { return l.isRevokedLocked(x.cred) })
	all := l.liveLocked(func(*lanSession) bool { return true })
	l.mu.Unlock()
	if disabled {
		for _, x := range all {
			x.end(session.Disabled, "lan disabled")
		}
		return
	}
	for _, x := range revoked {
		x.end(session.Revoked, "lan credential revoked")
	}
}

func lanRefuse(code session.ErrorCode, reason string) error {
	return &session.Error{Code: code, Reason: reason}
}

// verify is spec/lan.md section 4.1 rules 0 to 7.
func (l *lanServer) verify(ctx context.Context, sid string, a *lanauth.LANAuth, _ net.Addr) (*session.LANAccept, error) {
	l.mu.Lock()
	cert, certObj, ic, ch, off := l.cert, l.cfg.Cert, l.cfg.IssuerCert, l.cfg.Trust.ch, l.cfg.CustomerOff
	l.mu.Unlock()
	now := l.now()
	if cert == nil || off { // rule 0
		return nil, lanRefuse(session.Disabled, "lan disabled")
	}
	var icp *trustchain.SignedObject
	if len(ic.Body) > 0 {
		icp = &ic
	}
	if _, err := lancred.VerifyDeviceCert(ch, certObj, icp, now); err != nil {
		return nil, lanRefuse(session.Disabled, "device certificate: "+err.Error())
	}
	var carried *trustchain.SignedObject
	if len(a.IC.Body) > 0 {
		o := trustchain.SignedObject(a.IC)
		carried = &o
	}
	cred, pub, err := lancred.VerifyCredential(ch, trustchain.SignedObject(*a.Cred), carried, now) // rules 1-5
	if err == nil {
		l.mu.Lock()
		minNBF, revoked := l.minNBF, l.revoked
		_, isRevoked := revoked[cred.ID]
		l.mu.Unlock()
		err = cred.Admit(cert, minNBF, func(string) bool { return isRevoked }) // rules 5, 6
	}
	if err != nil {
		return nil, lanRefuse(session.ErrorCode(lancred.Code(err)), err.Error())
	}
	// The binding lives as long as the session (cancelled in release), not
	// the handshake: ctx is the handshake deadline and ends when it returns,
	// and a binding derived from it (the agent's workload lease) would end
	// the session right after it starts. A handshake abandoned during the
	// resolve still cancels it.
	bctx, bcancel := context.WithCancel(l.s.ctx)
	stop := context.AfterFunc(ctx, bcancel)
	b, err := l.s.c.Resolve(bctx, ResolveRequest{Application: cred.Application, SID: sid, Services: append([]string(nil), cred.Targets...), LAN: true}) // rule 7
	if !stop() {
		err = errors.Join(err, ctx.Err())
	}
	if err != nil || b == nil {
		if b != nil {
			b.Close()
		}
		bcancel()
		return nil, lanRefuse(session.TargetDenied, "targets not resolvable")
	}
	offered := map[string]bool{}
	for _, v := range b.Services() {
		offered[v.Name] = v.Protocol == "tcp" || v.Protocol == "udp"
	}
	for _, t := range cred.Targets {
		if !offered[t] {
			b.Close()
			bcancel()
			return nil, lanRefuse(session.TargetDenied, "target "+strconv.Quote(t)+" is not a LAN service")
		}
	}
	services := func(name string) (string, bool) {
		if !cred.HasTarget(name) {
			return "", false
		}
		for _, v := range b.Services() {
			if v.Name == name && (v.Protocol == "tcp" || v.Protocol == "udp") {
				return v.Protocol, true
			}
		}
		return "", false
	}
	x := &lanSession{l: l, sid: sid, cred: cred, credBody: append([]byte(nil), a.Cred.Body...), certObj: certObj, binding: b, cancel: bcancel, services: services}
	return &session.LANAccept{Policy: lanpolicy.New(sid, cred, a.Cred.Body, a.Cred.KID, pub, l.s.c.Key.Public()),
		Cert: lanauth.Object(certObj), IC: lanauth.Object(ic), Services: services, Binding: b.Done(), Payload: &x.payload,
		Admit: x.admit, OnClose: []func(){x.release}}, nil
}

// admit is rule 9: per-credential limits.sessions, the device LAN cap and
// the device-wide session cap shared with cloud sessions.
func (x *lanSession) admit() error {
	l, s := x.l, x.l.s
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped || l.cert == nil || l.cfg.CustomerOff {
		return lanRefuse(session.Disabled, "lan disabled")
	}
	if l.isRevokedLocked(x.cred) {
		return lanRefuse(session.Revoked, "lan credential revoked")
	}
	n := 0
	for _, o := range l.sessions {
		if o.cred.ID == x.cred.ID {
			n++
		}
	}
	if uint64(n) >= x.cred.Limits.Sessions { // #nosec G115 -- small count
		return lanRefuse(session.LimitExceeded, "credential session limit")
	}
	if len(l.sessions) >= l.cfg.MaxSessions {
		return lanRefuse(session.Busy, "lan session cap")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return lanRefuse(session.Disabled, "device closed")
	}
	if _, dup := s.sessions[x.sid]; dup || len(s.sessions) >= s.c.Limits.MaxSessions {
		return lanRefuse(session.Busy, "device session cap")
	}
	s.sessions[x.sid] = &entry{cancel: func() { x.end(session.Revoked, "device closed session") }, started: time.Now(), lan: x}
	s.wg.Add(1)
	l.sessions[x.sid] = x
	x.mu.Lock()
	x.admitted = true
	x.mu.Unlock()
	return nil
}

// release is the engine's OnClose: on refusal before start and at the
// end of a started session.
func (x *lanSession) release() {
	x.mu.Lock()
	x.released = true
	started := x.started
	x.mu.Unlock()
	x.binding.Close()
	x.cancel()
	if !started {
		x.unregister()
	}
}

func (x *lanSession) unregister() {
	x.unreg.Do(func() {
		x.mu.Lock()
		admitted := x.admitted
		x.mu.Unlock()
		if !admitted {
			return
		}
		l, s := x.l, x.l.s
		l.mu.Lock()
		delete(l.sessions, x.sid)
		l.mu.Unlock()
		s.mu.Lock()
		delete(s.sessions, x.sid)
		s.mu.Unlock()
		s.wg.Done()
	})
}

// end closes the session with code (once, asynchronously); before start it
// is deferred to onSession.
func (x *lanSession) end(code session.ErrorCode, reason string) { x.close(code, reason, false) }

// endNow closes synchronously: the caller is about to close the listener
// whose transport carries the session.
func (x *lanSession) endNow(code session.ErrorCode, reason string) { x.close(code, reason, true) }

func (x *lanSession) close(code session.ErrorCode, reason string, sync bool) {
	x.mu.Lock()
	c := x.conn
	if c == nil {
		x.pending = code
	}
	x.mu.Unlock()
	if c == nil {
		return
	}
	x.closeOnce.Do(func() {
		run := func() {
			if code == session.Revoked {
				_ = c.Revoke(reason)
			} else {
				_ = c.Close(code, reason)
			}
		}
		if sync {
			run()
		} else {
			go run()
		}
	})
}

func (l *lanServer) onSession(c *session.Conn) {
	sid := c.Identity().SID
	l.mu.Lock()
	x := l.sessions[sid]
	cfg := l.cfg
	l.mu.Unlock()
	if x == nil {
		_ = c.Close(session.Internal, "unregistered lan session")
		return
	}
	x.mu.Lock()
	if x.released {
		x.mu.Unlock()
		return
	}
	x.started, x.conn = true, c
	pending := x.pending
	x.mu.Unlock()
	s := l.s
	if cfg.OnLANBinding != nil {
		b := meter.LANBinding{SID: sid, Dev: s.c.DeviceID, CredID: x.cred.ID, CredSHA256: meter.BodySHA256(x.credBody), CertSHA256: meter.BodySHA256(x.certObj.Body), StartedAt: l.now().Unix(), Cert: x.certObj}
		if err := meter.SignLANBinding(s.c.Key, &b); err != nil {
			_ = c.Close(session.Internal, "lan binding")
			x.unregister()
			return
		}
		cfg.OnLANBinding(b)
	}
	var observer observation.PayloadObserver
	var finish func()
	if s.c.Observe != nil {
		var err error
		if observer, finish, err = s.c.Observe(observation.SessionMeta{SID: sid, Org: x.cred.Org, Dev: s.c.DeviceID, Application: x.cred.Application}); err != nil {
			_ = c.Close(session.Internal, "observer")
			x.unregister()
			return
		}
	}
	life := observation.New(context.Background(), observer, finish)
	x.payload.p.Store(life)
	own := observation.Own(c, life)
	s.mu.Lock()
	e := s.sessions[sid]
	if e != nil {
		e.conn = own
	}
	s.mu.Unlock()
	if e != nil {
		go s.events(own, e)
	}
	life.Go(func() { s.streams(life.Context(), own, x.binding, x.services) })
	life.Go(func() { s.flows(life.Context(), own, x.binding) })
	go func() {
		<-c.Done()
		_ = own.Close(session.OK, "") // joins the observer's Finish
		x.unregister()
	}()
	if pending != session.OK {
		x.end(pending, "lan session ended")
	}
}
