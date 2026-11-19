package rescue

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/device"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/discovery"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/lancred"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/trustchain"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/path"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/session"
	engine "github.com/AdmrlOS/admiral-edgewire-platform/internal/rescue"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescue/stdio"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescuelan"
	"github.com/AdmrlOS/admiral-edgewire-platform/issuer"
)

// Rescue LAN wire constants (private; never in the public SDK).
const (
	ALPNLAN             = rescuelan.ALPN
	DomainLANCredential = rescuelan.DomainCredential
	DomainLANAuth       = rescuelan.DomainAuth
	DomainLANSession    = rescuelan.DomainSession
	LANSIDPrefix        = rescuelan.SIDPrefix
	MaxLANAdminLifetime = rescuelan.MaxAdminLifetime
	MaxLANLifetime      = rescuelan.MaxLifetime
	DefaultLANAdminTTL  = rescuelan.DefaultAdminTTL
	DefaultLANTTL       = rescuelan.DefaultTTL
)

// LANCredential is the rescue LAN credential body v1.
type LANCredential = rescuelan.Credential

// LANPolicy is the renew field rescue_lan_policy (applied as a veto only).
type LANPolicy = rescuelan.Policy

// LANSessionRecord is the device-signed rescue LAN session record
// (edge.<dev>.rescue.lan).
type LANSessionRecord = rescuelan.SessionRecord

// LANObject is a minted credential with the issuer certificate of its
// signing key and its (possibly clamped) exp.
type LANObject = issuer.LANObject

var (
	// DecodeLANCredential strictly decodes a credential body (no signatures).
	DecodeLANCredential = rescuelan.DecodeCredential
	// DecodeLANPolicy strictly decodes rescue_lan_policy (CBOR).
	DecodeLANPolicy = rescuelan.DecodePolicy
	// LANCode maps a rescue LAN verification error to its close code.
	LANCode = rescuelan.Code

	ErrLANMalformed = rescuelan.ErrMalformed
	ErrLANUntrusted = rescuelan.ErrUntrusted
	ErrLANBounds    = rescuelan.ErrBounds
	ErrLANExpired   = rescuelan.ErrExpired
	ErrLANRevoked   = rescuelan.ErrRevoked
	ErrLANScope     = rescuelan.ErrScope
	ErrLANDenied    = rescuelan.ErrDenied
	ErrLANVeto      = rescuelan.ErrVeto
)

// LANErrorCode reports the session close code carried by a DialLAN or
// session error (GRANT_INVALID 1, GRANT_EXPIRED 2, REVOKED 3,
// TARGET_DENIED 4, NO_PATH 7, AUTH_FAILED 8, BUSY 10, DISABLED 11).
func LANErrorCode(err error) (uint16, bool) {
	var e *session.Error
	if errors.As(err, &e) {
		return uint16(e.Code), true
	}
	return 0, false
}

// LANCredentialIDOf returns the id of a minted credential ("" if its body
// does not decode).
func LANCredentialIDOf(o *LANObject) string {
	if o == nil {
		return ""
	}
	c, err := rescuelan.DecodeCredential(o.Signed.Body)
	if err != nil {
		return ""
	}
	return c.ID
}

// NewLANCredentialID returns a fresh rl_ id.
func NewLANCredentialID() (string, error) {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return rescuelan.SIDPrefix + hex.EncodeToString(b), nil
}

// LANCredentialParams is what the backend authorised (section 4). ID is
// generated when empty; lists are sorted here. TTL defaults to 12 h with an
// admin application and 24 h otherwise and is clamped to the section 3
// bound (24 h admin, 7 d otherwise; the backend applies the org lan_max_ttl
// for exec/files first) and to the signing issuer certificate.
type LANCredentialParams struct {
	ID, Org, Principal string
	Staff              bool
	HolderPub          identity.PublicKey
	Devs, Fleets       []string
	Apps, Services     []string
	DevMaxLife         time.Duration
	TTL                time.Duration
}

const lanBackdate = 60

func sorted(v []string) []string {
	out := append([]string{}, v...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// MintLANCredential signs a rescue LAN credential with the certified
// rescue-scope key iss would pick (legacy-only and standard keys are
// refused with issuer.ErrNoCertifiedKey), exp clamped to its issuer
// certificate. The backend persists the durable record before returning it.
func MintLANCredential(iss *issuer.Issuer, p LANCredentialParams) (*LANObject, *LANCredential, error) {
	if iss == nil {
		return nil, nil, errors.New("rescue: no issuer")
	}
	if p.ID == "" {
		id, err := NewLANCredentialID()
		if err != nil {
			return nil, nil, err
		}
		p.ID = id
	}
	c := LANCredential{V: rescuelan.Version, ID: p.ID, Scope: rescuelan.Scope, Principal: p.Principal, Staff: p.Staff, Org: p.Org, HolderPub: p.HolderPub,
		Devs: sorted(p.Devs), Fleets: sorted(p.Fleets), Apps: sorted(p.Apps), Services: sorted(p.Services), DevMaxLife: uint64(max(p.DevMaxLife, 0) / time.Second)}
	ttl, bound := p.TTL, c.MaxLifetime()
	if ttl <= 0 {
		ttl = rescuelan.DefaultTTL
		if c.Admin() {
			ttl = rescuelan.DefaultAdminTTL
		}
	}
	n := int64(ttl / time.Second)
	if n > bound-lanBackdate {
		n = bound - lanBackdate
	}
	now := iss.Now()
	t := now.Unix()
	s, err := iss.CertifiedSigner(ScopeRescue, now, t+n)
	if err != nil {
		return nil, nil, err
	}
	c.NBF, c.EXP = t-lanBackdate, s.EXP
	o, err := rescuelan.Sign(s.Issuer.Key, *s.Cert, c)
	if err != nil {
		return nil, nil, err
	}
	return &LANObject{Signed: o, IssuerCert: *s.Cert, EXP: c.EXP}, &c, nil
}

// VerifyLANCredential verifies a rescue LAN credential offline against
// certified rescue entries of ch (or the carried issuer certificate ic,
// verified to ch's rescue roots and revocation state): signatures, body,
// bounds, exp <= IC.exp and validity at now. Standard and legacy entries
// never verify it. CLIs use it to validate their store.
func VerifyLANCredential(ch *Chain, o trustchain.SignedObject, ic *trustchain.SignedObject, now time.Time) (*LANCredential, error) {
	if ch == nil {
		return nil, rescuelan.ErrUntrusted
	}
	c, _, err := rescuelan.Verify(ch, o, ic, now)
	return c, err
}

// VerifyLANSession is the backend's admission check of a session record
// minus its own lookups: the record form and device signature with its
// carried device certificate's device_pub, the certificate signed by one of
// iss's certified standard keys (expired or revoked ones included) and
// cert.dev == record.dev. The caller checks dev against the publishing
// subject, cred_sha256 against rescue_lan_credentials and cert.org against
// the record's org, and flags revoked_use.
func VerifyLANSession(iss *issuer.Issuer, r LANSessionRecord) (*lancred.DeviceCert, error) {
	if iss == nil {
		return nil, errors.New("rescue: no issuer")
	}
	cert, err := iss.VerifyOwnDeviceCert(r.Cert)
	if err != nil {
		return nil, err
	}
	if cert.Dev != r.Dev {
		return nil, fmt.Errorf("%w: record device differs from its certificate", rescuelan.ErrMalformed)
	}
	if err := rescuelan.VerifyRecord(r, cert.DevicePub); err != nil {
		return nil, err
	}
	return cert, nil
}

// LANSessionInfo describes an admitted rescue LAN session.
type LANSessionInfo struct {
	// SID is the rl_ session id; DispatchID the cloud-style id of the same
	// session for the application (wx_, ssh_, wd_, dv_, wf_ + the same 20
	// hex), so existing per-application handlers dispatch unchanged.
	SID, DispatchID string
	App, Service    string
	CredID          string
	// CredSHA256 is the record's cred_sha256 (lower-case hex SHA-256 of
	// the credential body), so a record rebuilt after a crash still matches
	// the backend's credential record.
	CredSHA256     string
	Principal, Org string
	Staff          bool
	StartedAt      time.Time
	// End is when the session ends at the latest (credential exp, dev cap).
	End time.Time
}

// LANDeviceState is what the device holds right now (LANServerConfig.State).
type LANDeviceState struct {
	// Enabled is rescue LAN enablement (on by default; false only after a
	// staff off switch, rescue_lan.enabled false).
	Enabled bool
	// Cert is the device certificate, IssuerCert the certificate of its kid.
	Cert, IssuerCert trustchain.SignedObject
	// Policy is the last rescue_lan_policy (nil = never received).
	Policy *LANPolicy
	// SSHDisabled is the live fleet SSH switch (agent ssh.Disabled()).
	SSHDisabled bool
	// MinNBF and Revoked are rescue_lan.min_nbf and rescue_lan.revoked plus
	// online revocations.
	MinNBF  int64
	Revoked map[string]bool
}

// LANServerConfig configures NewLANServer. State, Admit and OnSession are
// required.
type LANServerConfig struct {
	DeviceID string
	Key      *identity.Keypair
	// Trust is the device's rescue chain (credentials), DeviceTrust its
	// standard chain (the device certificate).
	Trust       *Chain
	DeviceTrust *device.Trust
	// State is read on every admission and every Enforce; it must be cheap,
	// safe for concurrent use and must not call back into the server. The
	// returned values are copied before use.
	State func() LANDeviceState
	// Admit takes a rescue slot (counted with cloud rescue sessions against
	// RescueSlots) for an authenticated, verified session before the device
	// answers; an error refuses it with BUSY (or its *session.Error code).
	// release runs exactly once when the session or the refusal ends.
	Admit func(LANSessionInfo) (release func(), err error)
	// Targets, if it returns non-nil, serves the session's streams with
	// those stdio targets (as Accept does; admin-ssh). Otherwise OnSession
	// serves AcceptStream itself.
	Targets func(LANSessionInfo) Targets
	// OnSession receives each established session; it owns the session
	// (cloud dispatch: serveExec, devsync). It must not block for long.
	OnSession func(*Session, LANSessionInfo)
	// OnStart runs before OnSession (persist a start marker); OnEnd
	// receives the signed session record when the session ended, for
	// spooling to edge.<dev>.rescue.lan. Neither may block.
	OnStart func(LANSessionInfo)
	OnEnd   func(LANSessionRecord)
	// Now is the device clock floor; the effective time is max(wall, Now()).
	Now               func() time.Time
	MaxStdio          int
	CongestionControl string
	Logger            *slog.Logger
}

// LANServer serves ALPN admrl-rescue-lan on the shared LAN listener.
type LANServer struct {
	c    LANServerConfig
	mu   sync.Mutex
	live map[string]*lanLive
}

type lanLive struct {
	info    LANSessionInfo
	acc     *rescuelan.Accepted
	cert    *lancred.DeviceCert
	certObj trustchain.SignedObject
	mu      sync.Mutex
	conn    *session.Conn
	pending session.ErrorCode
	reason  string
	timer   *time.Timer
	end     int64
}

// NewLANServer validates cfg. Register srv.Handler() under ALPNLAN in
// device.LANConfig.ALPNHandlers (with CustomerOff when the organisation's
// customer LAN is off).
func NewLANServer(cfg LANServerConfig) (*LANServer, error) {
	if cfg.Key == nil || cfg.Trust == nil || cfg.DeviceTrust == nil || cfg.State == nil || cfg.Admit == nil || cfg.OnSession == nil || cfg.DeviceID == "" {
		return nil, errors.New("rescue: LAN server needs device id, key, both chains, State, Admit and OnSession")
	}
	return &LANServer{c: cfg, live: map[string]*lanLive{}}, nil
}

func (s *LANServer) now() time.Time {
	t := time.Now()
	if s.c.Now != nil {
		if f := s.c.Now(); f.After(t) {
			return f
		}
	}
	return t
}

// state is section 5 step 0 plus the live inputs of steps 3 to 5.
func (s *LANServer) state(now time.Time) (*rescuelan.DeviceState, error) {
	st := s.c.State()
	if !st.Enabled {
		return nil, &session.Error{Code: session.Disabled, Reason: "rescue lan disabled"}
	}
	var ic *trustchain.SignedObject
	if len(st.IssuerCert.Body) > 0 {
		ic = &st.IssuerCert
	}
	cert, err := lancred.VerifyDeviceCert(s.c.DeviceTrust.Chain(), st.Cert, ic, now)
	if err != nil || cert.Dev != s.c.DeviceID || !cert.DevicePub.Equal(s.c.Key.Public()) {
		return nil, &session.Error{Code: session.Disabled, Reason: "no valid device certificate"}
	}
	revoked := make(map[string]bool, len(st.Revoked))
	for k, v := range st.Revoked {
		revoked[k] = v
	}
	return &rescuelan.DeviceState{Cert: cert, CertObj: st.Cert, IC: st.IssuerCert, Policy: st.Policy, SSHDisabled: st.SSHDisabled, MinNBF: st.MinNBF,
		Revoked: func(id string) bool { return revoked[id] }}, nil
}

func dispatchID(app, sid string) string {
	p, _ := engine.SIDPrefix(app)
	return p + strings.TrimPrefix(sid, rescuelan.SIDPrefix)
}

func (s *LANServer) info(a *rescuelan.Accepted) LANSessionInfo {
	return LANSessionInfo{SID: a.SID, DispatchID: dispatchID(a.App, a.SID), App: a.App, Service: a.Service, CredID: a.Cred.ID,
		CredSHA256: rescuelan.BodySHA256(a.CredBody), Principal: a.Cred.Principal, Org: a.Cred.Org, Staff: a.Cred.Staff, StartedAt: a.Start, End: time.Unix(a.End, 0)}
}

// Handler is the ALPN handler for device.LANConfig.ALPNHandlers.
func (s *LANServer) Handler() device.ALPNHandler {
	return session.LANHandler(session.LANServeConfig{Key: s.c.Key, ALPN: rescuelan.ALPN, Exchange: s.exchange, OnSession: s.onSession,
		CongestionControl: s.c.CongestionControl, Logger: s.c.Logger, Now: s.now})
}

func (s *LANServer) exchange(_ context.Context, ctrl io.ReadWriter, ch session.LANChannel) (*session.LANAccept, error) {
	now := s.now()
	var st *rescuelan.DeviceState
	acc, release, err := rescuelan.DeviceExchange(ctrl, ch, s.c.Key, s.c.Trust, func() (*rescuelan.DeviceState, error) {
		var err error
		st, err = s.state(now)
		return st, err
	}, now, func(a *rescuelan.Accepted) (func(), error) {
		s.mu.Lock()
		_, dup := s.live[a.SID]
		s.mu.Unlock()
		if dup {
			return nil, &session.Error{Code: session.Busy, Reason: "duplicate session"}
		}
		r, err := s.c.Admit(s.info(a))
		if err != nil {
			return nil, err
		}
		x := &lanLive{info: s.info(a), acc: a, cert: st.Cert, certObj: st.CertObj, end: a.End}
		s.mu.Lock()
		s.live[a.SID] = x
		s.mu.Unlock()
		var once sync.Once
		return func() {
			once.Do(func() {
				s.mu.Lock()
				if s.live[a.SID] == x {
					delete(s.live, a.SID)
				}
				s.mu.Unlock()
				x.mu.Lock()
				if x.timer != nil {
					x.timer.Stop()
				}
				x.mu.Unlock()
				if r != nil {
					r()
				}
			})
		}, nil
	})
	if err != nil {
		return nil, err
	}
	target, _ := engine.Target(acc.App)
	return &session.LANAccept{Policy: acc.Authority, Services: func(t string) (string, bool) { return session.ProtoStdio, t == target },
		OnClose: []func(){release}}, nil
}

func (s *LANServer) onSession(c *session.Conn) {
	sid := c.Identity().SID
	s.mu.Lock()
	x := s.live[sid]
	s.mu.Unlock()
	if x == nil {
		_ = c.Close(session.Internal, "unregistered rescue lan session")
		return
	}
	x.mu.Lock()
	x.conn = c
	pending, reason := x.pending, x.reason
	x.timer = time.AfterFunc(time.Until(time.Unix(x.end, 0)), func() { _ = c.Close(session.GrantExpired, "rescue lan session ended") })
	x.mu.Unlock()
	if pending != session.OK {
		closeLAN(c, pending, reason)
		return
	}
	info := x.info
	if s.c.OnStart != nil {
		s.c.OnStart(info)
	}
	target, _ := engine.Target(info.App)
	rs := &Session{conn: c, target: target}
	go func() {
		<-c.Done()
		if s.c.OnEnd == nil {
			return
		}
		r := LANSessionRecord{SID: sid, Dev: s.c.DeviceID, CredID: info.CredID, CredSHA256: info.CredSHA256, App: info.App, Service: info.Service,
			StartedAt: info.StartedAt.Unix(), EndedAt: max(s.now().Unix(), info.StartedAt.Unix()), Cert: x.certObj}
		if err := rescuelan.SignRecord(s.c.Key, &r); err == nil {
			s.c.OnEnd(r)
		} else if s.c.Logger != nil {
			s.c.Logger.Warn("rescue lan session record", "err", err)
		}
	}()
	if s.c.Targets != nil {
		if ts := s.c.Targets(info); ts != nil {
			go func() { _ = stdio.Serve(context.Background(), c, ts, stdio.Options{MaxStdio: s.c.MaxStdio}) }()
		}
	}
	s.c.OnSession(rs, info)
}

func closeLAN(c *session.Conn, code session.ErrorCode, reason string) {
	if code == session.Revoked {
		_ = c.Revoke(reason)
		return
	}
	_ = c.Close(code, reason)
}

// Enforce re-evaluates every live session against the current State and
// ends those it no longer admits: revoked or below min_nbf (REVOKED), a
// veto such as consent withdrawn, SSH switched off or dev sessions
// forbidden, rescue LAN disabled or the device certificate gone (DISABLED).
// A lowered dev_session_max_life moves the end of dev sessions earlier.
// Call it on every renew, policy or SSH switch change and online
// revocation.
func (s *LANServer) Enforce() {
	now := s.now()
	st, stErr := s.state(now)
	s.mu.Lock()
	all := make([]*lanLive, 0, len(s.live))
	for _, x := range s.live {
		all = append(all, x)
	}
	s.mu.Unlock()
	for _, x := range all {
		code, reason := session.OK, ""
		if stErr != nil {
			code, reason = session.Disabled, "rescue lan disabled"
		} else if err := x.acc.Cred.Admit(st.Cert, rescuelan.Request{App: x.acc.App, Service: x.acc.Service, Policy: st.Policy, SSHDisabled: st.SSHDisabled,
			MinNBF: st.MinNBF, Revoked: st.Revoked}); err != nil {
			code, reason = rescuelan.Code(err), err.Error()
			if code != session.Revoked {
				code = session.Disabled
			}
		}
		x.mu.Lock()
		c := x.conn
		if code != session.OK && c == nil {
			x.pending, x.reason = code, reason
		}
		if code == session.OK && stErr == nil {
			if end := x.acc.Cred.SessionEnd(x.acc.App, st.Policy, st.Cert, x.acc.Start); end < x.end {
				x.end = end
				if x.timer != nil {
					x.timer.Reset(time.Until(time.Unix(end, 0)))
				}
			}
		}
		x.mu.Unlock()
		if code != session.OK && c != nil {
			go closeLAN(c, code, reason)
		}
	}
}

// Revoke ends the live sessions of credential id with REVOKED (online
// revocation, cmd.<dev>.rescue.lan.revoke); the caller also adds id to the
// held set that State returns.
func (s *LANServer) Revoke(id string) {
	s.mu.Lock()
	var hit []*lanLive
	for _, x := range s.live {
		if x.info.CredID == id {
			hit = append(hit, x)
		}
	}
	s.mu.Unlock()
	for _, x := range hit {
		x.mu.Lock()
		c := x.conn
		if c == nil {
			x.pending, x.reason = session.Revoked, "rescue lan credential revoked"
		}
		x.mu.Unlock()
		if c != nil {
			go closeLAN(c, session.Revoked, "rescue lan credential revoked")
		}
	}
}

// Sessions lists live rescue LAN sessions.
func (s *LANServer) Sessions() []LANSessionInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]LANSessionInfo, 0, len(s.live))
	for _, x := range s.live {
		out = append(out, x.info)
	}
	return out
}

// LANDialOptions configures DialLAN. Key, Credential, Device, App and
// DeviceTrust are required.
type LANDialOptions struct {
	// Key is the holder key the credential was issued to.
	Key *identity.Keypair
	// Credential and the issue response's DeviceCerts and IssuerCerts.
	Credential  trustchain.SignedObject
	DeviceCerts []trustchain.SignedObject
	IssuerCerts []trustchain.SignedObject
	// DeviceTrust is the client's standard chain (device certificates are
	// standard-scope objects, spec/lan.md 4.2).
	DeviceTrust *trustchain.Chain
	Device      string
	App         string
	Service     string
	// Addr is an explicit host[:port] hint (--lan-addr), tried after the
	// keyed mDNS name; LastAddr the last working address (ip:port), tried
	// last.
	Addr, LastAddr string
	// OnConnected receives the working address and the device's in-band
	// certificate (with its issuer certificate) for the caller's store.
	OnConnected     func(addr netip.AddrPort, cert, ic trustchain.SignedObject)
	IncludeLoopback bool
	// Timeout bounds each attempt (default 10 s).
	Timeout           time.Duration
	CongestionControl string
	Logger            *slog.Logger
	Now               func() time.Time
}

func icFor(certs []trustchain.SignedObject, kid string) trustchain.SignedObject {
	for _, c := range certs {
		if b, err := trustchain.DecodeCert(c.Body); err == nil && b.KID == kid {
			return c
		}
	}
	return trustchain.SignedObject{}
}

type lanAttempt struct {
	addr netip.AddrPort
	disc []byte
}

// DialLAN opens a rescue LAN session (ALPN admrl-rescue-lan) for o.App to
// o.Device: by the keyed mDNS name of the stored device certificate, then
// o.Addr, then o.LastAddr. The returned Session has the cloud API
// (OpenStream on the application's target, Done, Close); Renew is refused
// (no renewal on LAN).
func DialLAN(ctx context.Context, o LANDialOptions) (*Session, error) {
	if o.Key == nil || o.DeviceTrust == nil || o.Device == "" || o.App == "" || len(o.Credential.Body) == 0 {
		return nil, errors.New("rescue: DialLAN needs key, credential, device trust, device and app")
	}
	now := time.Now()
	if o.Now != nil {
		now = o.Now()
	}
	cred, err := rescuelan.DecodeCredential(o.Credential.Body)
	if err != nil {
		return nil, err
	}
	if err := cred.Check(); err != nil {
		return nil, err
	}
	if !cred.HasApp(o.App) {
		return nil, fmt.Errorf("%w: credential does not carry %q", rescuelan.ErrDenied, o.App)
	}
	if now.Unix()-rescuelan.Skew >= cred.EXP {
		return nil, fmt.Errorf("%w: credential expired", rescuelan.ErrExpired)
	}
	target, _ := engine.Target(o.App)
	// The stored certificate of the device gives N(C), lan_port and disc.
	var cert *lancred.DeviceCert
	for _, c := range o.DeviceCerts {
		ic := icFor(o.IssuerCerts, c.KID)
		var icp *trustchain.SignedObject
		if len(ic.Body) > 0 {
			icp = &ic
		}
		if dc, err := lancred.VerifyDeviceCert(o.DeviceTrust, c, icp, now); err == nil && dc.Dev == o.Device && dc.Org == cred.Org {
			cert = dc
			break
		}
	}
	port := uint16(lancred.DefaultLANPort)
	var attempts []lanAttempt
	if cert != nil {
		port = uint16(cert.LANPort) // #nosec G115 -- 1..65535 checked by lancred
		if addrs, err := discovery.Resolve(ctx, cert, discovery.ResolveOptions{IncludeLoopback: o.IncludeLoopback}); err == nil {
			for _, a := range addrs {
				attempts = append(attempts, lanAttempt{netip.AddrPortFrom(a, port), cert.Disc})
			}
		}
	}
	if o.Addr != "" {
		host, p, err := net.SplitHostPort(o.Addr)
		hp := port
		if err != nil {
			host = strings.Trim(o.Addr, "[]")
		} else if n, err := strconv.ParseUint(p, 10, 16); err == nil && n > 0 {
			hp = uint16(n)
		}
		if ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host); err == nil {
			for _, ip := range ips {
				attempts = append(attempts, lanAttempt{netip.AddrPortFrom(ip.Unmap(), hp), nil})
			}
		}
	}
	if a, err := netip.ParseAddrPort(o.LastAddr); err == nil {
		attempts = append(attempts, lanAttempt{a, nil})
	}
	if len(attempts) == 0 {
		return nil, &session.Error{Code: session.NoPath, Reason: "device not found on the LAN"}
	}
	credIC := icFor(o.IssuerCerts, o.Credential.KID)
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	var first error
	for _, at := range attempts {
		c, err := dialLANOnce(ctx, o, cred, credIC, at, timeout)
		if err == nil {
			return &Session{conn: c, target: target}, nil
		}
		if first == nil || errors.Is(first, context.DeadlineExceeded) {
			first = err
		}
		var se *session.Error
		if ctx.Err() != nil || (errors.As(err, &se) && se.Code != session.NoPath && se.Code != session.AuthFailed && se.Code != session.Internal) {
			return nil, err // the device answered and refused: do not try elsewhere
		}
	}
	return nil, first
}

func dialLANOnce(ctx context.Context, o LANDialOptions, cred *LANCredential, credIC trustchain.SignedObject, at lanAttempt, timeout time.Duration) (*session.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	up, err := path.DialUDP(ctx, net.UDPAddrFromAddrPort(at.addr))
	if err != nil {
		return nil, err
	}
	p := rescuelan.ClientParams{Key: o.Key, Cred: o.Credential, CredIC: credIC, App: o.App, Service: o.Service, Device: o.Device, Org: cred.Org, Disc: at.disc,
		Std: o.DeviceTrust, Now: o.Now}
	if o.OnConnected != nil {
		addr := at.addr
		p.OnCert = func(cert, ic trustchain.SignedObject) { o.OnConnected(addr, cert, ic) }
	}
	return session.Dial(ctx, session.Config{Key: o.Key, Policy: rescuelan.ClientAuthority(o.App, cred, o.Credential.Body, o.Credential.KID),
		ALPN: rescuelan.ALPN, AuthMode: session.AuthLAN, Path: up, HandshakeTimeout: timeout,
		LAN: &session.LANClient{Exchange: func(_ context.Context, ctrl io.ReadWriter, ch session.LANChannel) (string, identity.PublicKey, error) {
			return rescuelan.ClientExchange(ctrl, ch, p)
		}},
		CongestionControl: o.CongestionControl, Logger: o.Logger})
}
