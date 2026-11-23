// Package local is Admiral's INTERNAL local mode API (standalone-build
// Addendum D4): the private ALPN admrl-local on the shared LAN port, a
// build root credential verified by an unclaimed device before it sends
// anything, a self-signed device certificate the client pins on first
// contact, and query-only keyed mDNS discovery. Consumers: the device agent
// (NewServer) and the admrl CLI (MintCredential, Dial, Discover).
//
// It is never part of the public SDK; the customer path and rescue never
// link it and it never links rescue (internal/layering).
package local

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/device"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/trustchain"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/path"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/session"
	impl "github.com/AdmrlOS/admiral-edgewire-platform/internal/localmode"
)

// Wire constants (equal to admrl-core api/localmode v0.1.7; private, never
// in the public SDK).
const (
	ALPN              = impl.ALPN
	DomainCredential  = impl.DomainCredential
	DomainAuth        = impl.DomainAuth
	DomainDevice      = impl.DomainDevice
	DomainMinNBF      = impl.DomainMinNBF
	BuildLabelDomain  = impl.BuildLabelDomain
	DeviceLabelDomain = impl.DeviceLabelDomain
	SIDPrefix         = impl.SIDPrefix

	DefaultCredentialTTL = impl.DefaultCredentialTTL
	MaxCredentialTTL     = impl.MaxCredentialTTL
	MaxCredentialDevs    = impl.MaxCredentialDevs
	DefaultPort          = impl.DefaultLANPort
	DiscoverBudget       = impl.DiscoverBudget
)

// Stream targets of a local session (OpenStream / AcceptStream).
const (
	TargetControl = impl.TargetControl // control channel: one CBOR op per stream
	TargetExec    = impl.TargetExec
	TargetFiles   = impl.TargetFiles
	TargetDev     = impl.TargetDev
	TargetForward = impl.TargetForward
)

// Close codes a refused Dial or an ended session carries (ErrorCode).
const (
	CodeGrantInvalid uint16 = uint16(session.GrantInvalid) // credential not signed by the device's root, malformed, wrong device
	CodeGrantExpired uint16 = uint16(session.GrantExpired)
	CodeRevoked      uint16 = uint16(session.Revoked) // below min_nbf, or local mode ended (claim)
	CodeAuthFailed   uint16 = uint16(session.AuthFailed)
	CodeBusy         uint16 = uint16(session.Busy)
	CodeDisabled     uint16 = uint16(session.Disabled)
)

// Root is local-root.json; identical fields to admrl-core localmode.Root,
// so local.Root(coreRoot) converts.
type Root = impl.Root

// Signed is the signed envelope of a credential, device certificate or
// min_nbf object.
type Signed = trustchain.SignedObject

// Credential is the local credential body v1; DeviceCert the device's
// self-signed certificate body; CredentialParams what MintCredential signs.
type (
	Credential       = impl.Credential
	DeviceCert       = impl.DeviceCert
	CredentialParams = impl.CredentialParams
)

var (
	ErrMalformed   = impl.ErrMalformed
	ErrUntrusted   = impl.ErrUntrusted
	ErrSignature   = impl.ErrSignature
	ErrBounds      = impl.ErrBounds
	ErrNotYetValid = impl.ErrNotYetValid
	ErrExpired     = impl.ErrExpired
	ErrRevoked     = impl.ErrRevoked
	ErrScope       = impl.ErrScope
)

// MintCredential signs a credential for p.HolderPub with the build root
// key directly (no issuer chain). TTL defaults to 30 d, at most 1 y.
func MintCredential(root *identity.Keypair, p CredentialParams) (Signed, *Credential, error) {
	return impl.MintCredential(root, p)
}

// VerifyCredential verifies a credential against the root public key:
// strict body, signatures, bounds and validity at now. The device adds
// min_nbf and device coverage.
func VerifyCredential(rootPub identity.PublicKey, o Signed, now time.Time) (*Credential, error) {
	return impl.VerifyCredential(rootPub, o, now)
}

// DecodeCredential strictly decodes a credential body (no signatures, no
// time): for the CLI's store listing.
func DecodeCredential(body []byte) (*Credential, error) { return impl.DecodeCredential(body) }

// MintMinNBF signs a revoke-all floor with the root key.
func MintMinNBF(root *identity.Keypair, minNBF int64) (Signed, error) {
	return impl.MintMinNBF(root, minNBF)
}

// VerifyMinNBF verifies a revoke-all floor against the root public key and
// returns min_nbf (the device persists the maximum it has seen).
func VerifyMinNBF(rootPub identity.PublicKey, o Signed) (int64, error) {
	return impl.VerifyMinNBF(rootPub, o)
}

// KIDOf is the local root kid of a public key ("lr_" + 16 hex).
func KIDOf(p identity.PublicKey) string { return impl.KIDOf(p) }

// Fingerprint is the device key fingerprint shown on the console and at
// first contact (first 16 bytes of sha256(ed25519 || mldsa65), 4 groups).
func Fingerprint(p identity.PublicKey) string { return impl.Fingerprint(p) }

// NewCredentialID returns a fresh ll_ id.
func NewCredentialID() (string, error) { return impl.NewID() }

// ErrorCode reports the close code carried by a Dial or session error.
func ErrorCode(err error) (uint16, bool) {
	var e *session.Error
	if errors.As(err, &e) {
		return uint16(e.Code), true
	}
	return 0, false
}

// ---- discovery ----

// BuildName is the build label as a ".local." name (every device of the
// build answers it); DeviceName the per-device label. Both go into
// device.LANConfig.ExtraNames on the device.
func BuildName(disc []byte) string              { return impl.BuildName(disc) }
func DeviceName(disc []byte, dev string) string { return impl.DeviceName(disc, dev) }

// DiscoverOptions narrows interfaces (tests: loopback).
type DiscoverOptions = impl.DiscoverOptions

// Discover asks for the build label and returns every address that
// answered within budget (default 3 s); Auth to each gives the device ids.
func Discover(ctx context.Context, disc []byte, budget time.Duration) ([]netip.Addr, error) {
	return impl.Collect(ctx, impl.BuildName(disc), impl.DiscoverOptions{Budget: budget})
}

// Resolve asks for one device's label (after first contact) and returns
// shortly after the first answer.
func Resolve(ctx context.Context, disc []byte, dev string) ([]netip.Addr, error) {
	return impl.Collect(ctx, impl.DeviceName(disc, dev), impl.DiscoverOptions{First: true})
}

// DiscoverName is Discover / Resolve for an explicit name and options.
func DiscoverName(ctx context.Context, name string, o DiscoverOptions) ([]netip.Addr, error) {
	return impl.Collect(ctx, name, o)
}

// ---- server ----

// State is what the device holds right now (ServerConfig.State).
type State struct {
	// Enabled: local mode is active (valid local root, seed state, no
	// organisation). False refuses new sessions with DISABLED and Enforce
	// ends live ones with REVOKED (claim, D4.8).
	Enabled bool
	// MinNBF is the persisted revoke-all floor (VerifyMinNBF).
	MinNBF int64
}

// Info describes an admitted local session.
type Info struct {
	SID               string // ll_ + 20 hex
	CredID            string
	HolderFingerprint string
	// NBF is the credential nbf (raises the device clock floor); End the
	// credential exp, when the session ends at the latest.
	NBF int64
	End time.Time
}

// ServerConfig configures NewServer. DeviceID, Key, Root, State, Admit and
// OnSession are required.
type ServerConfig struct {
	DeviceID string
	Key      *identity.Keypair
	// Root is the pinned local root (local-root.json).
	Root Root
	// Port is the LAN port named in the device certificate (0 = 47740).
	Port uint16
	// State is read on every admission and every Enforce; it must be cheap,
	// safe for concurrent use and must not call back into the server.
	State func() State
	// Admit takes a slot for an authenticated, verified session before the
	// device answers; an error refuses it with BUSY (or its code). release
	// runs exactly once when the session or the refusal ends.
	Admit func(Info) (release func(), err error)
	// OnSession receives each established session; it owns it (serves
	// AcceptStream). It must not block for long.
	OnSession func(*Session, Info)
	// Now is the device clock floor; the effective time is max(wall, Now()).
	Now               func() time.Time
	CongestionControl string
	Logger            *slog.Logger
}

// Server serves ALPN admrl-local on the shared LAN listener.
type Server struct {
	c       ServerConfig
	rootPub identity.PublicKey
	certObj Signed
	mu      sync.Mutex
	live    map[string]*live
}

type live struct {
	info    Info
	nbf     int64
	mu      sync.Mutex
	conn    *session.Conn
	pending session.ErrorCode
	reason  string
}

// NewServer validates cfg and self-signs the device certificate. Register
// srv.Handler() under ALPN in device.LANConfig.ALPNHandlers (CustomerOff and
// CertLess when the device has no standard certificate; ExtraNames
// BuildName(root.DiscBuild) and DeviceName(root.DiscBuild, id)).
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Key == nil || cfg.State == nil || cfg.Admit == nil || cfg.OnSession == nil || cfg.DeviceID == "" {
		return nil, errors.New("local: server needs device id, key, State, Admit and OnSession")
	}
	if err := cfg.Root.Validate(); err != nil {
		return nil, err
	}
	if cfg.Port == 0 {
		cfg.Port = DefaultPort
	}
	s := &Server{c: cfg, rootPub: cfg.Root.Pub(), live: map[string]*live{}}
	o, _, err := impl.MintDeviceCert(cfg.Key, cfg.DeviceID, cfg.Root.KID, cfg.Port, s.now().Unix())
	if err != nil {
		return nil, err
	}
	s.certObj = o
	return s, nil
}

// Fingerprint is this device's key fingerprint.
func (s *Server) Fingerprint() string { return impl.Fingerprint(s.c.Key.Public()) }

func (s *Server) now() time.Time {
	t := time.Now()
	if s.c.Now != nil {
		if f := s.c.Now(); f.After(t) {
			return f
		}
	}
	return t
}

// Handler is the ALPN handler for device.LANConfig.ALPNHandlers.
func (s *Server) Handler() device.ALPNHandler {
	return session.LANHandler(session.LANServeConfig{Key: s.c.Key, ALPN: impl.ALPN, Exchange: s.exchange, OnSession: s.onSession,
		CongestionControl: s.c.CongestionControl, Logger: s.c.Logger, Now: s.now})
}

func (s *Server) exchange(_ context.Context, ctrl io.ReadWriter, ch session.LANChannel) (*session.LANAccept, error) {
	now := s.now()
	acc, release, err := impl.DeviceExchange(ctrl, ch, s.c.Key, func() (*impl.DeviceState, error) {
		st := s.c.State()
		if !st.Enabled {
			return nil, &session.Error{Code: session.Disabled, Reason: "local mode disabled"}
		}
		return &impl.DeviceState{Root: s.rootPub, DeviceID: s.c.DeviceID, CertObj: s.certObj, MinNBF: st.MinNBF}, nil
	}, now, func(a *impl.Accepted) (func(), error) {
		info := Info{SID: a.SID, CredID: a.Cred.ID, HolderFingerprint: impl.Fingerprint(a.Cred.HolderPub), NBF: a.Cred.NBF, End: time.Unix(a.Cred.EXP, 0)}
		s.mu.Lock()
		_, dup := s.live[a.SID]
		s.mu.Unlock()
		if dup {
			return nil, &session.Error{Code: session.Busy, Reason: "duplicate session"}
		}
		r, err := s.c.Admit(info)
		if err != nil {
			return nil, err
		}
		x := &live{info: info, nbf: a.Cred.NBF}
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
				if r != nil {
					r()
				}
			})
		}, nil
	})
	if err != nil {
		return nil, err
	}
	return &session.LANAccept{Policy: acc.Authority, Services: func(t string) (string, bool) { return session.ProtoStdio, impl.IsTarget(t) },
		OnClose: []func(){release}}, nil
}

func (s *Server) onSession(c *session.Conn) {
	sid := c.Identity().SID
	s.mu.Lock()
	x := s.live[sid]
	s.mu.Unlock()
	if x == nil {
		_ = c.Close(session.Internal, "unregistered local session")
		return
	}
	x.mu.Lock()
	x.conn = c
	pending, reason := x.pending, x.reason
	x.mu.Unlock()
	if pending != session.OK {
		end(c, pending, reason)
		return
	}
	s.c.OnSession(&Session{conn: c}, x.info)
}

func end(c *session.Conn, code session.ErrorCode, reason string) {
	if code == session.Revoked {
		_ = c.Revoke(reason)
		return
	}
	_ = c.Close(code, reason)
}

// Enforce re-reads State and ends the live sessions it no longer admits
// with REVOKED: local mode disabled (claim) or a credential below a raised
// min_nbf. Call it after every State change.
func (s *Server) Enforce() {
	st := s.c.State()
	s.mu.Lock()
	all := make([]*live, 0, len(s.live))
	for _, x := range s.live {
		all = append(all, x)
	}
	s.mu.Unlock()
	for _, x := range all {
		reason := ""
		switch {
		case !st.Enabled:
			reason = "local mode ended"
		case x.nbf < st.MinNBF:
			reason = "local credential revoked"
		default:
			continue
		}
		x.mu.Lock()
		c := x.conn
		if c == nil {
			x.pending, x.reason = session.Revoked, reason
		}
		x.mu.Unlock()
		if c != nil {
			go end(c, session.Revoked, reason)
		}
	}
}

// Sessions lists live local sessions.
func (s *Server) Sessions() []Info {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Info, 0, len(s.live))
	for _, x := range s.live {
		out = append(out, x.info)
	}
	return out
}

// ---- session ----

// Session is one local session (both sides): the client opens streams to
// a target, the device accepts them.
type Session struct {
	conn *session.Conn
}

// OpenStream opens a stream to target (client side).
func (s *Session) OpenStream(ctx context.Context, target string) (net.Conn, error) {
	return s.conn.OpenStream(ctx, target)
}

// AcceptStream returns the next stream and its target (device side).
func (s *Session) AcceptStream(ctx context.Context) (net.Conn, string, error) {
	return s.conn.AcceptStream(ctx)
}

// SID is the ll_ session id.
func (s *Session) SID() string           { return s.conn.Identity().SID }
func (s *Session) Done() <-chan struct{} { return s.conn.Done() }
func (s *Session) Close() error          { return s.conn.Close(session.OK, "local closed") }

// ---- client ----

// DeviceInfo is the device that answered a Dial.
type DeviceInfo struct {
	ID          string
	Pub         identity.PublicKey
	Fingerprint string
}

// DialOptions configures Dial. Key, Credential, RootKID, Addr and Pin are
// required.
type DialOptions struct {
	// Key is the holder key the credential was minted for.
	Key        *identity.Keypair
	Credential Signed
	// RootKID is the build root the device must pin.
	RootKID string
	// Device is the expected device id; "" accepts any device of the root
	// (first contact after Discover).
	Device string
	Addr   netip.AddrPort
	// Pin decides whether the device key is trusted (TOFU: unknown -> ask
	// or --trust-new; known and equal -> nil; changed -> error). It runs
	// after the device proved the key and before the session starts.
	Pin               func(dev string, pub identity.PublicKey) error
	Timeout           time.Duration // default 10 s
	Now               func() time.Time
	CongestionControl string
	Logger            *slog.Logger
}

// Dial opens a local session to o.Addr (ALPN admrl-local).
func Dial(ctx context.Context, o DialOptions) (*Session, DeviceInfo, error) {
	if o.Key == nil || o.Pin == nil || o.RootKID == "" || !o.Addr.IsValid() || len(o.Credential.Body) == 0 {
		return nil, DeviceInfo{}, errors.New("local: Dial needs key, credential, root kid, address and Pin")
	}
	now := time.Now()
	if o.Now != nil {
		now = o.Now()
	}
	cred, err := impl.DecodeCredential(o.Credential.Body)
	if err != nil {
		return nil, DeviceInfo{}, err
	}
	if err := cred.Check(); err != nil {
		return nil, DeviceInfo{}, err
	}
	switch {
	case cred.RootKID != o.RootKID:
		return nil, DeviceInfo{}, errors.Join(ErrUntrusted, errors.New("local: credential is for another root"))
	case !cred.HolderPub.Equal(o.Key.Public()):
		return nil, DeviceInfo{}, errors.Join(ErrBounds, errors.New("local: credential is for another holder key"))
	case now.Unix()-impl.Skew >= cred.EXP:
		return nil, DeviceInfo{}, errors.Join(ErrExpired, errors.New("local: credential expired"))
	case o.Device != "" && !cred.Covers(o.Device):
		return nil, DeviceInfo{}, errors.Join(ErrScope, errors.New("local: credential does not cover the device"))
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	up, err := path.DialUDP(ctx, net.UDPAddrFromAddrPort(o.Addr))
	if err != nil {
		return nil, DeviceInfo{}, err
	}
	var got *impl.DeviceCert
	p := impl.ClientParams{Key: o.Key, Cred: o.Credential, RootKID: o.RootKID, Device: o.Device, Pin: o.Pin}
	c, err := session.Dial(ctx, session.Config{Key: o.Key, Policy: impl.ClientAuthority(cred, o.Credential.Body), ALPN: impl.ALPN, AuthMode: session.AuthLAN,
		Path: up, HandshakeTimeout: timeout, CongestionControl: o.CongestionControl, Logger: o.Logger,
		LAN: &session.LANClient{Exchange: func(_ context.Context, ctrl io.ReadWriter, ch session.LANChannel) (string, identity.PublicKey, error) {
			sid, cert, err := impl.ClientExchange(ctrl, ch, p)
			if err != nil {
				return "", identity.PublicKey{}, err
			}
			got = cert
			return sid, cert.DevicePub, nil
		}}})
	if err != nil {
		return nil, DeviceInfo{}, err
	}
	return &Session{conn: c}, DeviceInfo{ID: got.Dev, Pub: got.DevicePub, Fingerprint: impl.Fingerprint(got.DevicePub)}, nil
}
