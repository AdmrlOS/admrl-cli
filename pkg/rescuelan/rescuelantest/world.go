// Package rescuelantest is a rescue LAN device and credential issuer for
// tests: a backend issuer with certified standard and rescue keys, a device
// holding a LAN device certificate that serves the rescue LAN ALPN with the
// platform's real server (rescue.NewLANServer on device.ServeLAN) on
// loopback, and an HTTP handler for POST /v1/cli/rescue/lan/credentials.
package rescuelantest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/device"
	"github.com/AdmrlOS/admiral-edgewire-platform/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/issuer"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"github.com/AdmrlOS/admiral-edgewire-platform/signal"
	"github.com/AdmrlOS/admiral-edgewire-platform/trust"
)

type nopSignal struct{}

func (nopSignal) Listen(string, func(context.Context, []byte) signal.OpenReply, func(string)) (func(), error) {
	return func() {}, nil
}
func (nopSignal) Session(string, string) (signal.Signaler, error) { return nil, errors.New("no cloud") }

type nopJWT struct{}

func (nopJWT) CanMint(string) bool { return true }
func (nopJWT) MintSession(_, _, _, _ string, _ time.Duration) (string, error) {
	return "", nil
}

type nopLink struct{}

func (nopLink) Open(context.Context, string, grant.SignedGrant) (signal.OpenReply, error) {
	return signal.OpenReply{}, errors.New("no device")
}
func (nopLink) Close(context.Context, string, string) error { return nil }

// World is one device and its issuer.
type World struct {
	t         testing.TB
	Org, Dev  string
	Fleet     string
	Port      int
	StdRoot   *identity.Keypair
	ResRoot   *identity.Keypair
	Iss       *issuer.Issuer
	DeviceKey *identity.Keypair
	Cert      *issuer.LANObject

	devTrust    *device.Trust
	rescueTrust *rescue.Chain
	host        *device.Server
	srv         *rescue.LANServer

	mu    sync.Mutex
	state rescue.LANDeviceState
	// Handle serves an admitted session (default: echo on every stream).
	Handle func(s *rescue.Session, info rescue.LANSessionInfo)
	// Sessions counts admitted sessions.
	Sessions atomic.Int32

	// Issued counts credential issue requests; IssueDelay and IssueStatus
	// change the issue handler's answer.
	Issued      atomic.Int32
	IssueDelay  time.Duration
	IssueStatus int
	// IssueCode is the error_code of an IssueStatus answer (default forbidden).
	IssueCode string
	// LastIssue is the last issue request body.
	LastIssue map[string]any
}

// RootEntries are the trust file entries of the world's two roots
// ({kid, scope, role, ed25519, mldsa65}).
func (w *World) RootEntries() []map[string]string {
	var out []map[string]string
	for _, r := range []struct {
		scope string
		k     *identity.Keypair
	}{{grant.ScopeStandard, w.StdRoot}, {rescue.ScopeRescue, w.ResRoot}} {
		ed, ml := r.k.Public().B64()
		out = append(out, map[string]string{"kid": grant.KID(r.k.Public()), "scope": r.scope, "role": "root", "ed25519": ed, "mldsa65": ml})
	}
	return out
}

// TrustJSON is a trust file with the world's roots only.
func (w *World) TrustJSON() []byte {
	b, _ := json.Marshal(w.RootEntries())
	return b
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func freePort(t testing.TB) int {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// New builds a world for device dev of org (fleet may be "") and starts the
// device's LAN listener on 127.0.0.1.
func New(t testing.TB, org, dev, fleet string) *World {
	t.Helper()
	return NewWithKey(t, org, dev, fleet, must(identity.Generate()))
}

// NewWithKey is New for a device holding key (any identity algorithm).
func NewWithKey(t testing.TB, org, dev, fleet string, key *identity.Keypair) *World {
	t.Helper()
	w := &World{t: t, Org: org, Dev: dev, Fleet: fleet, StdRoot: must(identity.Generate()), ResRoot: must(identity.Generate()), DeviceKey: key}
	now := time.Now()
	cert := func(root *identity.Keypair, scope string, k *grant.Issuer, days int) trust.SignedObject {
		return must(trust.SignCert(root, trust.IssuerCert{V: 1, KID: k.KID, Scope: scope, Pub: k.Key.Public(), Serial: 1,
			NBF: now.Add(-72 * time.Hour).Unix(), EXP: now.Add(time.Duration(days) * 24 * time.Hour).Unix()}))
	}
	std, res := grant.NewIssuer(must(identity.Generate())), grant.NewIssuer(must(identity.Generate()))
	var err error
	w.Iss, err = issuer.New(issuer.Config{Keys: []issuer.SigningKey{{Issuer: std, Certs: []trust.SignedObject{cert(w.StdRoot, grant.ScopeStandard, std, 60)}},
		{Issuer: res, Certs: []trust.SignedObject{cert(w.ResRoot, rescue.ScopeRescue, res, 20)}}}, Signal: nopJWT{}, Device: nopLink{},
		Record: func(context.Context, issuer.SessionRecord) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	w.Port = freePort(t)
	w.Cert, _, err = w.Iss.MintDeviceCert(issuer.DeviceCertParams{Dev: dev, Org: org, Fleet: fleet, DevicePub: w.DeviceKey.Public(),
		Disc: bytes.Repeat([]byte{7}, 16), LANPort: uint16(w.Port), TTL: 8 * 24 * time.Hour}) // #nosec G115 -- test port
	if err != nil {
		t.Fatal(err)
	}
	if w.devTrust, err = device.NewTrust(w.TrustJSON(), nil); err != nil {
		t.Fatal(err)
	}
	if w.rescueTrust, err = rescue.NewChain(w.TrustJSON(), rescue.ChainOptions{BundleLegacy: true}); err != nil {
		t.Fatal(err)
	}
	pol := rescue.LANPolicy{SupportConsent: true, DevSessionsAllowed: true, Paired: org != "", ServerTime: now.Unix()}
	w.state = rescue.LANDeviceState{Enabled: true, Cert: w.Cert.Signed, IssuerCert: w.Cert.IssuerCert, Policy: &pol, Revoked: map[string]bool{}}
	w.host, err = device.Serve(context.Background(), device.Config{DeviceID: dev, Key: w.DeviceKey, Trust: w.devTrust.Store(), Signal: nopSignal{},
		Resolve: func(context.Context, device.ResolveRequest) (device.Binding, error) {
			return nil, errors.New("no services")
		}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.host.Close() })
	w.srv, err = rescue.NewLANServer(rescue.LANServerConfig{DeviceID: dev, Key: w.DeviceKey, Trust: w.rescueTrust, DeviceTrust: w.devTrust,
		State: func() rescue.LANDeviceState { w.mu.Lock(); defer w.mu.Unlock(); return w.state },
		Admit: func(rescue.LANSessionInfo) (func(), error) { return func() {}, nil },
		OnSession: func(s *rescue.Session, info rescue.LANSessionInfo) {
			w.Sessions.Add(1)
			w.mu.Lock()
			h := w.Handle
			w.mu.Unlock()
			if h == nil {
				h = echo
			}
			go h(s, info)
		}})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.host.ServeLAN(context.Background(), device.LANConfig{Trust: w.devTrust, Port: w.Port, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		IncludeLoopback: true, Cert: w.Cert.Signed, IssuerCert: w.Cert.IssuerCert, CustomerOff: true,
		ALPNHandlers: map[string]device.ALPNHandler{rescue.ALPNLAN: w.srv.Handler()}}); err != nil {
		t.Fatal(err)
	}
	return w
}

// SetHandle sets how admitted sessions are served.
func (w *World) SetHandle(h func(s *rescue.Session, info rescue.LANSessionInfo)) {
	w.mu.Lock()
	w.Handle = h
	w.mu.Unlock()
}

// Revoke revokes credential id on the device (as a revocation push).
func (w *World) Revoke(id string) {
	w.mu.Lock()
	w.state.Revoked[id] = true
	w.mu.Unlock()
	w.srv.Revoke(id)
}

func echo(s *rescue.Session, _ rescue.LANSessionInfo) {
	for {
		c, err := s.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
	}
}

// Addr is the device's LAN address.
func (w *World) Addr() string {
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(w.Port)).String()
} // #nosec G115 -- test port

// Mint signs a credential for holder (Org defaults to the world's).
func (w *World) Mint(holder identity.PublicKey, p rescue.LANCredentialParams) *rescue.LANObject {
	w.t.Helper()
	if p.Principal == "" {
		p.Principal = "user:u1"
	}
	if p.Org == "" {
		p.Org = w.Org
	}
	p.HolderPub = holder
	o, _, err := rescue.MintLANCredential(w.Iss, p)
	if err != nil {
		w.t.Fatal(err)
	}
	return o
}

// Response is the issue route's data for o.
func (w *World) Response(o *rescue.LANObject, p rescue.LANCredentialParams) map[string]any {
	return map[string]any{"id": rescue.LANCredentialIDOf(o), "credential": o.Signed, "issuer_cert": o.IssuerCert,
		"expires_at": time.Unix(o.EXP, 0).UTC(), "device_certs": []trust.SignedObject{w.Cert.Signed}, "issuer_certs": []trust.SignedObject{w.Cert.IssuerCert},
		"scope": map[string]any{"organisation_id": p.Org, "devices": p.Devs, "fleets": p.Fleets, "apps": p.Apps, "services": p.Services}}
}

func reply(rw http.ResponseWriter, status int, msg string, data any) {
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(status)
	_ = json.NewEncoder(rw).Encode(map[string]any{"code": status, "msg": msg, "data": data})
}

// IssueHandler is POST /v1/cli/rescue/lan/credentials: it checks the body
// shape of the contract and mints for the requested scope; adjust, if set,
// changes the parameters first.
func (w *World) IssueHandler(adjust func(*rescue.LANCredentialParams)) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		w.Issued.Add(1)
		raw, _ := io.ReadAll(r.Body)
		w.mu.Lock()
		delay, status, code := w.IssueDelay, w.IssueStatus, w.IssueCode
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		w.LastIssue = m
		w.mu.Unlock()
		if delay > 0 {
			time.Sleep(delay)
		}
		if status != 0 {
			if code == "" {
				code = "forbidden"
			}
			reply(rw, status, "refused", map[string]any{"error_code": code})
			return
		}
		var body struct {
			HolderPub struct {
				Ed25519 string `json:"ed25519"`
				MLDSA65 string `json:"mldsa65"`
			} `json:"holder_pub"`
			Devices    []string `json:"devices"`
			Fleets     []string `json:"fleets"`
			Apps       []string `json:"apps"`
			Services   []string `json:"services"`
			TTLSeconds int      `json:"ttl_seconds"`
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil || len(body.Apps) == 0 {
			reply(rw, 400, "bad_request", map[string]any{"error_code": "bad_request"})
			return
		}
		pub, err := identity.ParseB64(body.HolderPub.Ed25519, body.HolderPub.MLDSA65)
		if err != nil {
			reply(rw, 400, "bad_request", map[string]any{"error_code": "bad_request"})
			return
		}
		org := r.Header.Get("X-Organization-ID")
		if org != "" && !strings.EqualFold(org, w.Org) {
			reply(rw, 404, "not_found", map[string]any{"error_code": "not_found"})
			return
		}
		p := rescue.LANCredentialParams{Org: w.Org, Devs: body.Devices, Fleets: body.Fleets, Apps: body.Apps, Services: body.Services,
			TTL: time.Duration(body.TTLSeconds) * time.Second}
		if adjust != nil {
			adjust(&p)
		}
		o := w.Mint(pub, p)
		reply(rw, 200, "ok", w.Response(o, p))
	}
}

// WaitSessions waits until n sessions were admitted.
func (w *World) WaitSessions(n int32, d time.Duration) bool {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if w.Sessions.Load() >= n {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}
