// Package edgewire connects applications to named device services.
package edgewire

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"sync"
	"time"

	engine "github.com/AdmrlOS/edgewire/internal/client"
	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/lancred"
	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/session"
	"github.com/AdmrlOS/edgewire/internal/trustchain"
	"github.com/pion/transport/v5"
)

type PathInfo = path.Info
type Stats = session.Stats
type FixedFEC = session.FixedFEC
type BulkPolicy = session.BulkPolicy

const (
	CommandsFirst = session.CommandsFirst
	BulkFirst     = session.BulkFirst
)

type PathPolicy = engine.PathPolicy

const (
	Auto       PathPolicy = engine.PathAuto
	DirectOnly            = engine.PathDirectOnly
	RelayOnly             = engine.PathRelayOnly
)

type Priority uint8

const (
	Normal Priority = iota
	Low
	High
)

type DeadlineTransport string

const (
	DeadlineAuto     DeadlineTransport = ""
	DeadlineStream   DeadlineTransport = "stream"
	DeadlineDatagram DeadlineTransport = "datagram"
)

type Liveness string

const (
	Fast    Liveness = ""
	Economy Liveness = "economy"
)

// Reliability declares delivery constraints. Its zero value is Reliable.
type Reliability struct {
	class          uint8
	duration       time.Duration
	loss, overhead float64
	transport      DeadlineTransport
	coder          string
	unordered      bool
}

var Reliable Reliability

// DeadlineOption sets an optional per-flow Deadline policy.
type DeadlineOption func(*Reliability)

func WithDeadlineTransport(t DeadlineTransport) DeadlineOption {
	return func(r *Reliability) { r.transport = t }
}
func Deadline(d time.Duration, opts ...DeadlineOption) Reliability {
	r := Reliability{class: 1, duration: d}
	for _, o := range opts {
		if o != nil {
			o(&r)
		}
	}
	return r
}

type LossyOption func(*Reliability)

// WithFECCoder chooses "cauchy" (default) or the optional sliding-window "rlc" coder.
func WithFECCoder(coder string) LossyOption { return func(r *Reliability) { r.coder = coder } }

// WithLossyUnordered opts into immediate delivery, without waiting for FEC gaps.
func WithLossyUnordered() LossyOption    { return func(r *Reliability) { r.unordered = true } }
func WithOverhead(o float64) LossyOption { return func(r *Reliability) { r.overhead = o } }
func Lossy(loss float64, latency time.Duration, opts ...LossyOption) Reliability {
	r := Reliability{class: 2, loss: loss, duration: latency, overhead: 1}
	for _, o := range opts {
		if o != nil {
			o(&r)
		}
	}
	return r
}

type Options struct {
	DeviceID, OrgID, Service string
	Reliability              Reliability
	Priority                 Priority
	DeadlineTransport        DeadlineTransport
	PathPolicy               PathPolicy
	Liveness                 Liveness
	// CustomLiveness requests explicit signed bounds; zero uses Liveness.
	CustomLiveness LivenessBounds
	// BulkPolicy is sender-local; CommandsFirst (zero) reserves command headroom.
	BulkPolicy session.BulkPolicy
	// BulkShare is the capacity fraction for bulk during latency traffic; zero means .75.
	BulkShare          float64
	CongestionControl  string
	LocalRateMbps      int
	FixedFEC           FixedFEC
	WindowCeiling      uint64
	Credential, APIURL string
	// PoolIdle is idle retention: zero selects 30s, negative closes immediately.
	PoolIdle time.Duration
	Logger   *slog.Logger
	Client   *Client
	// LAN selects LAN sessions (spec/lan.md section 6.1): LANAuto (zero) uses
	// a stored LAN credential only when the cloud is unreachable, LANNever
	// never, LANOnly always and without control-plane calls.
	LAN LANMode
	// LANAddr is an explicit device address "host[:port]" tried when
	// discovery gets no answer (spec/lan.md section 5.3).
	LANAddr string

	cred *credential // resolved by defaults; never set by callers
}

// ClientOptions injects HTTP transport and loopback ICE for local installations/tests.
// TrustJSON is a public trust file (spec/trust.md section 5.3: roots and legacy issuer entries); nil uses ADMRL_EDGEWIRE_TRUST if set (even empty: fails closed), else the embedded set.
type ClientOptions struct {
	HTTPClient      *http.Client
	TrustJSON       []byte
	IncludeLoopback bool
	// STUNURLs optionally pre-gathers IPv4 reflexive candidates during token/POST exchange.
	// Only unauthenticated stun: URLs are used; grant TURN remains authoritative.
	STUNURLs []string
	// NetChange replaces interface polling with caller network-change notifications.
	NetChange <-chan struct{}
	// LANDir is the LAN credential store (spec/lan.md section 6.3); empty
	// uses ADMRL_LAN_DIR, else $ADMRL_CONFIG_DIR/lan, else <user config dir>/admrl/lan.
	LANDir string
}
type Client struct {
	net    transport.Net // test-only ICE network injection; nil uses the host stack
	mu     sync.Mutex
	tokens map[string]tokenInfo
	jwts   map[string]jwtInfo
	minted map[string]minted
	// revoking is set once Close starts revocation; no further tokens are minted.
	revoking bool
	pool     map[string]*pooled
	opts     ClientOptions
	api      apiClient
	ctx      context.Context
	cancel   context.CancelFunc
	closed   bool

	// LAN (lan.go): store writes, cloud-down markers per API, SA refresh
	// times, background refreshes, and a discovery hook for tests.
	lanMu      sync.Mutex
	downAt     map[string]time.Time
	refreshed  map[string]time.Time
	bg         sync.WaitGroup
	resolveLAN func(context.Context, *lancred.DeviceCert) ([]netip.Addr, error)
}

func NewClient(o ClientOptions) *Client {
	h := o.HTTPClient
	if h == nil {
		h = &http.Client{Timeout: 30 * time.Second}
	}
	// Do not let redirects forward credentials to a different endpoint.
	copy := *h
	copy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ctx, cancel := context.WithCancel(context.Background())
	return &Client{tokens: map[string]tokenInfo{}, jwts: map[string]jwtInfo{}, minted: map[string]minted{}, pool: map[string]*pooled{}, downAt: map[string]time.Time{}, refreshed: map[string]time.Time{}, opts: o, api: apiClient{http: &copy}, ctx: ctx, cancel: cancel}
}

var shared = NewClient(ClientOptions{})

func Open(ctx context.Context, o Options) (*Conn, error) {
	if o.Client != nil {
		return o.Client.Open(ctx, o)
	}
	return shared.Open(ctx, o)
}

var uuidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var serviceRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func defaults(o Options) (Options, error) {
	if !uuidRE.MatchString(o.DeviceID) || !serviceRE.MatchString(o.Service) {
		return o, ErrInvalidArgument
	}
	if o.BulkPolicy > BulkFirst || !(o.BulkShare >= 0 && o.BulkShare <= 1) {
		return o, ErrInvalidArgument
	}
	r := o.Reliability
	if o.PoolIdle == 0 {
		o.PoolIdle = 30 * time.Second
	}
	if r.class > 2 || o.Priority > High || o.PathPolicy < Auto || o.PathPolicy > RelayOnly || o.LocalRateMbps < 0 {
		return o, ErrInvalidArgument
	}
	if r.class == 1 && (r.duration < 10*time.Millisecond || r.duration > 60*time.Second) {
		return o, ErrInvalidArgument
	}
	if r.class == 2 && (!(r.loss > 0 && r.loss <= 1) || r.duration < time.Millisecond || r.duration > time.Second || !(r.overhead >= 0 && r.overhead <= 1)) {
		return o, ErrInvalidArgument
	}
	if o.DeadlineTransport != "" {
		r.transport = o.DeadlineTransport
	}
	if r.transport != "" && r.transport != "auto" && r.transport != "stream" && r.transport != "datagram" {
		return o, ErrInvalidArgument
	}
	if r.class != 1 && r.transport != "" {
		return o, ErrInvalidArgument
	}
	o.Reliability = r
	if o.CustomLiveness != (grant.Liveness{}) {
		if err := o.CustomLiveness.Check(time.Minute); err != nil || (o.Liveness != Fast && o.Liveness != "fast") {
			return o, ErrInvalidArgument
		}
	}
	if o.Liveness != Fast && o.Liveness != "fast" && o.Liveness != Economy {
		return o, ErrInvalidArgument
	}
	if o.CongestionControl != "" && o.CongestionControl != "bbr" && o.CongestionControl != "cubic" {
		return o, ErrInvalidArgument
	}
	if o.LAN == "" {
		o.LAN = LANAuto
	}
	if (o.LAN != LANAuto && o.LAN != LANNever && o.LAN != LANOnly) || (o.LAN == LANOnly && o.PathPolicy == RelayOnly) || len(o.LANAddr) > 255 {
		return o, ErrInvalidArgument
	}
	if o.LAN == LANOnly {
		return resolveLANScope(o)
	}
	if (o.FixedFEC.K != 0 || o.FixedFEC.M != 0) && (o.FixedFEC.K < 2 || o.FixedFEC.K > 64 || o.FixedFEC.M < 1 || o.FixedFEC.M > 64) {
		return o, ErrInvalidArgument
	}
	return resolveAuth(o)
}
func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.cancel()
	ps := make([]*pooled, 0, len(c.pool))
	for _, p := range c.pool {
		ps = append(ps, p)
	}
	c.mu.Unlock()
	for _, p := range ps {
		<-p.ready
		p.stop()
	}
	c.bg.Wait()
	c.revokeMinted()
	return nil
}

// trust returns the issuer trust set of a fresh chain (see trustChain).
func (c *Client) trust() (*grant.TrustStore, error) {
	ch, err := c.trustChain()
	if err != nil {
		return nil, err
	}
	return ch.Store(), nil
}

// trustChain builds the customer trust chain (spec/trust.md section 5.3)
// from, in order: ClientOptions.TrustJSON; the ADMRL_EDGEWIRE_TRUST file if
// the variable is present (an empty value, unreadable or rejected file fails
// closed); the embedded set. Only standard-scope roots and legacy issuer
// entries are used; the embedded set must contain nothing else.
func (c *Client) trustChain() (*trustchain.Chain, error) {
	raw := c.opts.TrustJSON
	embedded := false
	if raw == nil {
		// Presence, not value, selects the override: an empty variable or an
		// unreadable/empty file fails closed and never falls back to embedded roots.
		if name, ok := os.LookupEnv("ADMRL_EDGEWIRE_TRUST"); ok {
			var err error
			raw, err = os.ReadFile(name)
			if err != nil {
				return nil, ErrAuthFailed
			}
		} else {
			raw, embedded = embeddedTrust, true
		}
	}
	cfg, err := grant.ParseTrustConfig(raw)
	if err != nil {
		return nil, ErrAuthFailed
	}
	if embedded && !embeddedConfigOK(cfg) {
		return nil, ErrAuthFailed // the customer SDK never embeds rescue roots
	}
	ch, err := trustchain.New(cfg, trustchain.Options{Scopes: []string{grant.ScopeStandard}})
	if err != nil {
		return nil, ErrAuthFailed
	}
	return ch, nil
}

// embeddedConfigOK reports whether an embedded trust configuration holds
// standard-scope entries only and, once it embeds roots, bounds every legacy
// issuer entry with not_after (spec/trust.md section 5.2: the release that
// embeds roots also sets the legacy retirement date).
func embeddedConfigOK(cfg grant.TrustConfig) bool {
	for _, e := range cfg.Roots {
		if e.Scope != grant.ScopeStandard {
			return false
		}
	}
	for _, e := range cfg.Legacy {
		if e.Scope != grant.ScopeStandard || (len(cfg.Roots) > 0 && e.NotAfter == 0) {
			return false
		}
	}
	return true
}

// installIssuerCert verifies the in-band issuer certificate of a session
// response (spec/trust.md section 7) before its grant is verified. Absent
// means the grant's key must be a legacy entry, exactly as before the chain.
func installIssuerCert(ch *trustchain.Chain, cert *trustchain.SignedObject, signed grant.SignedGrant) error {
	if cert == nil {
		return nil
	}
	// A certificate for another key is not this grant's: refuse it unseen.
	if c, err := trustchain.DecodeCert(cert.Body); err != nil || c.KID != signed.KID {
		return ErrAuthFailed
	}
	if _, err := ch.InstallCert(*cert, time.Now()); err != nil {
		// A certificate signed by no root of this context (none embedded yet,
		// a newer root, or a rescue root) gives no trust; the grant then
		// verifies only through a legacy entry. Every other failure is fatal.
		if errors.Is(err, trustchain.ErrUnknownSigner) || errors.Is(err, trustchain.ErrScopeExcluded) {
			return nil
		}
		return ErrAuthFailed
	}
	return nil
}
