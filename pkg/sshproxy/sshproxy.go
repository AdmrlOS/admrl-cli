// Package sshproxy carries a remote session (workload exec, developer
// session, file upload) to an Admiral device over EdgeWire, as a stream or
// bridged to stdin/stdout.
//
// The backend issues a signed grant for one rescue application; the session
// runs over platform/rescue (QUIC with hybrid PQ authentication). The mode
// selects how the device is reached: direct (ICE hole punching), relayed
// through the mesh, or direct with a relay fallback.
package sshproxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"github.com/AdmrlOS/admiral-edgewire-platform/trust"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/ewtrust"
	"sync"
	"sync/atomic"
)

// ErrNoGrant means the API answered without a signed EdgeWire rescue.
var ErrNoGrant = errors.New("the API did not return an EdgeWire grant")

// Rescue applications for developer sessions and persistent-volume uploads.
const (
	ApplicationWorkloadDev   = rescue.ApplicationWorkloadDev
	ApplicationWorkloadFiles = rescue.ApplicationWorkloadFiles
)

// Mode selects the transport.
type Mode int

const (
	// Auto tries direct, then relays through the mesh.
	Auto Mode = iota
	// DirectOnly fails instead of relaying.
	DirectOnly
	// RelayOnly skips the direct attempt.
	RelayOnly
)

// SessionFunc issues a session credential for a device and the session's
// ephemeral public keys (for example api.Client.FilesSession).
type SessionFunc func(ctx context.Context, deviceID string, k api.SessionKeys) (*api.SSHSession, error)

// StreamFunc runs on the established device stream and returns when the
// session is over.
type StreamFunc func(stream io.ReadWriteCloser) error

// Options configures one proxied connection.
type Options struct {
	DeviceID string
	Mode     Mode
	// Name labels the mesh connection ("admrl-cli <Name> <session>");
	// "session" when empty.
	Name string
	// Application is the rescue application the grant must carry (for
	// example rescue.ApplicationWorkloadExec); required. A grant for any
	// other application is refused before the device is dialled.
	Application string
	// Renew and End talk to the backend about an EdgeWire session; nil
	// skips grant renewal and the server-side end at close. RenewCert, if
	// set, is used instead of Renew and also returns the renewed grant's
	// issuer certificate (verified before the grant).
	Renew     func(ctx context.Context, sid string, cur rescue.SignedGrant, natsPub string) (rescue.SignedGrant, string, error)
	RenewCert func(ctx context.Context, sid string, cur rescue.SignedGrant, natsPub string) (rescue.SignedGrant, *trust.SignedObject, string, error)
	End       func(ctx context.Context, sid string) error
	// Trust is the rescue issuer trust chain (tests set Trust; production
	// loads the embedded trust file).
	Trust *rescue.Chain
	// Loopback gathers loopback ICE candidates (tests only).
	Loopback bool
	// NATSURL overrides the server list from the session (debugging).
	NATSURL string
	// Insecure allows non-TLS NATS URLs (tests and local stacks only).
	Insecure bool
	Log      *log.Logger // diagnostics to stderr; never stdout
	Debug    bool
	// Quiet moves routine path notices to Debug only, for callers whose stderr belongs to the user's command.
	Quiet bool
}

func (o *Options) defaults() {
	if o.Name == "" {
		o.Name = "session"
	}
	if o.Log == nil {
		o.Log = log.New(io.Discard, "", 0)
	}
}

// infof logs a routine notice (Debug only when Quiet).
func (o *Options) infof(format string, args ...any) {
	if o.Quiet {
		o.debugf(format, args...)
		return
	}
	o.Log.Printf(format, args...)
}

func (o *Options) debugf(format string, args ...any) {
	if o.Debug {
		o.Log.Printf(format, args...)
	}
}

// Session is an authorised, connected proxy session.
type Session struct {
	opts      Options
	cred      *api.SSHSession
	key       *identity.Keypair
	natsPub   string
	nc        *nats.Conn
	jwt       atomic.Value
	mu        sync.Mutex
	rescue    Stream
	cancel    context.CancelFunc
	done      chan struct{}
	closeOnce sync.Once
	// lan is set for a session over the local network (OpenLAN).
	lan *lanDialer
}

// Stream is an established session to a device that opens streams: a rescue
// session (*rescue.Session), or a local mode session (the cli package wraps
// one with its stream target).
type Stream interface {
	OpenStream(ctx context.Context) (io.ReadWriteCloser, error)
	Done() <-chan struct{}
	Close() error
}

// lanDialer hands out the first LAN session, then dials new ones (after a
// link loss in a developer session).
type lanDialer struct {
	mu     sync.Mutex
	first  Stream
	redial func(ctx context.Context) (Stream, error)
}

func (d *lanDialer) next(ctx context.Context) (Stream, error) {
	d.mu.Lock()
	c := d.first
	d.first = nil
	d.mu.Unlock()
	if c != nil {
		select {
		case <-c.Done():
		default:
			return c, nil
		}
	}
	return d.redial(ctx)
}

// OpenLAN wraps an established rescue LAN session (rescue.DialLAN) so Run,
// Proxy and Connect use it like a cloud session; redial opens another one
// when the first has ended. A LAN session has no grant, no renewal and no
// backend session: Credential carries the device and organisation only.
func OpenLAN(first *rescue.Session, redial func(ctx context.Context) (*rescue.Session, error), deviceID, org string, opts Options) *Session {
	return OpenStreams(first, func(ctx context.Context) (Stream, error) {
		s, err := redial(ctx)
		if err != nil {
			return nil, err
		}
		return s, nil
	}, deviceID, org, "", opts)
}

// OpenStreams is OpenLAN for any Stream (local mode sessions). sessionID is
// the id a developer session started on it carries (a rescue LAN session
// has none).
func OpenStreams(first Stream, redial func(ctx context.Context) (Stream, error), deviceID, org, sessionID string, opts Options) *Session {
	opts.defaults()
	opts.DeviceID = deviceID
	return &Session{opts: opts, cred: &api.SSHSession{DeviceID: deviceID, Org: org, SessionID: sessionID}, lan: &lanDialer{first: first, redial: redial}}
}

// LAN reports whether the session runs over the local network.
func (s *Session) LAN() bool { return s.lan != nil }

// OpenWith obtains a session credential from issue and connects to the mesh.
func OpenWith(ctx context.Context, issue SessionFunc, opts Options) (*Session, error) {
	opts.defaults()
	kp, err := nkeys.CreateUser()
	if err != nil {
		return nil, err
	}
	pub, _ := kp.PublicKey()

	key, err := identity.Generate()
	if err != nil {
		return nil, err
	}
	cred, err := issue(ctx, opts.DeviceID, api.SessionKeys{NATS: pub, Client: key.Public()})
	if err != nil {
		return nil, err
	}
	s := &Session{opts: opts, cred: cred, key: key, natsPub: pub}
	opened := false
	defer func() {
		if !opened {
			s.Close() // issuance already reserved backend capacity
		}
	}()
	servers := cred.NATSURLs
	if opts.NATSURL != "" {
		servers = []string{opts.NATSURL}
	}
	if len(servers) == 0 {
		return nil, errors.New("the API returned no mesh address")
	}
	if !cred.EdgeWire() {
		return nil, ErrNoGrant
	}
	s.jwt.Store(cred.NATSJWT)
	natsOpts := []nats.Option{
		nats.Name("admrl-cli " + opts.Name + " " + cred.SessionID),
		nats.UserJWT(func() (string, error) { return s.jwt.Load().(string), nil }, func(nonce []byte) ([]byte, error) { return kp.Sign(nonce) }),
		nats.CustomInboxPrefix(cred.InboxPrefix),
		nats.Timeout(10 * time.Second),
		// NATS restores subscriptions and reads the current JWT on reconnect.
		nats.MaxReconnects(-1),
		nats.ReconnectWait(time.Second),
		nats.ErrorHandler(asyncErrorHandler(&opts)),
	}
	if !opts.Insecure && !allLoopback(servers) {
		natsOpts = append(natsOpts, nats.Secure(&tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519},
		}))
	}
	nc, err := nats.Connect(joinURLs(servers), natsOpts...)
	if err != nil {
		return nil, fmt.Errorf("connect to the mesh: %w", err)
	}
	s.nc = nc
	opts.debugf("[mesh] connected as session %s to %s (credential valid until %s)",
		cred.SessionID, nc.ConnectedUrlRedacted(), cred.ExpiresAt.Local().Format(time.Kitchen))
	opened = true
	return s, nil
}

// asyncErrorHandler logs asynchronous NATS errors to stderr, which ssh
// shows inside the user's terminal. The credential expiring is expected
// (EdgeWire renews its grant), so it is only logged with -v.
func asyncErrorHandler(o *Options) nats.ErrHandler {
	return func(_ *nats.Conn, _ *nats.Subscription, err error) {
		if errors.Is(err, nats.ErrAuthExpired) {
			o.debugf("[mesh] %v", err)
			return
		}
		o.Log.Printf("[mesh] %v", err)
	}
}

// allLoopback reports whether every server is on this machine (local
// development stacks), where plaintext cannot leak off-host.
func allLoopback(servers []string) bool {
	for _, s := range servers {
		u, err := url.Parse(s)
		if err != nil {
			return false
		}
		ip := net.ParseIP(u.Hostname())
		if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return false
		}
	}
	return len(servers) > 0
}

func joinURLs(u []string) string {
	out := ""
	for i, s := range u {
		if i > 0 {
			out += ","
		}
		out += s
	}
	return out
}

// Credential returns the session credential (for display).
func (s *Session) Credential() *api.SSHSession { return s.cred }

// Close disconnects from the mesh and ends an EdgeWire session server-side.
func (s *Session) Close() {
	s.closeOnce.Do(s.close)
}

func (s *Session) close() {
	s.mu.Lock()
	c, cancel, done := s.rescue, s.cancel, s.done
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if c != nil {
		_ = c.Close()
	}
	if done != nil {
		<-done
	}

	if s.opts.End != nil && s.cred.SessionID != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = s.opts.End(api.WithOrg(ctx, s.cred.OrgID()), s.cred.SessionID) // the grant expires on its own if this fails
		cancel()
	}
	if s.nc != nil {
		s.nc.Close()
	}
}

// Proxy carries the session stream between stdio and the device until either
// side closes.
func (s *Session) Proxy(ctx context.Context, stdin io.ReadCloser, stdout io.Writer) error {
	return s.Run(ctx, func(stream io.ReadWriteCloser) error { return bridge(stream, stdin, stdout) })
}

// Run establishes the stream (direct, else relayed per the mode) and
// hands it to fn. The stream is closed when ctx ends or fn returns.
func (s *Session) Run(ctx context.Context, fn StreamFunc) error {
	return s.runEdgeWire(ctx, fn)
}

// runEdgeWire delegates transport and verification to the platform facade.
func (s *Session) runEdgeWire(ctx context.Context, fn StreamFunc) error {
	c, stop, err := s.connect(ctx)
	if err != nil {
		return err
	}
	defer stop()
	stream, err := c.OpenStream(ctx)
	if err != nil {
		return fmt.Errorf("open rescue stream: %w", err)
	}
	defer stream.Close()
	stopCtx := context.AfterFunc(ctx, func() { stream.Close() })
	defer stopCtx()
	return fn(stream)
}

// Conn is an established rescue session that outlives a single stream: the
// grant is renewed in the background until Close. ctx given to Connect must
// live as long as the connection.
type Conn struct {
	c    Stream
	stop func()
}

// OpenStream opens a stream on the session's target.
func (c *Conn) OpenStream(ctx context.Context) (io.ReadWriteCloser, error) {
	return c.c.OpenStream(ctx)
}

// Done is closed when the rescue session ends.
func (c *Conn) Done() <-chan struct{} { return c.c.Done() }

// Close ends the connection (not the backend session; see Session.Close).
func (c *Conn) Close() error { c.stop(); return nil }

// Connect dials the device and returns a connection for several streams
// (developer sessions). It can be called again on the same Session after a
// link loss while the grant is still valid.
func (s *Session) Connect(ctx context.Context) (*Conn, error) {
	c, stop, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	return &Conn{c: c, stop: stop}, nil
}

// connect dials and starts grant renewal. stop ends renewal and the dial.
func (s *Session) connect(ctx context.Context) (Stream, func(), error) {
	o := &s.opts
	if s.lan != nil {
		c, err := s.lan.next(ctx)
		if err != nil {
			return nil, nil, err
		}
		s.mu.Lock()
		s.rescue = c
		s.mu.Unlock()
		return c, func() { _ = c.Close() }, nil
	}
	chain := o.Trust
	if chain == nil {
		var err error
		chain, err = ewtrust.LoadTrust()
		if err != nil {
			return nil, nil, err
		}
	}
	app := o.Application
	if app == "" {
		return nil, nil, errors.New("no rescue application requested")
	}
	s.mu.Lock()
	sg := *s.cred.SignedGrant // the latest renewed grant when reconnecting
	s.mu.Unlock()
	g, err := ewtrust.VerifyRescue(chain, s.cred.IssuerCert, sg)
	if err != nil {
		return nil, nil, err
	}
	if g.Dev != o.DeviceID || g.Application != app || g.SID != s.cred.SessionID {
		return nil, nil, errors.New("the API granted a different kind of session than requested; refusing")
	}
	s.cred.Org = g.Org
	sig, err := rescue.NewNATS(s.nc, rescue.SideClient, g.Dev, g.SID)
	if err != nil {
		return nil, nil, err
	}
	c, err := rescue.Dial(ctx, rescue.Offer{SignedGrant: sg, DeviceICE: *s.cred.DeviceICE}, sig, rescue.Options{
		Key: s.key, Trust: chain.Store(), Device: o.DeviceID, Application: app, ForceNATS: o.Mode == RelayOnly, DirectOnly: o.Mode == DirectOnly, IncludeLoopback: o.Loopback,
		OnNATSJWT: func(jwt string) { s.jwt.Store(jwt) },
	})
	if err != nil {
		return nil, nil, err
	}
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	s.mu.Lock()
	s.rescue, s.cancel, s.done = c, cancel, done
	s.mu.Unlock()
	go func() {
		defer close(done)
		for {
			wait := time.Until(time.Unix(g.NBF+(g.EXP-g.NBF)*2/3, 0))
			timer := time.NewTimer(max(wait, time.Second))
			select {
			case <-rctx.Done():
				timer.Stop()
				return
			case <-c.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			if o.Renew == nil && o.RenewCert == nil {
				return
			}
			renewCtx, stop := context.WithTimeout(api.WithOrg(rctx, g.Org), 30*time.Second)
			var next rescue.SignedGrant
			var cert *trust.SignedObject
			var jwt string
			if o.RenewCert != nil {
				next, cert, jwt, err = o.RenewCert(renewCtx, g.SID, sg, s.natsPub)
			} else {
				next, jwt, err = o.Renew(renewCtx, g.SID, sg, s.natsPub)
			}
			var ng *rescue.Grant
			if err == nil {
				ng, err = ewtrust.VerifyRescue(chain, cert, next)
			}
			if err == nil && (ng.Dev != g.Dev || ng.Org != g.Org || ng.SID != g.SID || ng.Application != app) {
				err = errors.New("renewal binding changed")
			}
			if err == nil {
				err = c.RenewWithJWT(renewCtx, next, jwt)
			}
			stop()
			if err == nil {
				sg, g = next, ng
				s.mu.Lock()
				s.cred.SignedGrant = &next
				s.mu.Unlock()
			} else {
				o.Log.Printf("[mesh] could not renew the session: %v", err)
				select {
				case <-rctx.Done():
					return
				case <-time.After(10 * time.Second):
				}
			}
		}
	}()
	return c, func() { cancel(); <-done; _ = c.Close() }, nil
}

// bridge copies both ways until either direction ends.
func bridge(remote io.ReadWriteCloser, stdin io.ReadCloser, stdout io.Writer) error {
	errc := make(chan error, 2)
	go func() {
		_, err := io.CopyBuffer(stdout, remote, make([]byte, 16384))
		errc <- err
	}()
	go func() {
		_, err := io.CopyBuffer(remote, stdin, make([]byte, 16384))
		errc <- err
	}()
	err := <-errc
	_ = remote.Close()
	_ = stdin.Close()
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}
