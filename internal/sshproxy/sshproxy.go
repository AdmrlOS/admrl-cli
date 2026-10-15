// Package sshproxy carries an SSH (or workload exec) connection to an
// Admiral device over EdgeWire, for use as an OpenSSH ProxyCommand
// (stdin/stdout).
//
// The backend issues a signed grant; the session runs over internal/edgewire
// (QUIC with hybrid PQ authentication; the stream target is "ssh", "exec" or
// "debug"). The mode selects how the device is reached: direct (ICE hole
// punching), relayed through the mesh, or direct with a relay fallback.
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

	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/identity"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"github.com/qdynamicsco/admrl-cli/internal/api"
	"github.com/qdynamicsco/admrl-cli/internal/edgewire"
)

// ErrNoGrant means the API answered without a signed EdgeWire grant.
var ErrNoGrant = errors.New("the API did not return an EdgeWire grant; update the backend and the device")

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

// SessionSource issues a session credential for a device and public key
// (api.Client satisfies it).
type SessionSource interface {
	SSHSession(ctx context.Context, deviceID string, k api.SessionKeys) (*api.SSHSession, error)
}

// SessionFunc issues a session credential (see SessionSource).
type SessionFunc func(ctx context.Context, deviceID string, k api.SessionKeys) (*api.SSHSession, error)

// StreamFunc runs on the established device stream and returns when the
// session is over.
type StreamFunc func(stream io.ReadWriteCloser) error

// Options configures one proxied connection.
type Options struct {
	DeviceID string
	Mode     Mode
	// Name labels the mesh connection ("admrl-cli <Name> <session>");
	// "ssh" when empty.
	Name string
	// Standard requests the standard grant scope (admrl edgewire); the
	// default is the rescue scope used for ssh and exec.
	Standard bool
	// Target is the EdgeWire stream target ("ssh" when empty).
	Target string
	// Renew and End talk to the backend about an EdgeWire session; nil
	// skips grant renewal and the server-side end at close.
	Renew func(ctx context.Context, sid string, cur grant.SignedGrant, natsPub string) (grant.SignedGrant, error)
	End   func(ctx context.Context, sid string) error
	// Trust is passed to the EdgeWire client (tests set Trust; production
	// loads the embedded issuer keys).
	Trust *grant.TrustStore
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
		o.Name = "ssh"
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
	opts    Options
	cred    *api.SSHSession
	key     *identity.Keypair
	natsPub string
	nc      *nats.Conn
}

// Open obtains a session credential and connects to the mesh.
func Open(ctx context.Context, src SessionSource, opts Options) (*Session, error) {
	return OpenWith(ctx, src.SSHSession, opts)
}

// OpenWith is Open with an explicit credential source (workload exec).
func OpenWith(ctx context.Context, issue SessionFunc, opts Options) (*Session, error) {
	opts.defaults()
	kp, err := nkeys.CreateUser()
	if err != nil {
		return nil, err
	}
	pub, _ := kp.PublicKey()
	seed, _ := kp.Seed()
	key, err := identity.Generate()
	if err != nil {
		return nil, err
	}
	cred, err := issue(ctx, opts.DeviceID, api.SessionKeys{NATS: pub, Client: key.Public()})
	if err != nil {
		return nil, err
	}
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
	s := &Session{opts: opts, cred: cred, key: key, natsPub: pub}
	natsOpts := []nats.Option{
		nats.Name("admrl-cli " + opts.Name + " " + cred.SessionID),
		nats.UserJWTAndSeed(cred.NATSJWT, string(seed)),
		nats.CustomInboxPrefix(cred.InboxPrefix),
		nats.Timeout(10 * time.Second),
		// One-shot session: a lost connection ends it rather than
		// reconnecting with subscriptions silently dropped.
		nats.NoReconnect(),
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
	if s.opts.End != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = s.opts.End(api.WithOrg(ctx, s.cred.OrgID()), s.cred.SessionID) // the grant expires on its own if this fails
		cancel()
	}
	if s.nc != nil {
		s.nc.Close()
	}
}

// Proxy carries the SSH stream between stdio and the device until either
// side closes.
func (s *Session) Proxy(ctx context.Context, stdin io.ReadCloser, stdout io.Writer) error {
	return s.Run(ctx, func(stream io.ReadWriteCloser) error { return bridge(stream, stdin, stdout) })
}

// Run establishes the stream (direct, else relayed per the mode) and
// hands it to fn. The stream is closed when ctx ends or fn returns.
func (s *Session) Run(ctx context.Context, fn StreamFunc) error {
	return s.runEdgeWire(ctx, fn)
}

// EdgeWire dials the device with the session's grant. The caller opens
// streams on the result and closes it.
func (s *Session) EdgeWire(ctx context.Context) (*edgewire.Conn, error) {
	o := &s.opts
	scope := grant.ScopeRescue
	application := grant.ApplicationAdminSSH
	if o.Target == "exec" {
		application = grant.ApplicationWorkloadExec
	} else if o.Target == "debug" {
		application = grant.ApplicationAdminDebug
	} else if o.Target != "" && o.Target != "ssh" && !o.Standard {
		return nil, fmt.Errorf("unsupported rescue target %q", o.Target)
	}
	// These are the existing approved rescue commands, not an API hint.
	compatibility := grant.CompatibilityPolicy{LegacyRescueApplication: application}
	if o.Standard {
		scope = grant.ScopeStandard
		application = grant.ApplicationWorkloadForward
		compatibility = grant.CompatibilityPolicy{}
	}
	c, err := edgewire.Dial(ctx, s.nc, s.cred, edgewire.Options{
		Key: s.key, DirectOnly: o.Mode == DirectOnly, RelayOnly: o.Mode == RelayOnly,
		Device: o.DeviceID, Scope: scope, Application: application, Compatibility: compatibility, Trust: o.Trust, NATSPub: s.natsPub,
		Renew: o.Renew, Log: o.Log, Debug: o.Debug, Quiet: o.Quiet, IncludeLoopback: o.Loopback,
	})
	if err == nil {
		// Retain verified tenancy for Close, including legacy rescue payloads
		// that the API's strict v2-only convenience decoder cannot decode.
		s.cred.Org = c.Grant().Org
	}
	return c, err
}

func (s *Session) runEdgeWire(ctx context.Context, fn StreamFunc) error {
	c, err := s.EdgeWire(ctx)
	if err != nil {
		return err
	}
	defer c.Stop()
	target := s.opts.Target
	if target == "" {
		target = "ssh"
	}
	stream, err := c.OpenStream(ctx, target)
	if err != nil {
		return fmt.Errorf("open %s stream: %w", target, err)
	}
	go func() {
		select {
		case <-ctx.Done():
		case <-c.Done():
		}
		_ = stream.Close()
	}()
	return fn(stream)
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
