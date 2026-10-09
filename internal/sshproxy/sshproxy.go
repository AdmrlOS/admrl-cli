// Package sshproxy carries an SSH connection to an Admiral device over the
// Admiral mesh, for use as an OpenSSH ProxyCommand (stdin/stdout).
//
// It tries a direct path first (ICE hole punching, KCP with FEC on top) and
// falls back to relaying the stream through NATS. Either way the stream is
// upgraded to a hybrid ML-KEM-768 + X25519 tunnel when the device supports
// it, inside which SSH runs end to end with the device's sshd.
//
// The wire protocol is the device's (admrl-initram internal/system/ssh):
//
//	cmd.<id>.webrtc.offer          request: ICE offer -> ICE answer
//	cmd.<id>.ssh.nats              request: session ID -> "OK" (relay)
//	cmd.<id>.ssh.<session>.c2s     client -> device stream (empty = EOF)
//	edge.<id>.ssh.<session>.s2c    device -> client stream (empty = EOF)
package sshproxy

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"github.com/pion/ice/v4"
	"github.com/pion/stun/v4"
	"github.com/qdynamicsco/admrl-cli/internal/api"
	"github.com/qdynamicsco/admrl-cli/internal/pqcstream"
	"github.com/xtaci/kcp-go/v5"
)

// DefaultSTUN is the STUN server the device also uses.
const DefaultSTUN = "stun:stun.l.google.com:19302"

// Mode selects the transport.
type Mode int

const (
	// Auto tries direct, then relays.
	Auto Mode = iota
	// DirectOnly fails instead of relaying.
	DirectOnly
	// RelayOnly skips the direct attempt.
	RelayOnly
)

// SessionSource issues a session credential for a device and public key
// (api.Client satisfies it).
type SessionSource interface {
	SSHSession(ctx context.Context, deviceID, pubKey string) (*api.SSHSession, error)
}

// Subjects names the NATS subjects of one kind of session, so the same
// transport (ICE + KCP, or the NATS relay, then the PQC upgrade) carries
// SSH and workload exec. Each function receives the device and session ID.
type Subjects struct {
	// Name labels the NATS connection ("admrl-cli <Name> <session>").
	Name string
	// Offer is the direct-path ICE offer request subject.
	Offer func(device, session string) string
	// Relay is the relay request subject; RelayBody its payload.
	Relay     func(device, session string) string
	RelayBody func(session string) []byte
	// C2S and S2C are the relay stream subjects.
	C2S, S2C func(device, session string) string
}

// SSHSubjects is the device's ssh protocol (and the default).
var SSHSubjects = Subjects{
	Name:      "ssh",
	Offer:     func(d, _ string) string { return "cmd." + d + ".webrtc.offer" },
	Relay:     func(d, _ string) string { return "cmd." + d + ".ssh.nats" },
	RelayBody: func(s string) []byte { return []byte(s) },
	C2S:       func(d, s string) string { return "cmd." + d + ".ssh." + s + ".c2s" },
	S2C:       func(d, s string) string { return "edge." + d + ".ssh." + s + ".s2c" },
}

// ExecSubjects is the workload exec protocol: the session is bound in
// every subject and the relay request carries no body.
var ExecSubjects = Subjects{
	Name:      "exec",
	Offer:     func(d, s string) string { return "cmd." + d + ".exec." + s + ".offer" },
	Relay:     func(d, s string) string { return "cmd." + d + ".exec." + s + ".relay" },
	RelayBody: func(string) []byte { return nil },
	C2S:       func(d, s string) string { return "cmd." + d + ".exec." + s + ".c2s" },
	S2C:       func(d, s string) string { return "edge." + d + ".exec." + s + ".s2c" },
}

// SessionFunc issues a session credential (see SessionSource).
type SessionFunc func(ctx context.Context, deviceID, pubKey string) (*api.SSHSession, error)

// StreamFunc runs on the established device stream (after the PQC
// negotiation) and returns when the session is over.
type StreamFunc func(stream io.ReadWriteCloser) error

// Options configures one proxied connection.
type Options struct {
	DeviceID string
	Mode     Mode
	// Subjects selects the protocol; the zero value is SSH.
	Subjects Subjects
	// NATSURL overrides the server list from the session (debugging).
	NATSURL string
	// STUN servers for the direct path; nil uses DefaultSTUN, empty slice
	// uses host candidates only.
	STUN []string
	// Insecure allows non-TLS NATS URLs (tests and local stacks only).
	Insecure bool
	Log      *log.Logger // diagnostics to stderr; never stdout
	Debug    bool
	// Quiet moves the routine "direct path ..." / "relaying" notices to
	// Debug only, for callers whose stderr belongs to the user's command.
	Quiet bool

	// Timeouts (zero = defaults matching the device).
	GatherTimeout time.Duration // 5s
	OfferTimeout  time.Duration // 30s
	DialTimeout   time.Duration // 20s
	RelayTimeout  time.Duration // 5s
}

func (o *Options) defaults() {
	if o.Subjects.Offer == nil {
		o.Subjects = SSHSubjects
	}
	if o.Log == nil {
		o.Log = log.New(io.Discard, "", 0)
	}
	if o.STUN == nil {
		o.STUN = []string{DefaultSTUN}
	}
	if o.GatherTimeout <= 0 {
		o.GatherTimeout = 5 * time.Second
	}
	if o.OfferTimeout <= 0 {
		o.OfferTimeout = 30 * time.Second
	}
	if o.DialTimeout <= 0 {
		o.DialTimeout = 20 * time.Second
	}
	if o.RelayTimeout <= 0 {
		o.RelayTimeout = 5 * time.Second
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
	opts  Options
	cred  *api.SSHSession
	nc    *nats.Conn
	ended chan string // reason the NATS connection closed, if it did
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
	cred, err := issue(ctx, opts.DeviceID, pub)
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
	s := &Session{opts: opts, cred: cred, ended: make(chan string, 1)}
	natsOpts := []nats.Option{
		nats.Name("admrl-cli " + opts.Subjects.Name + " " + cred.SessionID),
		nats.UserJWTAndSeed(cred.JWT, string(seed)),
		nats.CustomInboxPrefix(cred.InboxPrefix),
		nats.Timeout(10 * time.Second),
		// One-shot session: a reconnect would silently drop relayed
		// bytes (subscriber messages are not replayed), which surfaces
		// later as a PQC MAC error. A lost connection ends the relay with
		// a clear message instead (see relay).
		nats.NoReconnect(),
		nats.ErrorHandler(asyncErrorHandler(&opts)),
		nats.ClosedHandler(func(c *nats.Conn) {
			reason := "connection to the mesh lost"
			if err := c.LastError(); err != nil {
				reason = err.Error()
			}
			select {
			case s.ended <- reason:
			default:
			}
		}),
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
// shows inside the user's terminal. The credential expiring is expected:
// a direct session keeps running without the mesh, and a relayed one is
// ended with its own message (relay), so it is only logged with -v.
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

// Close disconnects from the mesh.
func (s *Session) Close() {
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
	o := &s.opts
	device := s.cred.DeviceID
	if o.Mode != RelayOnly {
		err := s.direct(ctx, device, fn)
		if err == nil {
			return nil
		}
		if !errors.Is(err, errNoDirectPath) {
			return err
		}
		if o.Mode == DirectOnly {
			return fmt.Errorf("no direct path to the device (relay disabled): %w", err)
		}
		o.infof("[mesh] no direct path, relaying through the mesh")
	}
	return s.relay(ctx, device, fn)
}

// errNoDirectPath wraps failures before any byte was carried, which are
// safe to retry over the relay.
var errNoDirectPath = errors.New("no direct path")

// iceParams is the device's signalling format.
type iceParams struct {
	Ufrag      string   `json:"ufrag"`
	Pwd        string   `json:"pwd"`
	Candidates []string `json:"candidates"`
	// Session is the session ID from /v1/cli/ssh/session, so the device
	// can tag the direct session and end it on cmd.<id>.ssh.close
	// (additive; older firmware ignores it, answers never carry it).
	Session string `json:"session,omitempty"`
}

// icePacketConn lets KCP run over the point-to-point ICE conn.
type icePacketConn struct{ net.Conn }

func (c *icePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Conn.Read(p)
	return n, c.RemoteAddr(), err
}
func (c *icePacketConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Conn.Write(p) }

func (s *Session) direct(ctx context.Context, device string, fn StreamFunc) error {
	o := &s.opts
	var urls []*stun.URI
	for _, u := range o.STUN {
		if uri, err := stun.ParseURI(u); err == nil {
			urls = append(urls, uri)
		}
	}
	// mDNS off: the device sends plain-IP host candidates, and not running
	// an mDNS listener keeps LAN multicast traffic out of the process.
	agent, err := ice.NewAgentWithOptions(
		ice.WithNetworkTypes([]ice.NetworkType{ice.NetworkTypeUDP4, ice.NetworkTypeUDP6}),
		ice.WithUrls(urls),
		ice.WithMulticastDNSMode(ice.MulticastDNSModeDisabled),
	)
	if err != nil {
		return fmt.Errorf("%w: ice agent: %v", errNoDirectPath, err)
	}
	defer agent.Close()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var connected, finished atomic.Bool
	defer finished.Store(true) // runs before agent.Close: a clean exit is not "lost"
	_ = agent.OnConnectionStateChange(func(st ice.ConnectionState) {
		o.debugf("[ice] %s", st)
		if (st == ice.ConnectionStateFailed || st == ice.ConnectionStateClosed) && connected.Load() && !finished.Load() {
			o.Log.Printf("[mesh] direct path lost")
			cancel()
		}
	})

	var mu sync.Mutex
	var cands []string
	gathered := make(chan struct{})
	var once sync.Once
	_ = agent.OnCandidate(func(c ice.Candidate) {
		if c == nil {
			once.Do(func() { close(gathered) })
			return
		}
		mu.Lock()
		cands = append(cands, c.Marshal())
		mu.Unlock()
	})
	if err := agent.GatherCandidates(); err != nil {
		return fmt.Errorf("%w: gather: %v", errNoDirectPath, err)
	}
	select {
	case <-gathered:
	case <-time.After(o.GatherTimeout):
		o.debugf("[ice] candidate gathering timed out, using what was found")
	case <-ctx.Done():
		return ctx.Err()
	}
	ufrag, pwd, err := agent.GetLocalUserCredentials()
	if err != nil {
		return fmt.Errorf("%w: %v", errNoDirectPath, err)
	}
	mu.Lock()
	offer, _ := json.Marshal(iceParams{Ufrag: ufrag, Pwd: pwd, Candidates: cands, Session: s.cred.SessionID}) // #nosec G117 -- ICE credentials are meant to be sent to the peer
	mu.Unlock()

	// ICE on carrier-grade or symmetric NAT can take 15-20s; the request
	// timeout must exceed the device's dial so it is not torn down early.
	msg, err := s.nc.Request(o.Subjects.Offer(device, s.cred.SessionID), offer, o.OfferTimeout)
	if err != nil {
		return fmt.Errorf("%w: signalling: %v", errNoDirectPath, err)
	}
	var answer iceParams
	if err := json.Unmarshal(msg.Data, &answer); err != nil {
		return fmt.Errorf("%w: bad answer: %v", errNoDirectPath, err)
	}
	for _, cs := range answer.Candidates {
		if c, err := ice.UnmarshalCandidate(cs); err == nil {
			_ = agent.AddRemoteCandidate(c)
		}
	}
	dialCtx, dialCancel := context.WithTimeout(ctx, o.DialTimeout)
	defer dialCancel()
	conn, err := agent.Dial(dialCtx, answer.Ufrag, answer.Pwd)
	if err != nil {
		return fmt.Errorf("%w: hole punching: %v", errNoDirectPath, err)
	}
	connected.Store(true)
	if pair, err := agent.GetSelectedCandidatePair(); err == nil && pair != nil {
		o.infof("[mesh] direct path %s:%d (%s) -> %s:%d (%s)",
			pair.Local.Address(), pair.Local.Port(), pair.Local.Type(),
			pair.Remote.Address(), pair.Remote.Port(), pair.Remote.Type())
	}

	// The device dials KCP; we listen on the ICE conn.
	l, err := kcp.ServeConn(nil, 10, 3, &icePacketConn{Conn: conn})
	if err != nil {
		return fmt.Errorf("%w: kcp: %v", errNoDirectPath, err)
	}
	defer l.Close()
	type accepted struct {
		c   *kcp.UDPSession
		err error
	}
	acc := make(chan accepted, 1)
	go func() { c, err := l.AcceptKCP(); acc <- accepted{c, err} }()
	var kc *kcp.UDPSession
	select {
	case a := <-acc:
		if a.err != nil {
			return fmt.Errorf("%w: kcp accept: %v", errNoDirectPath, a.err)
		}
		kc = a.c
	case <-time.After(o.DialTimeout):
		return fmt.Errorf("%w: device did not open the stream", errNoDirectPath)
	case <-ctx.Done():
		return ctx.Err()
	}
	// Same settings as the device (admiral-init internal/system/ssh).
	//lint:ignore SA1019 deprecated upstream, but the device sets it; keep both ends identical
	kc.SetStreamMode(true)
	kc.SetWriteDelay(false)
	kc.SetNoDelay(1, 10, 2, 1)
	kc.SetMtu(1350)
	kc.SetWindowSize(256, 256)

	stream, err := s.secure(kc)
	if err != nil {
		_ = kc.Close()
		return err
	}
	go func() { <-ctx.Done(); _ = stream.Close(); _ = l.Close() }()
	return fn(stream)
}

// negotiateTimeout bounds the device's proposal and the whole PQC
// handshake (the device uses the same).
var negotiateTimeout = 5 * time.Second

// secure upgrades raw to the PQC tunnel when the device offers it. A
// failed handshake ends the session: the device has already dropped the
// stream, so carrying on would only feed ssh garbage.
func (s *Session) secure(raw io.ReadWriteCloser) (io.ReadWriteCloser, error) {
	stream, pqc, err := pqcstream.NegotiateClient(raw, negotiateTimeout)
	switch {
	case err != nil:
		return nil, fmt.Errorf("post-quantum handshake with the device failed: %w", err)
	case pqc:
		s.opts.debugf("[mesh] hybrid ML-KEM-768 + X25519 tunnel established")
	default:
		s.opts.debugf("[mesh] device does not offer the post-quantum layer")
	}
	return stream, nil
}

func (s *Session) relay(ctx context.Context, device string, fn StreamFunc) error {
	sid := s.cred.SessionID
	ns, err := newNATSStream(s.nc, s.opts.Subjects.C2S(device, sid), s.opts.Subjects.S2C(device, sid))
	if err != nil {
		return err
	}
	resp, err := s.nc.Request(s.opts.Subjects.Relay(device, sid), s.opts.Subjects.RelayBody(sid), s.opts.RelayTimeout)
	if err != nil {
		_ = ns.Close()
		if errors.Is(err, nats.ErrNoResponders) || errors.Is(err, nats.ErrTimeout) {
			return fmt.Errorf("the device did not answer (offline, or its firmware has no remote shell): %w", err)
		}
		return fmt.Errorf("relay request: %w", err)
	}
	if string(resp.Data) != "OK" {
		_ = ns.Close()
		return fmt.Errorf("the device refused the session: %q", resp.Data)
	}
	s.opts.infof("[mesh] relaying through the mesh (session ends when the credential expires at %s)",
		s.cred.ExpiresAt.Local().Format(time.Kitchen))
	stream, err := s.secure(ns)
	if err != nil {
		_ = ns.Close()
		return err
	}
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-finished:
			return
		case <-ctx.Done():
		case reason := <-s.ended:
			// Mid-session drop: typically the credential expiring. No
			// reconnect is attempted (bytes in flight would be lost).
			s.opts.Log.Printf("[mesh] relayed session ended: %s", reason)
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

// natsStream is the relayed byte stream: publishes on tx, reads rx. An
// empty message is EOF in both directions. Reads honour SetReadDeadline so
// the PQC negotiation timeout works on the relay too.
type natsStream struct {
	nc   *nats.Conn
	tx   string
	sub  *nats.Subscription
	msgs chan []byte   // unbuffered: the subscriber blocks like a pipe
	eof  chan struct{} // closed by the EOF marker
	done chan struct{} // closed by Close

	pending []byte // rest of the message being read (Read side only)

	dlMu  sync.Mutex
	dl    chan struct{} // closed when the read deadline passes
	kick  chan struct{} // closed when the deadline changes
	timer *time.Timer

	eofOnce, closeOnce sync.Once
	closed             atomic.Bool
}

func newNATSStream(nc *nats.Conn, tx, rx string) (*natsStream, error) {
	ns := &natsStream{nc: nc, tx: tx, msgs: make(chan []byte), eof: make(chan struct{}),
		done: make(chan struct{}), dl: make(chan struct{}), kick: make(chan struct{})}
	sub, err := nc.Subscribe(rx, func(m *nats.Msg) {
		if len(m.Data) == 0 {
			ns.eofOnce.Do(func() { close(ns.eof) })
			return
		}
		select {
		case <-ns.eof: // nothing after EOF
		default:
			select {
			case ns.msgs <- m.Data:
			case <-ns.done:
			}
		}
	})
	if err != nil {
		return nil, fmt.Errorf("subscribe to the session stream: %w", err)
	}
	// Make sure the server has the subscription before the device starts
	// sending.
	if err := nc.Flush(); err != nil {
		_ = sub.Unsubscribe()
		return nil, err
	}
	ns.sub = sub
	return ns, nil
}

func (n *natsStream) Read(p []byte) (int, error) {
	for len(n.pending) == 0 {
		n.dlMu.Lock()
		dl, kick := n.dl, n.kick
		n.dlMu.Unlock()
		select {
		case <-n.done:
			return 0, io.ErrClosedPipe
		case <-dl:
			return 0, os.ErrDeadlineExceeded
		default:
		}
		select {
		case b := <-n.msgs:
			n.pending = b
		case <-n.eof:
			// The subscriber hands messages over one at a time and
			// closes eof only after the previous hand-over, so nothing
			// is lost here.
			return 0, io.EOF
		case <-n.done:
			return 0, io.ErrClosedPipe
		case <-dl:
			return 0, os.ErrDeadlineExceeded
		case <-kick: // deadline moved: re-evaluate
		}
	}
	c := copy(p, n.pending)
	n.pending = n.pending[c:]
	return c, nil
}

// SetReadDeadline implements the net.Conn semantics for reads: a zero
// time clears it, a past time fails pending and future reads.
func (n *natsStream) SetReadDeadline(t time.Time) error {
	n.dlMu.Lock()
	defer n.dlMu.Unlock()
	if n.timer != nil {
		n.timer.Stop()
		n.timer = nil
	}
	close(n.kick)
	n.kick = make(chan struct{})
	dl := make(chan struct{})
	n.dl = dl
	switch {
	case t.IsZero():
	case time.Until(t) <= 0:
		close(dl)
	default:
		n.timer = time.AfterFunc(time.Until(t), func() { close(dl) })
	}
	return nil
}

func (n *natsStream) Write(p []byte) (int, error) {
	// Payloads stay well under the server's max_payload.
	const chunk = 32 << 10
	written := 0
	for len(p) > 0 {
		c := p
		if len(c) > chunk {
			c = c[:chunk]
		}
		if err := n.nc.Publish(n.tx, c); err != nil {
			return written, err
		}
		written += len(c)
		p = p[len(c):]
	}
	return written, nil
}

func (n *natsStream) Close() error {
	if !n.closed.CompareAndSwap(false, true) {
		return nil
	}
	_ = n.nc.Publish(n.tx, nil) // EOF marker
	_ = n.nc.Flush()
	_ = n.sub.Unsubscribe()
	n.closeOnce.Do(func() { close(n.done) })
	return nil
}
