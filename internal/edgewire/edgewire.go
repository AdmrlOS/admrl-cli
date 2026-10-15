// Package edgewire runs one EdgeWire client session for the CLI: it carries
// ICE signalling over the session's NATS connection, dials the device with
// the signed grant, renews the grant before it expires and reports path
// changes as stderr diagnostics. Streams on the returned session are opened
// by the caller (ssh, exec, or any grant target).
package edgewire

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AdmrlOS/edgewire/client"
	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/identity"
	"github.com/AdmrlOS/edgewire/path"
	"github.com/AdmrlOS/edgewire/session"
	"github.com/AdmrlOS/edgewire/signal"
	"github.com/nats-io/nats.go"
	"github.com/qdynamicsco/admrl-cli/internal/api"
)

// ErrNoDirectPath is returned when --direct is set and the session is (or
// becomes) relayed.
var ErrNoDirectPath = errors.New("no direct path to the device (relay disabled)")

// renewRetry spaces renewal attempts after a failure.
var renewRetry = 10 * time.Second

// Options configures Dial.
type Options struct {
	// Key is the ephemeral identity whose public half went to the backend.
	Key *identity.Keypair
	// DirectOnly fails when the session is, or becomes, relayed (TURN or
	// NATS).
	DirectOnly bool
	// RelayOnly skips ICE and uses the NATS relay (client.Options.ForceNATS).
	// It needs paths.nats in the grant.
	RelayOnly bool
	// Renew fetches a renewed grant from the backend; nil disables renewal.
	// natsPub is the session's mesh nkey (sent as nats_pub).
	Renew func(ctx context.Context, sid string, cur grant.SignedGrant, natsPub string) (grant.SignedGrant, error)
	// NATSPub is the session's mesh nkey public half, passed to Renew.
	NATSPub string
	// Device is the device id the grant must be for.
	Device string
	// Scope is the grant scope this session must carry (grant.ScopeStandard
	// or grant.ScopeRescue); the issuer key's scope is checked as well.
	// Required: a rescue session must not be satisfiable by a standard grant.
	Scope string
	// Application is fixed by the command, never by the API response.
	Application string
	// Compatibility opts a single approved rescue handler into legacy v1.
	// Customer forwarding must never opt in.
	Compatibility grant.CompatibilityPolicy

	Log   *log.Logger // diagnostics to stderr; never stdout
	Debug bool
	// Quiet moves routine path notices to Debug only.
	Quiet bool

	// The rest exist for tests: Signaler replaces the NATS signalling (nc
	// may then be nil), ICETimeout the 15 s wait before the relay fallback.
	Signaler   signal.Signaler
	ICETimeout time.Duration
	// Trust verifies grants. nil loads the embedded issuer keys (or
	// $ADMRL_EDGEWIRE_TRUST) and fails closed when there are none.
	Trust           *grant.TrustStore
	IncludeLoopback bool
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Conn is an established EdgeWire session.
type Conn struct {
	session.Session
	opts   Options
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
	cur    grant.SignedGrant // last grant the device accepted

	logMu    sync.Mutex
	lastPath *path.Info // last path logged; the initial path event repeats Dial's
}

func (o *Options) infof(format string, args ...any) {
	if o.Quiet && !o.Debug {
		return
	}
	o.Log.Printf(format, args...)
}

func (o *Options) debugf(format string, args ...any) {
	if o.Debug {
		o.Log.Printf(format, args...)
	}
}

// Dial connects to the device named in cred over nc. It takes no ownership
// of nc.
func Dial(ctx context.Context, nc *nats.Conn, cred *api.SSHSession, o Options) (*Conn, error) {
	if !cred.EdgeWire() {
		return nil, errors.New("the session has no EdgeWire grant")
	}
	if o.Log == nil {
		o.Log = log.New(io.Discard, "", 0)
	}
	if o.Trust == nil {
		ts, err := LoadTrust()
		if err != nil {
			return nil, err
		}
		o.Trust = ts
	}
	// Verify before anything is sent: signature, window, then that the grant
	// is for the device and scope we asked for. A grant for another device
	// (even one correctly signed) must never be dialled.
	g, err := o.checkGrant(*cred.SignedGrant, cred.SessionID)
	if err != nil {
		return nil, fmt.Errorf("the API returned an unacceptable grant: %w", err)
	}
	sg := o.Signaler
	if sg == nil {
		if sg, err = signal.NewNATS(nc, signal.SideClient, g.Dev, g.SID); err != nil {
			return nil, fmt.Errorf("signalling: %w", err)
		}
	}
	// --direct: judge the path as soon as ICE connects, before the QUIC
	// handshake (and with it Auth) completes, by cancelling the dial. A
	// check after Dial would already have sent our authentication over the
	// relay.
	// TODO: a synchronous client.Options hook that runs between ice.Wait and
	// session.Dial would remove the small window this goroutine leaves.
	// The dial context is the caller's unless --direct: the library ties
	// the session's lifetime to it, so it must not be cancelled on success.
	dctx, dcancel := ctx, context.CancelFunc(func() {})
	var relayed atomic.Bool
	co := client.Options{Key: o.Key, Trust: o.Trust, Device: o.Device, Scope: o.Scope, Application: o.Application, Compatibility: o.Compatibility, IncludeLoopback: o.IncludeLoopback, Now: o.Now, ICETimeout: o.ICETimeout, ForceNATS: o.RelayOnly}
	if o.DirectOnly {
		dctx, dcancel = context.WithCancel(ctx)
		wait := o.ICETimeout
		if wait == 0 {
			wait = client.ICETimeout
		}
		// The library falls back to the NATS relay when ICE has not connected
		// by its timeout. Ours is shorter, so the dial is cancelled first
		// and the relay (and Auth over it) is never started.
		co.ICETimeout = wait + 250*time.Millisecond
		co.OnICE = func(ice *path.ICEPath) {
			go func() {
				err := ice.Wait(dctx, wait)
				if dctx.Err() != nil {
					return // the caller gave up, or the dial finished
				}
				if err != nil || ice.Path().Kind.Relayed() {
					relayed.Store(true)
					dcancel()
				}
			}()
		}
	}
	s, err := client.Dial(dctx, *cred.SignedGrant, *cred.DeviceICE, sg, co)
	if err != nil {
		if relayed.Load() {
			return nil, ErrNoDirectPath
		}
		return nil, dialError(err, o)
	}
	c := &Conn{Session: s, opts: o, cur: *cred.SignedGrant, done: make(chan struct{})}
	if info := s.Path(); o.DirectOnly && info.Kind.Relayed() {
		_ = s.Close(session.NoPath, "direct only")
		return nil, ErrNoDirectPath
	}
	c.logPath(s.Path())
	lctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	go c.loop(lctx, g.SID)
	return c, nil
}

// checkGrant verifies sg against the trust store and then that it names the
// device, session and scope this client asked for.
func (o *Options) checkGrant(sg grant.SignedGrant, sid string) (*grant.Grant, error) {
	g, err := o.Trust.VerifyWithPolicy(sg, o.Compatibility)
	if err != nil {
		return nil, err
	}
	if o.Device == "" || o.Scope == "" || o.Application == "" {
		return nil, errors.New("internal: grant check without an expected device, scope and application")
	}
	// Device and Scope are also enforced by client.Dial, but this runs on
	// renewals too, which the library does not see, so the checks stay.
	if g.Dev != o.Device {
		return nil, fmt.Errorf("grant is for device %q, not %q", g.Dev, o.Device)
	}
	if g.Scope != o.Scope {
		return nil, fmt.Errorf("grant scope is %q, not %q", g.Scope, o.Scope)
	}
	if sid != "" && g.SID != sid {
		return nil, fmt.Errorf("grant is for session %q, not %q", g.SID, sid)
	}
	if err := g.CheckApplication(o.Application, o.Compatibility); err != nil {
		return nil, err
	}
	return g, nil
}

func dialError(err error, o Options) error {
	var np *client.ErrNoPath
	switch {
	case errors.As(err, &np):
		switch {
		case o.RelayOnly:
			return errors.New("relay-only needs the NATS relay and this session does not allow it")
		case o.DirectOnly:
			return fmt.Errorf("%w: %v", ErrNoDirectPath, err)
		case np.RelayNotEntitled:
			return errors.New("no direct path to the device, and relaying is not included in your plan")
		}
		return errors.New("no path to the device")
	}
	var se *session.Error
	if errors.As(err, &se) {
		return fmt.Errorf("the device refused the session: %s", se.Error())
	}
	return fmt.Errorf("connect to the device: %w", err)
}

// Stop ends the session and its background work (Close is the embedded
// session's, which takes a code).
func (c *Conn) Stop() error {
	c.once.Do(func() { c.cancel() })
	err := c.Session.Close(session.OK, "")
	<-c.done
	return err
}

func (c *Conn) logPath(i path.Info) {
	c.logMu.Lock()
	// RTT moves constantly and is not a path change; everything else is.
	n := i
	n.RTT = 0
	dup := c.lastPath != nil && *c.lastPath == n
	c.lastPath = &n
	c.logMu.Unlock()
	if dup {
		return
	}
	c.opts.infof("%s", FormatPath(i))
}

// FormatPath describes the transport path i.
func FormatPath(i path.Info) string {
	switch i.Kind {
	case path.Direct:
		if i.Local != "" && i.Remote != "" {
			return fmt.Sprintf("[mesh] direct path %s (%s) -> %s (%s)", i.Local, i.LocalType, i.Remote, i.RemoteType)
		}
		return fmt.Sprintf("[mesh] direct path (%s -> %s)", i.LocalType, i.RemoteType)
	case path.NATS:
		return "[mesh] relaying through the mesh"
	default:
		if i.Local != "" && i.Remote != "" {
			return fmt.Sprintf("[mesh] relayed path (%s) via %s -> %s", i.Kind, i.Local, i.Remote)
		}
		return fmt.Sprintf("[mesh] relayed path (%s)", i.Kind)
	}
}

// PathStatus is FormatPath plus how long the session has been up and, when the
// session reports it, the round-trip time. It has no side effects, so an
// on-demand status never disturbs logPath's dedupe.
func PathStatus(i path.Info, up time.Duration) string {
	s := FormatPath(i) + ", up " + up.Round(time.Second).String()
	if i.RTT > 0 {
		s += ", rtt " + i.RTT.Round(time.Millisecond).String()
	}
	return s
}

// renewAt is when to renew: two thirds of the way through the grant's life.
func renewAt(g *grant.Grant) time.Time {
	ttl := g.EXP - g.NBF
	return time.Unix(g.NBF+ttl*2/3, 0)
}

func (c *Conn) now() time.Time {
	if c.opts.Now != nil {
		return c.opts.Now()
	}
	return time.Now()
}

func (c *Conn) loop(ctx context.Context, sid string) {
	defer close(c.done)
	var timer *time.Timer
	var tick <-chan time.Time
	arm := func(d time.Duration) {
		if timer != nil {
			timer.Stop()
		}
		if c.opts.Renew == nil {
			return
		}
		timer = time.NewTimer(max(d, 0))
		tick = timer.C
	}
	arm(renewAt(c.Grant()).Sub(c.now()))
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	events := c.Events()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			arm(c.renew(ctx, sid))
		case ev, ok := <-events:
			if !ok {
				return
			}
			switch ev.Type {
			case session.EventExpiring:
				arm(c.renew(ctx, sid))
			case session.EventGrantRenewed:
				arm(renewAt(c.Grant()).Sub(c.now()))
			default:
				c.event(ev)
			}
		}
	}
}

// renew returns how long to wait before the next attempt.
func (c *Conn) renew(ctx context.Context, sid string) time.Duration {
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// The renewal belongs to the session's organisation, not whichever
	// default the CLI has saved.
	rctx = api.WithOrg(rctx, c.Grant().Org)
	sg, err := c.opts.Renew(rctx, sid, c.cur, c.opts.NATSPub)
	if err == nil {
		// A renewed grant gets the same checks as the first one.
		_, err = c.opts.checkGrant(sg, sid)
	}
	if err == nil {
		err = c.RenewGrant(rctx, sg)
	}
	if err == nil {
		c.cur = sg
	}
	if err != nil {
		if ctx.Err() == nil {
			c.opts.Log.Printf("[mesh] could not renew the session: %v", err)
		}
		return renewRetry
	}
	c.opts.debugf("[mesh] grant renewed")
	return renewAt(c.Grant()).Sub(c.now())
}

func (c *Conn) event(ev session.Event) {
	switch ev.Type {
	case session.EventPathChanged:
		if c.opts.DirectOnly && ev.Path.Kind.Relayed() {
			c.opts.Log.Printf("[mesh] direct path lost and relaying is disabled; ending the session")
			_ = c.Session.Close(session.NoPath, "direct only")
			return
		}
		c.logPath(ev.Path)
	case session.EventDegraded:
		c.opts.Log.Printf("[mesh] path degraded: %s", ev.Reason)
	case session.EventRevoked:
		c.opts.Log.Printf("[mesh] session revoked: %s", ev.Reason)
	case session.EventClosed:
		c.opts.debugf("[mesh] session closed: %s", ev.Reason)
	}
}
