package edgewire

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	engine "github.com/AdmrlOS/edgewire/internal/client"
	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/session"
	"github.com/AdmrlOS/edgewire/internal/signal"
	"github.com/AdmrlOS/edgewire/internal/trustchain"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
)

type pooled struct {
	client   *Client
	key      string
	o        Options
	prepared *path.PreparedCandidates
	ready    chan struct{}
	ctx      context.Context
	cancel   context.CancelFunc
	err      error
	mu       sync.Mutex
	update   sync.Mutex
	s        session.Session
	nc       *nats.Conn
	nkey     nkeys.KeyPair
	pub      string
	jwt      atomic.Value
	ice      atomic.Pointer[path.ICEPath]
	trust    *grant.TrustStore
	chain    *trustchain.Chain
	accepted grant.SignedGrant
	tracker  *grant.Tracker
	services map[string]string
	refs     int
	idle     *time.Timer
	stopped  bool
	once     sync.Once
	// LAN (lan.go): the credential this session uses, and the device's
	// in-band certificate.
	lan     *lanCand
	lanCert atomic.Pointer[inbandCert]
	// budget is the creating Open's first-response budget (spec/lan.md 6.1).
	budget *firstResponse
	// lanAvailable is the open response's lan_available (spec/lan.md 3.2.1).
	lanAvailable bool
}

func (c *Client) Open(ctx context.Context, o Options) (*Conn, error) {
	o, err := defaults(o)
	if err != nil {
		return nil, err
	}
	// spec/lan.md section 6.1. Without a covering credential auto is the
	// cloud Open unchanged.
	switch {
	case o.LAN == LANOnly:
		return c.openLAN(ctx, o, c.lanCandidate(o), nil)
	case lanEligible(o):
		if lc := c.lanCandidate(o); lc != nil {
			return c.openAuto(ctx, o, lc)
		}
	}
	return c.openCloud(ctx, o, nil)
}

// openCloud is the control-plane Open (client-api.md 2.2). budget, when
// set, bounds the first control-plane response (spec/lan.md 6.1 rule 2).
func (c *Client) openCloud(ctx context.Context, o Options, budget *firstResponse) (*Conn, error) {
	ctx = withBudget(ctx, budget)
	var prepared *path.PreparedCandidates
	if o.PathPolicy != RelayOnly {
		// Bind preparation to the client lifetime: an individual caller may
		// abandon a shared pooled dial while another caller still awaits it.
		prepared = path.PrepareCandidates(c.ctx, path.ICEConfig{Net: c.net, IncludeLoopback: c.opts.IncludeLoopback}, c.opts.STUNURLs...)
		defer func() { prepared.Close() }()
	}
	t, err := c.token(ctx, o, false)
	if err != nil {
		return nil, err
	}
	principal := t.Subject.Kind + ":" + t.Subject.ID
	if o.cred.passthrough() {
		principal += "|" + t.ID
	}
	live := o.Liveness
	if live == "fast" {
		live = Fast
	}
	// The path class "cloud" keeps cloud and LAN sessions apart (client-api.md 6.1).
	key := fmt.Sprintf("%s|%s|%s|%s|workload-forward|%s|%v|cloud", o.APIURL, principal, o.OrgID, o.DeviceID, live, o.CustomLiveness)
	conn, err := c.attach(ctx, o, key, prepared, func(p *pooled) { p.budget = budget })
	prepared = nil // attach owns it
	if err == nil {
		c.maybeRefreshLAN(o, conn.p.lanAvailable)
	}
	return conn, err
}

// attach joins or creates the pooled session for key and opens a
// connection on it. init configures a new pooled session before its dial.
func (c *Client) attach(ctx context.Context, o Options, key string, prepared *path.PreparedCandidates, init func(*pooled)) (*Conn, error) {
	defer func() { prepared.Close() }()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	p := c.pool[key]
	if p == nil {
		p = &pooled{client: c, key: key, o: o, prepared: prepared, ready: make(chan struct{}), services: map[string]string{}}
		prepared = nil // the pooled dial owns candidate cleanup from here
		if init != nil {
			init(p)
		}
		p.ctx, p.cancel = context.WithCancel(c.ctx)
		c.pool[key] = p
		go p.establish()
	}
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		c.mu.Unlock()
		return nil, ErrSessionLost
	}
	if p.idle != nil {
		p.idle.Stop()
	}
	p.refs++
	p.mu.Unlock()
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		p.abandon()
		return nil, typed(ctx.Err())
	case <-p.ready:
	}
	if p.err != nil {
		p.release()
		return nil, typed(p.err)
	}
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		p.release()
		return nil, ErrSessionLost
	}
	if !sameTransport(p.o, o) {
		p.mu.Unlock()
		p.release()
		return nil, ErrInvalidArgument
	}
	p.mu.Unlock()
	conn, err := p.open(ctx, o)
	if err != nil {
		p.release()
		return nil, typed(err)
	}
	return conn, nil
}
func sameTransport(a, b Options) bool {
	return a.BulkPolicy == b.BulkPolicy && a.BulkShare == b.BulkShare && a.PathPolicy == b.PathPolicy && a.CongestionControl == b.CongestionControl && a.LocalRateMbps == b.LocalRateMbps && a.FixedFEC == b.FixedFEC && a.WindowCeiling == b.WindowCeiling
}
func (p *pooled) abandon() {
	p.mu.Lock()
	p.refs--
	empty := p.refs == 0
	p.mu.Unlock()
	if empty {
		p.cancel()
	}
}
func (p *pooled) establish() {
	err := p.dial()
	p.err = err
	if err != nil {
		p.stop()
	}
	close(p.ready)
	if err == nil {
		p.mu.Lock()
		if p.refs == 0 && !p.stopped {
			p.idle = time.AfterFunc(max(p.o.PoolIdle, time.Second), p.idleStop)
		}
		p.mu.Unlock()
		go p.loop()
	}
}
func (p *pooled) dial() error {
	defer p.prepared.Close()
	if p.lan != nil {
		return p.dialLAN()
	}
	ctx, cancel := context.WithTimeout(p.ctx, 30*time.Second)
	defer cancel()
	chain, err := p.client.trustChain()
	if err != nil {
		return err
	}
	trust := chain.Store()
	p.chain, p.trust = chain, trust
	k, err := identity.Generate()
	if err != nil {
		return ErrInternal
	}
	p.nkey, err = nkeys.CreateUser()
	if err != nil {
		return ErrInternal
	}
	p.pub, err = p.nkey.PublicKey()
	if err != nil {
		return ErrInternal
	}
	ed, ml := k.Public().B64()
	live := "fast"
	if p.o.Liveness == Economy {
		live = "economy"
	}
	// Credentials can be sent before grant-specific TURN URLs are known.
	// Preserve these bytes when the actual agent is constructed after the POST.
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return ErrInternal
	}
	localICE := signal.ICEInfo{Ufrag: hex.EncodeToString(seed[:8]), Pwd: hex.EncodeToString(seed[8:]), Candidates: p.prepared.Candidates()}
	body := map[string]any{"client_ice": localICE, "device_id": p.o.DeviceID, "targets": []string{p.o.Service}, "client_pub": map[string]string{"ed25519": ed, "mldsa65": ml}, "nats_pub": p.pub, "liveness": live, "versions": grant.SupportedVersions()}
	if p.o.CustomLiveness != (grant.Liveness{}) {
		body["liveness"] = p.o.CustomLiveness
	}
	var off offer
	if err = p.client.call(withBudget(ctx, p.budget), p.o, http.MethodPost, "", body, &off); err != nil {
		return err
	}
	// Keep the SID for best-effort End even when a hostile response fails verification.
	p.accepted = off.Signed
	if err = installIssuerCert(chain, off.Cert, off.Signed); err != nil {
		return err
	}
	g, err := trust.Verify(off.Signed)
	if err != nil {
		return ErrAuthFailed
	}
	if g.Dev != p.o.DeviceID || g.Org != p.o.OrgID || g.SID != off.SID || !k.Public().Equal(g.ClientPub) || len(g.Targets) != 1 || g.Targets[0] != p.o.Service {
		return ErrAuthFailed
	}
	p.tracker = grant.NewTracker(g)
	p.lanAvailable = off.LAN
	for _, s := range off.Services {
		p.services[s.Name] = s.Protocol
	}
	if p.services[p.o.Service] != "tcp" && p.services[p.o.Service] != "udp" {
		return ErrServiceNotFound
	}
	if p.o.Reliability.class != 0 && p.services[p.o.Service] != "udp" {
		return ErrReliabilityUnsupported
	}
	p.jwt.Store(off.JWT)
	opts := []nats.Option{nats.UserJWT(func() (string, error) { return p.jwt.Load().(string), nil }, p.nkey.Sign), nats.CustomInboxPrefix(off.Inbox), nats.Timeout(5 * time.Second), nats.MaxReconnects(62), nats.CustomReconnectDelay(func(n int) time.Duration {
		return min(200*time.Millisecond*time.Duration(1<<min(n-1, 4)), 2*time.Second)
	}), nats.ReconnectHandler(func(*nats.Conn) {
		if ice := p.ice.Load(); ice != nil {
			ice.Resend()
		}
		p.log("signalling-reconnected")
	}), nats.ErrorHandler(func(*nats.Conn, *nats.Subscription, error) { p.log("signalling-error") })}
	if len(off.URLs) == 0 {
		return ErrNoPath
	}
	for _, raw := range off.URLs {
		u, e := url.Parse(raw)
		if e != nil || u.User != nil || u.Host == "" {
			return ErrAuthFailed
		}
		if !loopback(u.Hostname()) {
			if u.Scheme != "tls" {
				return ErrAuthFailed
			}
			opts = append(opts, nats.Secure(&tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}))
		}
	}
	nc, err := nats.Connect(strings.Join(off.URLs, ","), opts...)
	if err != nil {
		return ErrNoPath
	}
	p.nc = nc
	sig, err := signal.NewNATS(nc, signal.SideClient, p.o.DeviceID, g.SID)
	if err != nil {
		return ErrNoPath
	}
	s, err := engine.Dial(p.ctx, off.Signed, off.ICE, sig, engine.Options{Prepared: p.prepared, LocalICE: &localICE, Key: k, Trust: trust, Device: p.o.DeviceID, Org: p.o.OrgID, PathPolicy: p.o.PathPolicy, CongestionControl: p.o.CongestionControl, BulkPolicy: p.o.BulkPolicy, BulkShare: p.o.BulkShare, LocalRateMbps: p.o.LocalRateMbps, FixedFEC: p.o.FixedFEC, WindowCeiling: p.o.WindowCeiling, Net: p.client.net, NetChange: p.client.opts.NetChange, IncludeLoopback: p.client.opts.IncludeLoopback, Logger: p.o.Logger, OnICE: func(i *path.ICEPath) { p.ice.Store(i) }, OnNetChange: func() { _ = nc.ForceReconnect() }})
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.s = s
	stopped := p.stopped
	p.mu.Unlock()
	if stopped {
		_ = s.Close(session.OK, "")
		return ErrClosed
	}
	p.log("path-changed")
	return nil
}
func (p *pooled) log(event string) {
	if p.o.Logger != nil {
		p.o.Logger.Info("edgewire", "event", event)
	}
}
func (p *pooled) idleStop() {
	p.mu.Lock()
	idle := p.refs == 0
	p.mu.Unlock()
	if idle {
		p.stop()
	}
}
func (p *pooled) release() {
	p.mu.Lock()
	p.refs--
	if p.refs == 0 && !p.stopped {
		if p.idle != nil {
			p.idle.Stop()
		}
		p.idle = time.AfterFunc(p.o.PoolIdle, p.idleStop)
	}
	p.mu.Unlock()
}
func (p *pooled) stop() {
	p.once.Do(func() {
		p.cancel()
		p.mu.Lock()
		p.stopped = true
		if p.idle != nil {
			p.idle.Stop()
		}
		s := p.s
		p.mu.Unlock()
		p.client.mu.Lock()
		if p.client.pool[p.key] == p {
			delete(p.client.pool, p.key)
		}
		p.client.mu.Unlock()
		if s != nil {
			_ = s.Close(session.OK, "")
		}
		if p.nc != nil {
			p.nc.Close()
		}
		if p.nkey != nil {
			p.nkey.Wipe()
		}
		// accepted is guarded by update; never end a SID taken from an unverified grant.
		p.update.Lock()
		tracker := p.tracker
		p.update.Unlock()
		if tracker != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = p.client.call(ctx, p.o, http.MethodDelete, "/"+url.PathEscape(tracker.Current().SID), nil, nil)
		}
	})
}
func (p *pooled) change(ctx context.Context, service string) error {
	p.update.Lock()
	defer p.update.Unlock()
	if p.lan != nil {
		// LAN: no renewal or upgrade; the credential fixes the targets
		// (spec/lan.md 6.2).
		if service != "" && !p.lan.cred.HasTarget(service) {
			return ErrServiceNotFound
		}
		return nil
	}
	if service != "" && p.services[service] != "" {
		return nil
	}
	body := map[string]any{"signed_grant": p.accepted, "nats_pub": p.pub}
	route := "renew"
	if service != "" {
		route = "upgrade"
		body["add_targets"] = []string{service}
	}
	var next successor
	err := p.client.call(ctx, p.o, http.MethodPost, "/"+url.PathEscape(p.tracker.Current().SID)+"/"+route, body, &next)
	if err != nil {
		return err
	}
	if err = installIssuerCert(p.chain, next.Cert, next.Signed); err != nil {
		return err
	}
	g, err := p.trust.Verify(next.Signed)
	if err != nil {
		return ErrAuthFailed
	}
	if _, err = p.tracker.Check(g, time.Now()); err != nil {
		return ErrAuthFailed
	}
	if next.JWT != "" {
		p.jwt.Store(next.JWT)
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err = p.s.RenewGrant(rctx, next.Signed); err != nil {
		return typed(err)
	}
	if _, _, err = p.tracker.Accept(g, time.Now()); err != nil {
		return ErrAuthFailed
	}
	p.accepted = next.Signed
	for _, s := range next.Services {
		p.services[s.Name] = s.Protocol
	}
	p.log(route)
	return nil
}
func (p *pooled) loop() {
	if p.lan != nil {
		// LAN sessions end at credential exp (the session closes itself)
		// and are never migrated to the cloud (spec/lan.md 6.1).
		select {
		case <-p.ctx.Done():
		case <-p.s.Done():
		}
		p.stop()
		return
	}
	for {
		g := p.tracker.Current()
		when := time.Unix(g.NBF, 0).Add(time.Duration(g.EXP-g.NBF) * time.Second * 2 / 3)
		timer := time.NewTimer(max(time.Until(when), time.Millisecond))
		select {
		case <-p.ctx.Done():
			timer.Stop()
			p.stop()
			return
		case <-p.s.Done():
			timer.Stop()
			p.stop()
			return
		case e, ok := <-p.s.Events():
			timer.Stop()
			if !ok {
				p.stop()
				return
			}
			switch e.Type {
			case session.EventDegraded:
				_ = p.nc.ForceReconnect()
				p.log("degraded")
			case session.EventPathChanged:
				p.log("recovered")
				if p.o.PathPolicy == DirectOnly && e.Path.Kind.Relayed() {
					_ = p.s.Close(session.NoPath, "")
				}
			}
		case <-timer.C:
			ctx, cancel := context.WithTimeout(p.ctx, 15*time.Second)
			err := p.change(ctx, "")
			cancel()
			if errors.Is(err, ErrNotAuthorised) || errors.Is(err, ErrNotAuthenticated) {
				_ = p.s.Close(session.Revoked, "")
				p.stop()
				return
			}
			if err != nil {
				p.log("renewal-retry")
				select {
				case <-time.After(10 * time.Second):
				case <-p.s.Done():
					p.stop()
					return
				case <-p.ctx.Done():
					p.stop()
					return
				}
			}
		}
	}
}
