// Package rescue is Admiral's INTERNAL platform API for admin SSH, workload
// exec and admin debug. It is not a customer API or public conformance surface.
// Authorization (including platform-admin and consent gates) belongs to the
// backend. Its packet relay fallback is never enabled for customer sessions.
package rescue

import (
	"context"
	"io"
	"net"
	"sync"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/session"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/observation"
	engine "github.com/AdmrlOS/admiral-edgewire-platform/internal/rescue"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescue/client"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescue/server"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescue/signal"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescue/stdio"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescuegrant"
)

const (
	ApplicationAdminSSH      = engine.ApplicationAdminSSH
	ApplicationWorkloadExec  = engine.ApplicationWorkloadExec
	ApplicationAdminDebug    = engine.ApplicationAdminDebug
	ApplicationWorkloadDev   = engine.ApplicationWorkloadDev
	ApplicationWorkloadFiles = engine.ApplicationWorkloadFiles
)

type MintParams = engine.MintParams

// Rescue grant versions: GrantVersion for two ML-DSA-65 keys,
// GrantVersionTagged when either key is not; GrantVersionFor picks. MintGrant
// chooses by itself; a control plane uses these to refuse a client that does
// not read the version the keys need before it mints.
const (
	GrantVersion       = engine.Version
	GrantVersionTagged = engine.VersionTagged
)

var GrantVersionFor = engine.VersionFor

type Options = client.Options
type HostOptions = server.Options
type Target = stdio.Target
type Targets = stdio.Targets
type Offer struct {
	SignedGrant grant.SignedGrant
	DeviceICE   signal.ICEInfo
}
type Session struct {
	conn      session.Session
	target    string
	onNATSJWT func(string)

	// Include credential installation in the renewal transaction, not just the
	// engine verdict. Lazy initialization also supports package-local fixtures.
	renewOnce sync.Once
	renewGate chan struct{}
}

func MintGrant(i *grant.Issuer, p MintParams) (grant.SignedGrant, *grant.Grant, error) {
	return engine.MintGrant(i, p)
}
func NewSID(application string) (string, error) { return engine.NewSID(application) }

// DecodeSigned checks the bounded rescue schema and policy, but NOT signatures
// or time. Use only for non-authorizing hints; authorization requires Verify.
func DecodeSigned(g grant.SignedGrant) (*grant.Grant, error) { return engine.Decode(g) }

func Verify(t *grant.TrustStore, g grant.SignedGrant) (*grant.Grant, error) {
	return engine.Verify(t, g)
}

// Dial owns sig. ForceNATS in Options selects the packet fallback explicitly;
// otherwise ICE/TURN is tried first. The caller owns JWT rotation/reconnect.
func Dial(ctx context.Context, o Offer, sig signal.Signaler, opt Options) (*Session, error) {
	c, err := client.Dial(ctx, o.SignedGrant, o.DeviceICE, sig, opt)
	if err != nil {
		return nil, err
	}
	return &Session{conn: c, target: verifiedTarget(o.SignedGrant), onNATSJWT: opt.OnNATSJWT}, nil
}

// Accept pins Application in HostOptions and accepts built-in stdio targets.
// Agent routing must keep this subscription separate from device.Serve.
func Accept(ctx context.Context, sg grant.SignedGrant, sig signal.Signaler, targets Targets, opt HostOptions) (*Session, error) {
	c, err := server.Accept(ctx, sg, sig, targets, opt)
	if err != nil {
		return nil, err
	}
	return &Session{conn: c, target: verifiedTarget(sg)}, nil
}
func (s *Session) OpenStream(ctx context.Context) (io.ReadWriteCloser, error) {
	return s.conn.OpenStream(ctx, s.target)
}
func (s *Session) AcceptStream(ctx context.Context) (net.Conn, error) {
	c, _, err := s.conn.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	if owned, ok := s.conn.(interface{ Lifecycle() *observation.Lifecycle }); ok {
		return owned.Lifecycle().TrackStream(c)
	}
	return c, nil
}
func (s *Session) Done() <-chan struct{} { return s.conn.Done() }
func (s *Session) Close() error          { return s.conn.Close(session.OK, "rescue closed") }
func (s *Session) Renew(ctx context.Context, sg grant.SignedGrant) error {
	return s.RenewWithJWT(ctx, sg, "")
}

// RenewWithJWT delivers a nonempty rotated credential only after peer acceptance.
// The callback must update the holder used by nats.UserJWT before reconnecting.
// It runs serially with renewals and must not synchronously renew this session.
// Close never waits for the callback; a queued caller can cancel or observe Done.
func (s *Session) RenewWithJWT(ctx context.Context, sg grant.SignedGrant, jwt string) error {
	s.renewOnce.Do(func() { s.renewGate = make(chan struct{}, 1) })
	select {
	case s.renewGate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	case <-s.conn.Done():
		return net.ErrClosed
	}
	defer func() { <-s.renewGate }()
	// A ready gate must not let an already-cancelled/closed waiter do work.
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-s.conn.Done():
		return net.ErrClosed
	default:
	}
	if err := s.conn.RenewGrant(ctx, engine.Credential(sg)); err != nil {
		return err
	}
	if jwt != "" && s.onNATSJWT != nil {
		s.onNATSJWT(jwt)
	}
	return nil
}

func verifiedTarget(s grant.SignedGrant) string { g, _ := engine.Decode(s); return g.Targets[0] }
