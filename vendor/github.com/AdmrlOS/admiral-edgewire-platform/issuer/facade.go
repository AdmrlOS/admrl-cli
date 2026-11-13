package issuer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/signal"
	"github.com/AdmrlOS/admiral-edgewire-platform/meter"
)

// DeviceLink is the backend's authenticated device command transport.
type DeviceLink interface {
	Open(context.Context, string, grant.SignedGrant) (signal.OpenReply, error)
	Close(context.Context, string, string) error
}

// SessionRecord must be stored with an immutable usage attribution binding.
// Record must atomically enforce the backend's cap and HighestRev CAS. Backend
// authorization, token scope, billing locks and revocation remain caller duties.
type SessionRecord struct {
	Signed   grant.SignedGrant
	Grant    *grant.Grant
	Upgrades int
}
type Config struct {
	Signing            *grant.Issuer
	Trust              *grant.TrustStore
	PublicTrust        []grant.TrustEntry
	Signal             JWTMinter
	Device             DeviceLink
	NATSURLs           []string
	STUNURLs, TURNURLs []string
	TURNSecret         []byte
	TTL, TURNTTL       time.Duration
	Now                func() time.Time
	Record             func(context.Context, SessionRecord) error
}
type Issuer struct{ c Config }

func New(c Config) (*Issuer, error) {
	if c.Signing == nil || c.Signing.Key == nil || c.Signal == nil || c.Device == nil || c.Record == nil {
		return nil, errors.New("issuer: signing, signal, device and record required")
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.TTL == 0 {
		c.TTL = DefaultTTL
	}
	if len(c.PublicTrust) == 0 {
		c.PublicTrust = []grant.TrustEntry{grant.NewTrustEntry(grant.ScopeStandard, c.Signing.Key.Public())}
	}
	raw, err := json.Marshal(c.PublicTrust)
	if err != nil {
		return nil, err
	}
	if _, err = grant.ParseTrustJSON(raw); err != nil {
		return nil, err
	}
	if c.Trust == nil {
		c.Trust, err = grant.ParseTrustJSON(raw)
		if err != nil {
			return nil, err
		}
	}
	return &Issuer{c}, nil
}

type OpenParams struct {
	MintParams
	NATSPub string
}
type Opened struct {
	SessionResponse
	SID       string           `json:"session_id"`
	Services  []signal.Service `json:"services"`
	ExpiresAt int64            `json:"expires_at"`
}

func (i *Issuer) Open(ctx context.Context, p OpenParams) (*Opened, error) {
	p.Now = i.c.Now()
	p.TTL = i.c.TTL
	p.STUNURLs = i.c.STUNURLs
	p.TURNURLs = i.c.TURNURLs
	p.TURNSecret = i.c.TURNSecret
	p.TURNTTL = i.c.TURNTTL
	sg, g, err := MintGrant(i.c.Signing, p.MintParams)
	if err != nil {
		return nil, err
	}
	jwt, err := i.jwt(g, p.NATSPub)
	if err != nil {
		return nil, err
	}
	if err = i.c.Record(ctx, SessionRecord{Signed: sg, Grant: g}); err != nil {
		return nil, err
	}
	reply, err := i.c.Device.Open(ctx, g.Dev, sg)
	if err != nil {
		_ = i.Close(ctx, g.Dev, g.SID)
		return nil, err
	}
	if !reply.OK {
		_ = i.Close(ctx, g.Dev, g.SID)
		return nil, &OpenError{reply.Code, reply.Reason}
	}
	return &Opened{SessionResponse: SessionResponse{SignedGrant: sg, DeviceICE: reply.ICE, NATSURLs: append([]string(nil), i.c.NATSURLs...), NATSJWT: jwt, InboxPrefix: InboxPrefix(g.SID)}, SID: g.SID, Services: reply.Services, ExpiresAt: g.EXP}, nil
}

type OpenError struct {
	Code   uint32
	Reason string
}

func (e *OpenError) Error() string { return "issuer: device refused open: " + e.Reason }
func (i *Issuer) jwt(g *grant.Grant, pub string) (string, error) {
	if !i.c.Signal.CanMint(RoleEdgeWireSession) {
		return "", ErrCannotMint
	}
	return i.c.Signal.MintSession(RoleEdgeWireSession, g.Dev, g.SID, pub, time.Unix(g.EXP, 0).Sub(i.c.Now()))
}

// SuccessorParams comes from the owned, locked session record. Presented is
// verified here; never reconstruct Old from untrusted decoded client fields.
type SuccessorParams struct {
	Presented               grant.SignedGrant
	SID, Principal, NATSPub string
	HighestRev              uint64
	Upgrades                int
	// Targets is the fully reauthorized set for renew/shrink, additions for Upgrade.
	Targets []string
}
type Renewed struct {
	SignedGrant grant.SignedGrant `json:"signed_grant"`
	NATSJWT     string            `json:"nats_jwt"`
	ExpiresAt   int64             `json:"expires_at"`
}

func (i *Issuer) successor(ctx context.Context, p SuccessorParams, upgrade bool) (*Renewed, error) {
	if i.c.Trust == nil {
		return nil, errors.New("issuer: reissue requires own issuer trust")
	}
	old, err := i.c.Trust.Verify(p.Presented)
	if err != nil {
		return nil, err
	}
	r := Reissue{Old: old, SID: p.SID, Principal: p.Principal, HighestRev: p.HighestRev, TTL: i.c.TTL, Now: i.c.Now()}
	var sg grant.SignedGrant
	var g *grant.Grant
	if upgrade {
		sg, g, err = Upgrade(i.c.Signing, r, p.Targets, p.Upgrades)
	} else if len(p.Targets) == len(old.Targets) {
		sorted := grant.SortTargets(p.Targets)
		for n := range sorted {
			if sorted[n] != old.Targets[n] {
				return nil, ErrBadTargets
			}
		}
		sg, g, err = Renew(i.c.Signing, r)
	} else {
		sg, g, err = Shrink(i.c.Signing, r, p.Targets)
	}
	if err != nil {
		return nil, err
	}
	jwt, err := i.jwt(g, p.NATSPub)
	if err != nil {
		return nil, err
	}
	upgrades := p.Upgrades
	if upgrade {
		upgrades++
	}
	if err = i.c.Record(ctx, SessionRecord{Signed: sg, Grant: g, Upgrades: upgrades}); err != nil {
		return nil, err
	}
	return &Renewed{SignedGrant: sg, NATSJWT: jwt, ExpiresAt: g.EXP}, nil
}
func (i *Issuer) Renew(ctx context.Context, p SuccessorParams) (*Renewed, error) {
	return i.successor(ctx, p, false)
}
func (i *Issuer) Shrink(ctx context.Context, p SuccessorParams) (*Renewed, error) {
	return i.successor(ctx, p, false)
}
func (i *Issuer) Upgrade(ctx context.Context, p SuccessorParams) (*Renewed, error) {
	return i.successor(ctx, p, true)
}
func (i *Issuer) Close(ctx context.Context, dev, sid string) error {
	return i.c.Device.Close(ctx, dev, sid)
}
func (i *Issuer) Trust() []grant.TrustEntry {
	return append([]grant.TrustEntry(nil), i.c.PublicTrust...)
}

// ServeTrust serves the authenticated route's data value; the backend wraps its envelope.
func (i *Issuer) ServeTrust(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(i.Trust())
}

// VerifyUsage verifies v2 only. Resolve pub from the durable (dev,sid) binding,
// then deduplicate by (dev,sid,seq); never attribute using current device tenancy.
func VerifyUsage(r meter.UsageRecord, pub identity.PublicKey) error { return meter.Verify(pub, r) }
