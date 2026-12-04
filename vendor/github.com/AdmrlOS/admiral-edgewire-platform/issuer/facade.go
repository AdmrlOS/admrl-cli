package issuer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/trustchain"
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

// Config configures the issuer facade.
//
// Signing is the pre-chain single key: it is treated as a legacy key
// (SigningKey{Legacy: true}) and keeps working exactly as before. Keys holds
// any number of keys per scope, each with its issuer certificates and an
// optional legacy flag (spec/trust.md sections 3, 5.2, 7); Signing may be
// nil when Keys is set, and is merged into Keys (by kid) otherwise.
// Revocations are the root-signed lists to publish (latest per scope is
// served); a kid they name is never chosen to sign. RootKIDs is informative
// bundle content. PublicTrust is the legacy (pre-chain) trust array served
// by Trust/ServeTrust and as the bundle's legacy list; it never contains
// roots. Default: one legacy entry per legacy key (its scope and
// LegacyNotAfter).
type Config struct {
	Signing            *grant.Issuer
	Keys               []SigningKey
	Revocations        []trustchain.SignedObject
	RootKIDs           []string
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
type Issuer struct {
	c    Config
	keys []*key
}

func New(c Config) (*Issuer, error) {
	if (c.Signing == nil && len(c.Keys) == 0) || (c.Signing != nil && c.Signing.Key == nil) || c.Signal == nil || c.Device == nil || c.Record == nil {
		return nil, errors.New("issuer: signing, signal, device and record required")
	}
	c.Keys = append([]SigningKey(nil), c.Keys...)
	if c.Signing != nil {
		found := false
		for _, k := range c.Keys {
			found = found || (k.Issuer != nil && k.Issuer.KID == c.Signing.KID)
		}
		if !found {
			c.Keys = append(c.Keys, SigningKey{Issuer: c.Signing, Legacy: true})
		}
	}
	keys, err := newKeys(c.Keys)
	if err != nil {
		return nil, err
	}
	if _, err := revokedKIDs(c.Revocations, time.Now()); err != nil {
		return nil, err
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.TTL == 0 {
		c.TTL = DefaultTTL
	}
	if len(c.PublicTrust) == 0 {
		for _, k := range keys {
			if k.Legacy {
				e := grant.NewTrustEntry(k.scope, k.Issuer.Key.Public())
				e.NotAfter = k.LegacyNotAfter
				c.PublicTrust = append(c.PublicTrust, e)
			}
		}
	}
	// PublicTrust is the legacy array: the legacy parser keeps its exact
	// pre-chain semantics and rejects roots, which belong to verifiers only.
	var own *grant.TrustStore
	if len(c.PublicTrust) > 0 {
		raw, err := json.Marshal(c.PublicTrust)
		if err != nil {
			return nil, err
		}
		if own, err = grant.ParseTrustJSON(raw); err != nil {
			return nil, err
		}
	} else {
		own = grant.NewTrustStore()
	}
	if c.Trust == nil {
		// The issuer verifies presented grants of its own standard keys
		// within the widest bound any verifier may hold for them.
		for _, k := range keys {
			if k.scope != grant.ScopeStandard {
				continue
			}
			// Unbounded legacy keys stay unbounded; otherwise the latest of
			// the legacy not_after and every certificate exp.
			naf := k.LegacyNotAfter
			if !k.Legacy || naf != 0 {
				for _, ct := range k.certs {
					if ct.body.EXP > naf {
						naf = ct.body.EXP
					}
				}
			}
			if err := own.AddBounded(k.Issuer.KID, k.scope, k.Issuer.Key.Public(), 0, naf, len(k.certs) > 0); err != nil {
				return nil, err
			}
		}
		own.Now = c.Now
		c.Trust = own
	}
	return &Issuer{c: c, keys: keys}, nil
}

// sign picks the standard key for an object requested to expire at exp,
// never below floor (a successor's exp may not decrease).
func (i *Issuer) sign(now time.Time, exp, floor int64) (Signer, time.Duration, error) {
	s, err := i.SignerFor(grant.ScopeStandard, now, exp)
	if err != nil {
		return Signer{}, 0, err
	}
	if s.EXP < floor {
		return Signer{}, 0, ErrNoSigningKey
	}
	return s, time.Unix(s.EXP, 0).Sub(now), nil
}

type OpenParams struct {
	MintParams
	NATSPub string
	// LANAvailable is the backend's spec/lan.md 3.2.1 verdict (org LAN
	// entitlement, current device certificate, LAN-enabled service, CLI token
	// or SA JWT caller). Advisory only; echoed as Opened.LANAvailable.
	LANAvailable bool
	// Versions are the grant versions the client advertised in the session
	// request (`versions`); empty means [3], what a client sends that
	// predates the field.
	Versions []int
}

// ErrClientUpgradeRequired: the keys call for a grant version the client did
// not advertise (409 client_upgrade_required). Nothing was signed or sent.
var ErrClientUpgradeRequired = errors.New("issuer: client does not read the grant version this session needs")

type Opened struct {
	SessionResponse
	// IssuerCert is the signing key's certificate (spec/trust.md section 7),
	// nil only for a legacy key without a valid certificate.
	IssuerCert *trustchain.SignedObject `json:"issuer_cert,omitempty"`
	SID        string                   `json:"session_id"`
	Services   []signal.Service         `json:"services"`
	ExpiresAt  int64                    `json:"expires_at"`
	// LANAvailable is the open response's lan_available (control-plane.md 4.1).
	LANAvailable bool `json:"lan_available,omitempty"`
}

func (i *Issuer) Open(ctx context.Context, p OpenParams) (*Opened, error) {
	vs := p.Versions
	if len(vs) == 0 {
		vs = []int{grant.Version}
	}
	if need := grant.VersionFor(p.ClientPub, p.DevicePub); !slices.Contains(vs, need) {
		return nil, fmt.Errorf("%w: needs version %d", ErrClientUpgradeRequired, need)
	}
	p.Now = i.c.Now()
	signer, ttl, err := i.sign(p.Now, p.Now.Add(i.c.TTL).Unix(), 0)
	if err != nil {
		return nil, err
	}
	p.TTL = ttl
	p.STUNURLs = i.c.STUNURLs
	p.TURNURLs = i.c.TURNURLs
	p.TURNSecret = i.c.TURNSecret
	p.TURNTTL = i.c.TURNTTL
	sg, g, err := MintGrant(signer.Issuer, p.MintParams)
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
	return &Opened{SessionResponse: SessionResponse{SignedGrant: sg, DeviceICE: reply.ICE, NATSURLs: append([]string(nil), i.c.NATSURLs...), NATSJWT: jwt, InboxPrefix: InboxPrefix(g.SID)}, IssuerCert: signer.Cert, SID: g.SID, Services: reply.Services, ExpiresAt: g.EXP, LANAvailable: p.LANAvailable}, nil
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
	// IssuerCert is as Opened.IssuerCert.
	IssuerCert *trustchain.SignedObject `json:"issuer_cert,omitempty"`
	NATSJWT    string                   `json:"nats_jwt"`
	ExpiresAt  int64                    `json:"expires_at"`
}

func (i *Issuer) successor(ctx context.Context, p SuccessorParams, upgrade bool) (*Renewed, error) {
	if i.c.Trust == nil {
		return nil, errors.New("issuer: reissue requires own issuer trust")
	}
	old, err := i.c.Trust.Verify(p.Presented)
	if err != nil {
		return nil, err
	}
	now := i.c.Now()
	want := now.Add(i.c.TTL).Unix()
	if want < old.EXP {
		want = old.EXP
	}
	signer, ttl, err := i.sign(now, want, old.EXP)
	if err != nil {
		return nil, err
	}
	r := Reissue{Old: old, SID: p.SID, Principal: p.Principal, HighestRev: p.HighestRev, TTL: ttl, Now: now}
	var sg grant.SignedGrant
	var g *grant.Grant
	if upgrade {
		sg, g, err = Upgrade(signer.Issuer, r, p.Targets, p.Upgrades)
	} else if len(p.Targets) == len(old.Targets) {
		sorted := grant.SortTargets(p.Targets)
		for n := range sorted {
			if sorted[n] != old.Targets[n] {
				return nil, ErrBadTargets
			}
		}
		sg, g, err = Renew(signer.Issuer, r)
	} else {
		sg, g, err = Shrink(signer.Issuer, r, p.Targets)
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
	return &Renewed{SignedGrant: sg, IssuerCert: signer.Cert, NATSJWT: jwt, ExpiresAt: g.EXP}, nil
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
// It is the pre-chain legacy array; ServeTrustBundle serves spec/trust.md section 7.
func (i *Issuer) ServeTrust(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(i.Trust())
}

// ServeTrustBundle serves TrustBundle(now) as the data value of
// GET /v1/edgewire/trust (control-plane.md section 4.6).
func (i *Issuer) ServeTrustBundle(w http.ResponseWriter, r *http.Request) {
	b, err := i.TrustBundle(i.c.Now())
	if err != nil {
		http.Error(w, "trust bundle unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(b)
}

// VerifyUsage verifies v2 only, in the signature form pub calls for (meter.Verify).
// Resolve pub from the durable (dev,sid) binding,
// then deduplicate by (dev,sid,seq); never attribute using current device tenancy.
func VerifyUsage(r meter.UsageRecord, pub identity.PublicKey) error { return meter.Verify(pub, r) }
