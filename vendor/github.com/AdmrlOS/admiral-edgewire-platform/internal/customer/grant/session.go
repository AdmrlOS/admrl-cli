package grant

import (
	"fmt"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sessionpolicy"
	"time"
)

// SessionPolicy is fixed customer authorization. There are no verifier callbacks
// or rescue switches: every credential uses the customer trust-store verifier.
type SessionPolicy struct {
	trust   *TrustStore
	signed  SignedGrant
	tracker *Tracker
	err     error
	issuer  TrustedKey
}

func NewSessionPolicy(trust *TrustStore, signed SignedGrant, services func(string) (string, bool)) *SessionPolicy {
	p := &SessionPolicy{trust: trust, signed: signed}
	if trust == nil {
		p.err = bad("trust store required")
		return p
	}
	g, issuer, err := trust.VerifyWithIssuer(signed)
	if err != nil {
		p.err = err
		return p
	}
	p.issuer = issuer
	p.tracker = NewTracker(g)
	if services != nil {
		p.tracker.Available = func(added []string) error {
			for _, t := range added {
				if _, ok := services(t); !ok {
					return fmt.Errorf("service %q not offered", t)
				}
			}
			return nil
		}
	}
	return p
}
func snapshot(g *Grant, raw []byte) sessionpolicy.Snapshot {
	p, _ := g.Params()
	return sessionpolicy.Snapshot{SID: g.SID, Rev: g.Rev, ClientPub: g.ClientPub, DevicePub: g.DevicePub, Transcript: raw, Targets: g.Targets, NBF: g.NBF, EXP: g.EXP, Params: p}
}
func (p *SessionPolicy) Initial() (sessionpolicy.Snapshot, error) {
	if p == nil {
		return sessionpolicy.Snapshot{}, bad("policy required")
	}
	if p.err != nil {
		return sessionpolicy.Snapshot{}, p.err
	}
	s := snapshot(p.tracker.Current(), p.signed.Grant)
	s.IssuerKID, s.IssuerPub = p.signed.KID, p.issuer.Pub
	return s, nil
}
func (p *SessionPolicy) Check(s SignedGrant, now time.Time) (sessionpolicy.Snapshot, error) {
	g, err := p.trust.Verify(s)
	if err != nil {
		return sessionpolicy.Snapshot{}, err
	}
	if _, err = p.tracker.Check(g, now); err != nil {
		return sessionpolicy.Snapshot{}, err
	}
	return snapshot(g, s.Grant), nil
}
func (p *SessionPolicy) Accept(s SignedGrant, now time.Time) (sessionpolicy.Snapshot, sessionpolicy.Change, []string, error) {
	g, err := p.trust.Verify(s)
	if err != nil {
		return sessionpolicy.Snapshot{}, "", nil, err
	}
	kind, removed, err := p.tracker.Accept(g, now)
	if err != nil {
		return sessionpolicy.Snapshot{}, "", nil, err
	}
	return snapshot(g, s.Grant), sessionpolicy.Change(kind.String()), removed, nil
}

// CurrentGrant is for customer facades, never for neutral session mechanics.
func CurrentGrant(p sessionpolicy.Authority) *Grant { return p.(*SessionPolicy).tracker.Current() }
