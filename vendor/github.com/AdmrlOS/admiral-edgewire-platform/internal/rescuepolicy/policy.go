// Package rescuepolicy is private policy over the neutral session engine.
// Concrete rescue verification and renewal tracking never enter the shared engine.
package rescuepolicy

import (
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sessionpolicy"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescue"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescuegrant"
	"time"
)

var preset = grant.TransportParams{MaxIdleTimeoutMs: 30000, KeepAliveMs: 10000, StreamWindowInit: 256 << 10, StreamWindowMax: 2 << 20, ConnWindowMax: 6 << 20, MaxIncomingStream: 64}

type Policy struct {
	trust   *grant.TrustStore
	signed  grant.SignedGrant
	tracker *grant.Tracker
	err     error
}

func New(t *grant.TrustStore, s grant.SignedGrant) *Policy {
	p := &Policy{trust: t, signed: s}
	if t == nil {
		p.err = grant.Bad("trust required")
		return p
	}
	g, err := rescue.Verify(t, s)
	if err != nil {
		p.err = err
		return p
	}
	p.tracker = grant.NewTracker(g)
	p.tracker.RenewalOnly = true
	return p
}
func credential(s sessionpolicy.Credential) grant.SignedGrant {
	return grant.SignedGrant{KID: s.KID, Grant: s.Grant, SigEd: s.SigEd, SigMLDSA: s.SigMLDSA}
}
func snapshot(g *grant.Grant, raw []byte) sessionpolicy.Snapshot {
	p, _ := grant.ResolveWith(preset, grant.TransportParams{}, g.Limits)
	return sessionpolicy.Snapshot{SID: g.SID, Rev: g.Rev, ClientPub: identity.PublicKey{Ed25519: g.ClientPub.Ed25519, MLDSA65: g.ClientPub.MLDSA65}, DevicePub: identity.PublicKey{Ed25519: g.DevicePub.Ed25519, MLDSA65: g.DevicePub.MLDSA65}, Transcript: raw, Targets: g.Targets, NBF: g.NBF, EXP: g.EXP, Params: sessionpolicy.Params{MaxIdleTimeout: p.MaxIdleTimeout, KeepAlive: p.KeepAlive, StreamWindowInit: p.StreamWindowInit, StreamWindowMax: p.StreamWindowMax, ConnWindowMax: p.ConnWindowMax, MaxIncomingStreams: p.MaxIncomingStreams, Mbps: p.Mbps}}
}
func (p *Policy) Initial() (sessionpolicy.Snapshot, error) {
	if p == nil {
		return sessionpolicy.Snapshot{}, grant.Bad("policy required")
	}
	if p.err != nil {
		return sessionpolicy.Snapshot{}, p.err
	}
	return snapshot(p.tracker.Current(), p.signed.Grant), nil
}
func (p *Policy) Check(s sessionpolicy.Credential, now time.Time) (sessionpolicy.Snapshot, error) {
	g, err := rescue.Verify(p.trust, credential(s))
	if err != nil {
		return sessionpolicy.Snapshot{}, err
	}
	if _, err = p.tracker.Check(g, now); err != nil {
		return sessionpolicy.Snapshot{}, err
	}
	return snapshot(g, s.Grant), nil
}
func (p *Policy) Accept(s sessionpolicy.Credential, now time.Time) (sessionpolicy.Snapshot, sessionpolicy.Change, []string, error) {
	g, err := rescue.Verify(p.trust, credential(s))
	if err != nil {
		return sessionpolicy.Snapshot{}, "", nil, err
	}
	k, removed, err := p.tracker.Accept(g, now)
	if err != nil {
		return sessionpolicy.Snapshot{}, "", nil, err
	}
	return snapshot(g, s.Grant), sessionpolicy.Change(k.String()), removed, nil
}
