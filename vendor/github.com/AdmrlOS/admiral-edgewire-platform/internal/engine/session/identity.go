package session

import "github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"

// IdentityInfo describes the immutable initial, channel-authenticated binding.
type IdentityInfo struct {
	SID, IssuerKID         string
	Verified               bool
	Client, Device, Issuer identity.PublicKey
}

func (c *Conn) Identity() IdentityInfo {
	if !c.authenticated.Load() {
		return IdentityInfo{}
	}
	select {
	case <-c.done:
		return IdentityInfo{}
	default:
	}
	g := c.cfg.initial
	copyKey := func(p identity.PublicKey) identity.PublicKey {
		return identity.PublicKey{Ed25519: append([]byte(nil), p.Ed25519...), MLDSA65: append([]byte(nil), p.MLDSA65...)}
	}
	return IdentityInfo{SID: g.SID, IssuerKID: g.IssuerKID, Verified: true, Client: copyKey(g.ClientPub), Device: copyKey(g.DevicePub), Issuer: copyKey(g.IssuerPub)}
}
