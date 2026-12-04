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
	return IdentityInfo{SID: g.SID, IssuerKID: g.IssuerKID, Verified: true, Client: g.ClientPub.Clone(), Device: g.DevicePub.Clone(), Issuer: g.IssuerPub.Clone()}
}
