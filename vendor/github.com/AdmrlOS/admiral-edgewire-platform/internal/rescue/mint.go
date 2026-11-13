package rescue

import (
	"errors"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescuegrant"
	"github.com/AdmrlOS/admiral-edgewire-platform/issuer"
)

// MintParams is the input of MintGrant.
type MintParams struct {
	Application string
	Org, Dev    string
	Principal   string
	ClientPub   identity.PublicKey
	DevicePub   identity.PublicKey

	Relay    bool // org has relay; false strips TURN servers
	NATS     bool // request the NATS packet path
	Internal bool // org is internal (required for NATS on non-rescue grants; always true here)

	STUNURLs   []string
	TURNURLs   []string
	TURNSecret []byte

	Limits  grant.Limits
	TTL     time.Duration
	TURNTTL time.Duration
	Now     time.Time
}

// MintGrant builds, validates and signs a rescue grant.
func MintGrant(iss *grant.Issuer, p MintParams) (grant.SignedGrant, *grant.Grant, error) {
	if iss == nil {
		return grant.SignedGrant{}, nil, errors.New("rescue: no signing key")
	}
	if p.TTL == 0 {
		p.TTL = issuer.DefaultTTL
	}
	if p.Now.IsZero() {
		p.Now = time.Now()
	}
	sid, err := NewSID(p.Application)
	if err != nil {
		return grant.SignedGrant{}, nil, err
	}
	b := binding[p.Application]
	servers := []grant.ICEServer{}
	if len(p.STUNURLs) > 0 {
		servers = append(servers, grant.ICEServer{URLs: p.STUNURLs})
	}
	relay := p.Relay && len(p.TURNURLs) > 0
	if relay {
		if len(p.TURNSecret) == 0 {
			return grant.SignedGrant{}, nil, errors.New("rescue: relay requested without TURN secret")
		}
		ttl := p.TURNTTL
		if ttl == 0 {
			ttl = issuer.DefaultTURNTTL
		}
		if min := p.TTL + issuer.TURNExtra; ttl < min {
			ttl = min
		}
		user, cred := issuer.TURNCredentials(p.TURNSecret, sid, p.Now.Add(ttl))
		servers = append(servers, grant.ICEServer{URLs: p.TURNURLs, Username: user, Credential: cred})
	}
	g := &grant.Grant{V: Version, Application: p.Application, SID: sid, Org: p.Org, Dev: p.Dev, Principal: p.Principal,
		Scope: grant.ScopeRescue, ClientPub: p.ClientPub, DevicePub: p.DevicePub, Targets: []string{b.target},
		Paths: grant.Paths{Relay: relay, NATS: p.NATS}, ICEServers: servers, Preset: grant.PresetRescue, Limits: p.Limits,
		NBF: p.Now.Unix(), EXP: p.Now.Add(p.TTL).Unix()}
	sg, err := Sign(iss, g)
	if err != nil {
		return grant.SignedGrant{}, nil, err
	}
	return sg, g, nil
}
