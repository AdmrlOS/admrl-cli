package edgewire

import (
	"crypto/sha256"
	"fmt"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/session"
)

// PublicKeyInfo is a copied public key. SHA256 is hex SHA-256 of Bytes.
type PublicKeyInfo struct {
	Algorithm string
	Bytes     []byte
	SHA256    string
}

// PublicIdentity is a hybrid signing identity, not a TLS certificate, KEM or signalling nkey.
// SHA256 hashes Ed25519 bytes followed by ML-DSA-65 bytes (fixed-size encodings).
type PublicIdentity struct {
	Ed25519, MLDSA65 PublicKeyInfo
	SHA256           string
}

// IdentityInfo is an independently owned snapshot of the initial session binding.
// Verified requires issuer signature verification and the peer's channel-bound hybrid Auth.
// Renewal retains this binding; a replacement handshake returns a new binding.
type IdentityInfo struct {
	SID, IssuerKID         string
	Verified               bool
	Client, Device, Issuer PublicIdentity
}

func publicIdentity(p identity.PublicKey) PublicIdentity {
	key := func(name string, b []byte) PublicKeyInfo {
		return PublicKeyInfo{Algorithm: name, Bytes: append([]byte(nil), b...), SHA256: fmt.Sprintf("%x", sha256.Sum256(b))}
	}
	both := append(append([]byte(nil), p.Ed25519...), p.MLDSA65...)
	return PublicIdentity{Ed25519: key("Ed25519", p.Ed25519), MLDSA65: key("ML-DSA-65", p.MLDSA65), SHA256: fmt.Sprintf("%x", sha256.Sum256(both))}
}

// Identity returns no verified claim while a replacement handshake is pending,
// after session loss, or when the session has not authenticated. It never initiates recovery.
func (c *Conn) Identity() IdentityInfo {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return IdentityInfo{}
	}
	c.recoveryMu.Lock()
	next, pending := c.replacement, c.recovering != nil
	c.recoveryMu.Unlock()
	if next != nil {
		return next.Identity()
	}
	if pending || c.p == nil || c.p.s == nil {
		return IdentityInfo{}
	}
	s, ok := c.p.s.(interface{ Identity() session.IdentityInfo })
	if !ok {
		return IdentityInfo{}
	}
	in := s.Identity()
	if !in.Verified || in.IssuerKID == "" || len(in.Issuer.Ed25519) == 0 {
		return IdentityInfo{}
	}
	return IdentityInfo{SID: in.SID, IssuerKID: in.IssuerKID, Verified: true, Client: publicIdentity(in.Client), Device: publicIdentity(in.Device), Issuer: publicIdentity(in.Issuer)}
}
