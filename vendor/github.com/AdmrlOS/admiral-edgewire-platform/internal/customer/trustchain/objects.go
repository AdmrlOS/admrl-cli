// Package trustchain implements spec/trust.md: root-signed issuer
// certificates and revocation lists over the hybrid SignedObject envelope,
// and the Chain that turns a trust configuration (roots and legacy issuer
// entries) plus verified objects into the issuer trust set that grant
// verification looks keys up in.
//
// The package is scope-generic: it knows the standard and rescue scope
// bounds but no rescue policy, so it can be shared by every verifier. A
// customer verifier restricts itself with Options.Scopes.
package trustchain

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/wirecodec"
	"github.com/fxamacker/cbor/v2"
)

// Signing domains (spec/trust.md section 2).
const (
	DomainCert       = "edgewire-issuer-cert"
	DomainRevocation = "edgewire-issuer-revocation"
)

// Bounds (spec/trust.md sections 2 to 4 and 7).
const (
	Version         = 1
	MaxObjectBytes  = 16 << 10 // CBOR size of a SignedObject
	MaxListLifetime = 15552000 // 180 d
	MaxRevoked      = 256
	MaxBundleCerts  = 32
	// Skew is the clock tolerance in seconds (spec/trust.md section 6).
	Skew = 30
)

const (
	scopeStandard = grant.ScopeStandard
	scopeInternal = "rescue"
)

// MaxCert returns MAXCERT(scope) in seconds, 0 for an unknown scope.
func MaxCert(scope string) int64 {
	switch scope {
	case scopeStandard:
		return 7776000 // 90 d
	case scopeInternal:
		return 2678400 // 31 d
	}
	return 0
}

// Errors. Every rejection wraps exactly one of these.
var (
	ErrMalformed     = errors.New("trustchain: malformed object")
	ErrUnknownSigner = errors.New("trustchain: signer is not a trusted root")
	ErrScopeExcluded = errors.New("trustchain: scope excluded in this context")
	ErrSignature     = errors.New("trustchain: bad signature")
	ErrBounds        = errors.New("trustchain: field out of bounds")
	ErrNotYetValid   = errors.New("trustchain: not yet valid")
	ErrExpired       = errors.New("trustchain: expired")
	ErrRootKID       = errors.New("trustchain: names a root key")
	ErrRevoked       = errors.New("trustchain: issuer key revoked")
	ErrCollision     = errors.New("trustchain: kid already trusted with another key")
	ErrRollback      = errors.New("trustchain: revocation list older than accepted")
	ErrRootMisuse    = errors.New("trustchain: revocation list with accepted seq but different bytes")
)

func fail(sentinel error, format string, a ...any) error {
	return fmt.Errorf("%w: %s", sentinel, fmt.Sprintf(format, a...))
}

// SignedObject is the envelope of spec/trust.md section 2. In JSON the byte
// strings are standard base64 (encoding/json's []byte form).
type SignedObject struct {
	KID        string `cbor:"kid" json:"kid"`
	Body       []byte `cbor:"body" json:"body"`
	SigEd25519 []byte `cbor:"sig_ed25519" json:"sig_ed25519"`
	SigMLDSA65 []byte `cbor:"sig_mldsa65" json:"sig_mldsa65"`
}

// MarshalCBOR-free helpers: the envelope uses the shared deterministic codec.

// Encode returns the deterministic CBOR form of the envelope.
func (o SignedObject) Encode() ([]byte, error) { return wirecodec.Marshal(o) }

// DecodeSignedObject strictly decodes the CBOR form of an envelope.
func DecodeSignedObject(b []byte) (SignedObject, error) {
	if len(b) > MaxObjectBytes {
		return SignedObject{}, fail(ErrMalformed, "object of %d bytes", len(b))
	}
	var o SignedObject
	if err := strictDecode(b, &o, "kid", "body", "sig_ed25519", "sig_mldsa65"); err != nil {
		return SignedObject{}, err
	}
	return o, nil
}

// check applies the envelope size cap to an object received in any form.
func (o SignedObject) check() error {
	b, err := o.Encode()
	if err != nil {
		return fail(ErrMalformed, "%v", err)
	}
	if len(b) > MaxObjectBytes {
		return fail(ErrMalformed, "object of %d bytes", len(b))
	}
	return nil
}

// verify checks both signatures over domain || body with pub.
func (o SignedObject) verify(domain string, pub identity.PublicKey) error {
	msg := append([]byte(domain), o.Body...)
	if err := identity.Verify(pub, msg, identity.Signature{Ed25519: o.SigEd25519, MLDSA65: o.SigMLDSA65}); err != nil {
		return fail(ErrSignature, "%v", err)
	}
	return nil
}

// IssuerCert is the certificate body v1 (spec/trust.md section 3.1).
type IssuerCert struct {
	V      uint64             `cbor:"v" json:"v"`
	KID    string             `cbor:"kid" json:"kid"`
	Scope  string             `cbor:"scope" json:"scope"`
	Pub    identity.PublicKey `cbor:"pub" json:"pub"`
	Serial uint64             `cbor:"serial" json:"serial"`
	NBF    int64              `cbor:"nbf" json:"nbf"`
	EXP    int64              `cbor:"exp" json:"exp"`
}

// Revoked is one revocation list entry.
type Revoked struct {
	KID   string `cbor:"kid" json:"kid"`
	Until int64  `cbor:"until" json:"until"`
}

// RevocationList is the list body v1 (spec/trust.md section 4.1).
type RevocationList struct {
	V        uint64    `cbor:"v" json:"v"`
	Scope    string    `cbor:"scope" json:"scope"`
	Seq      uint64    `cbor:"seq" json:"seq"`
	IssuedAt int64     `cbor:"issued_at" json:"issued_at"`
	EXP      int64     `cbor:"exp" json:"exp"`
	Revoked  []Revoked `cbor:"revoked" json:"revoked"`
}

var (
	certKeys = []string{"v", "kid", "scope", "pub", "serial", "nbf", "exp"}
	listKeys = []string{"v", "scope", "seq", "issued_at", "exp", "revoked"}
)

// strictDecode requires a CBOR map with exactly keys (no duplicates, no
// unknown or missing keys, correct types) and the deterministic encoding.
func strictDecode(b []byte, v any, keys ...string) error {
	var raw map[string]cbor.RawMessage
	if err := wirecodec.Unmarshal(b, &raw); err != nil {
		return fail(ErrMalformed, "%v", err)
	}
	if len(raw) != len(keys) {
		return fail(ErrMalformed, "map has %d keys, want %d", len(raw), len(keys))
	}
	for _, k := range keys {
		if _, ok := raw[k]; !ok {
			return fail(ErrMalformed, "missing key %q", k)
		}
	}
	if err := wirecodec.UnmarshalStrict(b, v); err != nil {
		return fail(ErrMalformed, "%v", err)
	}
	re, err := wirecodec.Marshal(v)
	if err != nil || !bytes.Equal(re, b) {
		return fail(ErrMalformed, "not deterministic CBOR")
	}
	return nil
}

// DecodeCert strictly decodes a certificate body (spec/trust.md 3.2 rule 1).
func DecodeCert(body []byte) (*IssuerCert, error) {
	var raw map[string]cbor.RawMessage
	if err := wirecodec.Unmarshal(body, &raw); err != nil {
		return nil, fail(ErrMalformed, "%v", err)
	}
	var pub map[string]cbor.RawMessage
	if p, ok := raw["pub"]; ok {
		if err := wirecodec.Unmarshal(p, &pub); err != nil || len(pub) != 2 || pub["ed25519"] == nil || pub["mldsa65"] == nil {
			return nil, fail(ErrMalformed, "pub must be {ed25519, mldsa65}")
		}
	}
	var c IssuerCert
	if err := strictDecode(body, &c, certKeys...); err != nil {
		return nil, err
	}
	return &c, nil
}

// DecodeList strictly decodes a revocation list body (spec/trust.md 4.2 rule 1).
func DecodeList(body []byte) (*RevocationList, error) {
	var raw map[string]cbor.RawMessage
	if err := wirecodec.Unmarshal(body, &raw); err != nil {
		return nil, fail(ErrMalformed, "%v", err)
	}
	if r, ok := raw["revoked"]; ok {
		var entries []map[string]cbor.RawMessage
		if len(r) == 0 || r[0]>>5 != 4 || wirecodec.Unmarshal(r, &entries) != nil {
			return nil, fail(ErrMalformed, "revoked must be an array")
		}
		for _, e := range entries {
			if len(e) != 2 || e["kid"] == nil || e["until"] == nil {
				return nil, fail(ErrMalformed, "revoked entry must be {kid, until}")
			}
		}
	}
	var l RevocationList
	if err := strictDecode(body, &l, listKeys...); err != nil {
		return nil, err
	}
	return &l, nil
}

// checkCert is spec/trust.md 3.2 rules 3 and 4 (scope against rootScope).
func (c *IssuerCert) check(rootScope string) error {
	if c.V != Version {
		return fail(ErrBounds, "v %d", c.V)
	}
	if c.Scope != rootScope {
		return fail(ErrBounds, "scope %q signed by %q root", c.Scope, rootScope)
	}
	if err := c.Pub.Validate(); err != nil {
		return fail(ErrBounds, "pub: %v", err)
	}
	if c.KID != grant.KID(c.Pub) {
		return fail(ErrBounds, "kid does not match pub")
	}
	if c.Serial < 1 {
		return fail(ErrBounds, "serial 0")
	}
	if max := MaxCert(c.Scope); c.NBF >= c.EXP || max == 0 || c.EXP-c.NBF > max {
		return fail(ErrBounds, "validity %d..%d exceeds MAXCERT(%s)", c.NBF, c.EXP, c.Scope)
	}
	return nil
}

// check is spec/trust.md 4.1 (scope against rootScope); time is the caller's.
func (l *RevocationList) check(rootScope string) error {
	if l.V != Version {
		return fail(ErrBounds, "v %d", l.V)
	}
	if l.Scope != rootScope {
		return fail(ErrBounds, "scope %q signed by %q root", l.Scope, rootScope)
	}
	if l.Seq < 1 {
		return fail(ErrBounds, "seq 0")
	}
	if l.IssuedAt >= l.EXP || l.EXP-l.IssuedAt > MaxListLifetime {
		return fail(ErrBounds, "lifetime %d..%d", l.IssuedAt, l.EXP)
	}
	if len(l.Revoked) > MaxRevoked {
		return fail(ErrBounds, "%d revoked entries", len(l.Revoked))
	}
	for i, r := range l.Revoked {
		if r.KID == "" || (i > 0 && l.Revoked[i-1].KID >= r.KID) {
			return fail(ErrBounds, "revoked not sorted and unique at %d", i)
		}
	}
	return nil
}

// sign is the common signer: kid = KID(root), signatures over domain || body.
func sign(k *identity.Keypair, domain string, body []byte) (SignedObject, error) {
	sig, err := k.Sign(append([]byte(domain), body...))
	if err != nil {
		return SignedObject{}, err
	}
	return SignedObject{KID: grant.KID(k.Public()), Body: body, SigEd25519: sig.Ed25519, SigMLDSA65: sig.MLDSA65}, nil
}

// SignCert signs a certificate body with a root key. It validates the body
// against the scope bounds but not against time. It exists for tests and the
// private ceremony tool; the SDK runtime never signs certificates.
func SignCert(root *identity.Keypair, c IssuerCert) (SignedObject, error) {
	if err := c.check(c.Scope); err != nil {
		return SignedObject{}, err
	}
	body, err := wirecodec.Marshal(c)
	if err != nil {
		return SignedObject{}, err
	}
	return sign(root, DomainCert, body)
}

// SignList signs a revocation list body with a root key (entries are sorted
// for the caller; a nil list encodes as an empty array). For tests and the
// private ceremony tool only; the SDK runtime never signs lists.
func SignList(root *identity.Keypair, l RevocationList) (SignedObject, error) {
	l.Revoked = append([]Revoked{}, l.Revoked...)
	sortRevoked(l.Revoked)
	if err := l.check(l.Scope); err != nil {
		return SignedObject{}, err
	}
	body, err := wirecodec.Marshal(l)
	if err != nil {
		return SignedObject{}, err
	}
	return sign(root, DomainRevocation, body)
}

func sortRevoked(r []Revoked) {
	for i := 1; i < len(r); i++ {
		for j := i; j > 0 && r[j].KID < r[j-1].KID; j-- {
			r[j], r[j-1] = r[j-1], r[j]
		}
	}
}

// StrictDecode is the strict body decoder of spec/trust.md section 2 for
// other signed objects that share the envelope (spec/lan.md section 1):
// exactly keys, no duplicates, no unknown keys, deterministic encoding.
func StrictDecode(b []byte, v any, keys ...string) error { return strictDecode(b, v, keys...) }

// VerifyDomain checks both signatures of o over domain || body with pub.
func (o SignedObject) VerifyDomain(domain string, pub identity.PublicKey) error {
	return o.verify(domain, pub)
}

// SignObject signs body under domain with k (kid = KID(k)). It validates
// nothing; callers validate the body first.
func SignObject(k *identity.Keypair, domain string, body []byte) (SignedObject, error) {
	return sign(k, domain, body)
}
